package runner

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/cyinnove/logify"

	"github.com/zomaxsec/vhoster/pkg/dns"
	"github.com/zomaxsec/vhoster/pkg/http"
	"github.com/zomaxsec/vhoster/pkg/utils"
)

func Run(opts *Options) error {

	if opts.HostsFile != "" {
		var err error
		opts.Hosts, err = utils.ReadLines(opts.HostsFile)
		if err != nil {
			return err
		}

	}

	if opts.IPsFile != "" {
		var err error
		opts.IPs, err = utils.ReadLines(opts.IPsFile)
		if err != nil {
			return err
		}
		opts.skipDNSResolve = true
	}

	// map[IP][]Hosts - protected by mutex for concurrent access
	resultMap := map[string][]string{}
	// forbiddenMap collects every candidate whose response came back 403
	// Forbidden AND is confirmed, against a live control probe taken at
	// that same moment, to be a *distinct* 403 -- not simply what any
	// other unrecognized host gets right now too. A 403 usually means the
	// host exists and is being actively gated (an internal admin panel,
	// an IP-allowlisted endpoint, etc.), worth a human's attention even
	// when it isn't a confirmed vhost in its own right -- but a target
	// whose default response (or a WAF triggered mid-scan) is itself a
	// generic 403 for every unrecognized Host would otherwise turn the
	// entire wordlist into "403s to test", which carries no signal at
	// all. See the distinct/sameEnvelope check below.
	forbiddenMap := map[string][]string{}
	var mu sync.Mutex

	// Create semaphore for concurrency control
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 10 // Default concurrency
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	// -ports overrides the default HTTP(S) port list probed per target.
	var probePorts []string
	for _, p := range opts.Ports {
		if p > 0 && p <= 65535 {
			probePorts = append(probePorts, strconv.Itoa(p))
		}
	}

	if !opts.skipDNSResolve {
		// Concurrent DNS resolution
		for _, host := range opts.Hosts {
			wg.Add(1)
			sem <- struct{}{} // Acquire semaphore

			go func(h string) {
				defer func() {
					<-sem // Release semaphore
					wg.Done()
				}()

				ips, err := dns.ProbeHost(h, opts.Timeout, opts.MaxTries)
				if err != nil {
					return
				}

				// Thread-safe append to resultMap
				mu.Lock()
				for _, ip := range ips {
					resultMap[ip] = append(resultMap[ip], h)
				}
				mu.Unlock()
			}(host)
		}

		wg.Wait()

	} else {
		// Concurrent vhost enumeration
		for _, ip := range opts.IPs {
			wg.Add(1)
			sem <- struct{}{} // Acquire semaphore

			go func(ipAddr string) {
				defer func() {
					<-sem // Release semaphore
					wg.Done()
				}()

				// Generate valid HTTP URL for this IP
				validURL := http.ProbeHTTPOn(ipAddr, opts.Timeout, probePorts)
				if validURL == "" {
					logify.Errorf("vhost: %s has no reachable HTTP(S) port, skipping", ipAddr)
					return
				}

				baseline, err := captureBaselineRange(opts.Timeout, validURL, ipAddr)
				if err != nil {
					logify.Errorf("vhost: could not establish a baseline for %s: %v", validURL, err)
					return
				}

				// Fuzz Host headers with actual domains (concurrent per IP)
				var hostWg sync.WaitGroup
				hostSem := make(chan struct{}, concurrency)

				for _, host := range opts.Hosts {
					hostWg.Add(1)
					hostSem <- struct{}{}

					go func(h string) {
						defer func() {
							<-hostSem
							hostWg.Done()
						}()

						// Send request with Host header set to the domain
						vhostResp, err := http.GetResponse(opts.Timeout, h, validURL)
						if err != nil {
							logify.Errorf("vhost: request to %s (Host: %s) failed: %v", validURL, h, err)
							return
						}

						isForbidden := vhostResp.StatusCode == httpStatusForbidden
						isHitCandidate := !baseline.inRange(vhostResp)
						if !isForbidden && !isHitCandidate {
							// Matches the baseline and isn't a 403 -- nothing
							// to confirm or report.
							return
						}

						// vhostResp is either a 403 or differs from the
						// baseline captured once at the start of the scan --
						// or both. Either way, confirm it against a *fresh*
						// control probe -- a brand new random, guaranteed-
						// absent host *in the same DNS zone as the target*
						// (see probeControl) -- taken right now, before
						// reporting anything. Sending thousands of rapid
						// Host-header requests at one server can itself trip
						// a WAF/anti-bot challenge or rate limit partway
						// through a scan; once that happens, EVERY remaining
						// response (real or fake host alike) starts looking
						// different from the now-stale starting baseline AND
						// can just as easily start coming back 403 for
						// everyone -- which is exactly what turns an entire
						// wordlist into both "hits" and "403s to test". If an
						// unknown host looks just as different (or just as
						// 403) right now as our candidate does, that's
						// environmental drift, not a real vhost or a real
						// access-controlled one -- and if the control probe
						// itself fails, we can't rule that out, so we don't
						// report anything either.
						control, err := probeControl(opts.Timeout, validURL, ipAddr)
						if err != nil {
							logify.Errorf("vhost: control probe against %s failed, cannot confirm %s: %v", validURL, h, err)
							return
						}
						distinct := !sameEnvelope(vhostResp, control)

						if isForbidden && distinct {
							logify.Infof("vhost: %s -> %s returned a distinct 403 Forbidden, recorded for manual follow-up", h, ipAddr)
							mu.Lock()
							forbiddenMap[ipAddr] = append(forbiddenMap[ipAddr], h)
							mu.Unlock()
						}

						if isHitCandidate && distinct {
							logify.Infof("vhost: discovered %s -> %s (status %d, %d bytes)", h, ipAddr, vhostResp.StatusCode, vhostResp.ContentLength)
							mu.Lock()
							resultMap[ipAddr] = append(resultMap[ipAddr], h)
							mu.Unlock()
						}
					}(host)
				}

				hostWg.Wait()
			}(ip)
		}

		wg.Wait()
	}

	// Output results
	if err := outputResults(resultMap, forbiddenMap, opts); err != nil {
		return err
	}

	return nil
}

// httpStatusForbidden avoids importing net/http purely for one status
// constant, since this package already imports its own pkg/http as http.
const httpStatusForbidden = 403

// baselineRange is the envelope of "not actually a distinct vhost"
// responses observed across several baseline samples. A single sample is
// fragile: any natural variance between requests (a server that echoes the
// Host header into an error page, cache/CDN timing, etc.) would make every
// candidate look like a hit. Ranging over several samples absorbs that
// noise.
//
// Status codes are categorical, not ordinal, so they're tracked as the set
// actually observed rather than a min-max range -- a baseline that saw 200
// on one sample and 404 on another must not treat every code in between
// (301, 302, ...) as "normal", which a numeric range would.
type baselineRange struct {
	statuses             map[int]struct{}
	lengthMin, lengthMax int64
}

// lengthTolerance absorbs modest, non-vhost-related content-length variance
// -- notably a server that echoes the (varying-length) Host header into an
// otherwise-static error page, which would otherwise make every candidate
// look distinct purely because its hostname is a different length than the
// baseline probe's. A genuinely different vhost is expected to differ by
// far more than this (a different page entirely), so this is deliberately
// small relative to that.
const lengthTolerance = 64

func (r baselineRange) inRange(resp *http.Response) bool {
	if _, ok := r.statuses[resp.StatusCode]; !ok {
		return false
	}
	if resp.ContentLength < r.lengthMin-lengthTolerance || resp.ContentLength > r.lengthMax+lengthTolerance {
		return false
	}
	return true
}

// sameEnvelope reports whether two responses look like the same kind of
// "unrecognized host" response: an identical status code, and content
// lengths within lengthTolerance of each other. Unlike inRange, this
// compares two live responses captured back-to-back rather than a response
// against a baseline captured earlier -- see probeControl's use in Run.
func sameEnvelope(a, b *http.Response) bool {
	if a.StatusCode != b.StatusCode {
		return false
	}
	diff := a.ContentLength - b.ContentLength
	if diff < 0 {
		diff = -diff
	}
	return diff <= lengthTolerance
}

// captureBaselineRange requests validURL 3 times with a random, practically
// guaranteed-absent Host header in domain's own zone (see probeControl) and
// returns the range of responses seen.
func captureBaselineRange(timeout int, validURL, domain string) (baselineRange, error) {
	const samples = 3
	var resps []*http.Response

	for i := 0; i < samples; i++ {
		resp, err := probeControl(timeout, validURL, domain)
		if err != nil {
			return baselineRange{}, fmt.Errorf("baseline request failed: %w", err)
		}
		resps = append(resps, resp)
	}

	r := baselineRange{
		statuses:  map[int]struct{}{},
		lengthMin: resps[0].ContentLength,
		lengthMax: resps[0].ContentLength,
	}
	for _, resp := range resps {
		r.statuses[resp.StatusCode] = struct{}{}
		if resp.ContentLength < r.lengthMin {
			r.lengthMin = resp.ContentLength
		}
		if resp.ContentLength > r.lengthMax {
			r.lengthMax = resp.ContentLength
		}
	}
	return r, nil
}

// probeControl requests validURL with a fresh, random, practically
// guaranteed-absent Host header of the form "<token>.<domain>" and returns
// the response. It's used both to build the initial baseline
// (captureBaselineRange) and, per candidate, as a live "what does an
// unknown host look like right now" control -- see sameEnvelope and its use
// in Run.
//
// The control host is built as a subdomain of domain -- the same target
// whose real candidates (also "<word>.<domain>") are being tested --
// rather than an unrelated, foreign host. This is not cosmetic: a CDN/WAF
// in front of domain routinely treats an unrecognized name that still
// falls within its own zone (falling through to the origin's default/
// catch-all vhost) differently from a Host header for a completely
// unrelated domain (often blocked or redirected at the edge itself,
// before it ever reaches the origin). A control built from an unrelated
// domain (e.g. "<token>-invalid.invalid") measures the latter, which is
// not the response real candidates actually compete against -- so it never
// matches, and every real candidate is misread as "distinct" regardless of
// whether it's a genuine vhost. Sharing domain's own zone is what makes
// this a genuine apples-to-apples control.
//
// Each control host's token is the same fixed length (a 16-char hex
// string) so that a server echoing the Host header into its response body
// doesn't itself introduce content-length variance unrelated to real vhost
// differences.
func probeControl(timeout int, validURL, domain string) (*http.Response, error) {
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	resp, err := http.GetResponse(timeout, token+"."+domain, validURL)
	if err != nil || resp == nil {
		return nil, fmt.Errorf("control request failed: %w", err)
	}
	return resp, nil
}

func randomToken() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// outputResults handles outputting results in JSON format to file and CLI format to console
func outputResults(resultMap, forbiddenMap map[string][]string, opts *Options) error {
	// Write JSON output to file
	if opts.OutputFile != "" {
		if err := writeJSONMap(resultMap, jsonOutputPath(opts.OutputFile)); err != nil {
			return fmt.Errorf("failed to write output file: %w", err)
		}
		if len(forbiddenMap) > 0 {
			if err := writeJSONMap(forbiddenMap, forbiddenOutputPath(opts.OutputFile)); err != nil {
				return fmt.Errorf("failed to write 403 output file: %w", err)
			}
		}
	}

	if !opts.Silent {
		printCLIResults(resultMap)
		if len(forbiddenMap) > 0 {
			fmt.Println("\n403 Forbidden (not necessarily distinct vhosts, but worth a look):")
			printCLIResults(forbiddenMap)
		}
	}

	return nil
}

func writeJSONMap(m map[string][]string, path string) error {
	jsonData, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	return os.WriteFile(path, jsonData, os.ModePerm)
}

func jsonOutputPath(outputFile string) string {
	if !strings.HasSuffix(outputFile, ".json") {
		return outputFile + ".json"
	}
	return outputFile
}

// forbiddenOutputPath derives the sibling file used for 403 Forbidden
// results from the main -output path, e.g. "results" and "results.json"
// both become "results_403.json".
func forbiddenOutputPath(outputFile string) string {
	base := strings.TrimSuffix(outputFile, ".json")
	return base + "_403.json"
}

func printCLIResults(resultMap map[string][]string) {
	if len(resultMap) == 0 {
		fmt.Println("No results found.")
		return
	}

	for ip, hosts := range resultMap {
		if len(hosts) > 0 {
			logify.Infof("%s", ip)
			for _, host := range hosts {
				fmt.Printf("  - %s\n", host)
			}
			fmt.Println()
		}
	}
}
