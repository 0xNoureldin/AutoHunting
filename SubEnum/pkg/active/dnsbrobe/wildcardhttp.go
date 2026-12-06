package dnsprobe

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"

	"subenum/pkg/netx"
)

// A wildcard DNS record makes every name under its zone resolve, so DNS
// can't tell "dev.example.com is a real host that happens to sit on the
// wildcard's address" from "dev.example.com doesn't exist". A web server
// usually can: the real virtual host answers with its own page, while a
// name nobody configured gets the default/catch-all one. This file asks the
// server -- it compares each wildcard-only candidate's response with the
// response random names in the same zone get.
//
// These requests go to the TARGET, so they are made through netx: the
// toolkit's User-Agent, extra headers, per-host rate limit, proxy, resolve
// overrides and exclusion list all apply.

const (
	// wildcardHTTPTimeout bounds one request (connect, headers and body).
	wildcardHTTPTimeout = 8 * time.Second
	// wildcardHTTPSamples is how many random names are requested per scheme
	// to learn what the zone's catch-all response looks like.
	wildcardHTTPSamples = 2
	// wildcardHTTPBodyLimit caps how much of a body is read. The comparison
	// only needs its length and title; nothing here needs a 2 GB download.
	wildcardHTTPBodyLimit = 1 << 20
	// wildcardHTTPMinLengthDelta and wildcardHTTPLengthPercent define how
	// far a body length must be from the baseline's to count as different:
	// more than max(64 bytes, 5%). Catch-all pages often echo the requested
	// host name or a request id, so small differences mean nothing.
	wildcardHTTPMinLengthDelta = 64
	wildcardHTTPLengthPercent  = 5
	// wildcardHTTPUnreachableProbe: when random names get no HTTP answer on
	// either scheme (a wildcard pointing at an internal or dead address is
	// the usual reason), this many candidates are tried before concluding
	// the address simply doesn't serve HTTP, instead of letting every one
	// of up to MaxWildcardCandidates candidates run into two timeouts.
	wildcardHTTPUnreachableProbe = 20
)

var wildcardHTTPSchemes = []string{"https", "http"}

// WildcardHTTPResult is the outcome of validating one zone's candidates.
type WildcardHTTPResult struct {
	// Checked is how many candidates were requested over HTTP.
	Checked int
	// Confirmed lists the candidates that answered differently from random
	// names in the zone: real hosts behind the wildcard.
	Confirmed []string
}

// ValidateWildcardHTTP requests https://<candidate>/ (falling back to
// http://) for every candidate, at most MaxWildcardCandidates of them, and
// returns the ones whose response differs from what random names under
// zone get: a different status code, a body length further than max(64
// bytes, 5%) away, or a different HTML title. Redirects are not followed.
func ValidateWildcardHTTP(zone string, candidates []string, concurrency int) WildcardHTTPResult {
	c := netx.Client(wildcardHTTPTimeout)
	c.CheckRedirect = netx.NoRedirect
	return validateWildcardHTTP(c, zone, candidates, concurrency)
}

// httpFingerprint is what is compared between responses.
type httpFingerprint struct {
	status int
	length int
	title  string
}

// httpBaseline is how random names under a zone answer over one scheme.
type httpBaseline struct {
	samples []httpFingerprint
	// A signal is only compared when the samples agree on it: a catch-all
	// that answers random names with pages of wildly different sizes says
	// nothing about a candidate whose size is different again.
	useStatus, useLength, useTitle bool
}

func newHTTPBaseline(samples []httpFingerprint) *httpBaseline {
	b := &httpBaseline{samples: samples, useStatus: true, useLength: true, useTitle: true}
	for _, s := range samples[min(1, len(samples)):] {
		first := samples[0]
		if s.status != first.status {
			b.useStatus = false
		}
		if lengthDiffers(s.length, first.length) {
			b.useLength = false
		}
		if s.title != first.title {
			b.useTitle = false
		}
	}
	return b
}

// differs reports whether fp is not the zone's catch-all response.
func (b *httpBaseline) differs(fp httpFingerprint) bool {
	if len(b.samples) == 0 {
		// Random names get no HTTP answer on this scheme; this name did.
		return true
	}
	for _, s := range b.samples {
		different := (b.useStatus && fp.status != s.status) ||
			(b.useLength && lengthDiffers(fp.length, s.length)) ||
			(b.useTitle && fp.title != s.title)
		if !different {
			return false
		}
	}
	return true
}

// lengthDiffers reports whether length is more than max(64 bytes, 5% of
// the baseline length) away from baseline.
func lengthDiffers(length, baseline int) bool {
	d := length - baseline
	if d < 0 {
		d = -d
	}
	tolerance := baseline * wildcardHTTPLengthPercent / 100
	if tolerance < wildcardHTTPMinLengthDelta {
		tolerance = wildcardHTTPMinLengthDelta
	}
	return d > tolerance
}

var (
	titleRe      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	whitespaceRe = regexp.MustCompile(`\s+`)
)

// extractTitle returns body's HTML title, lowercased, with whitespace
// collapsed and the requested host replaced by a placeholder (a catch-all
// page titled after the host it was asked for is still the same page).
func extractTitle(body []byte, host string) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	title := strings.ToLower(strings.TrimSpace(whitespaceRe.ReplaceAllString(string(m[1]), " ")))
	return strings.ReplaceAll(title, strings.ToLower(host), "{host}")
}

// rateKey is the name the requests of one zone's validation are
// rate-limited under. netx limits requests per host name, but here every
// request names a different host while all of them land on the same
// server(s) -- the wildcard's address. Without a common key,
// AUTOHUNTING_RATE would not slow this down at all.
func rateKey(zone string) string {
	return "*." + zone
}

// fetchFingerprint requests scheme://host/ and fingerprints the response;
// ok is false when no HTTP response came back at all. zone is the wildcard
// zone host is being checked for (see rateKey).
func fetchFingerprint(c *http.Client, scheme, zone, host string) (fp httpFingerprint, ok bool) {
	req, err := http.NewRequest(http.MethodGet, scheme+"://"+host+"/", nil)
	if err != nil {
		return fp, false
	}
	// Returns at once when no rate limit is configured.
	if err := netx.Wait(context.Background(), rateKey(zone)); err != nil {
		return fp, false
	}
	// Every candidate is a different host: keeping its connection around
	// would only pile up idle sockets.
	req.Close = true
	resp, err := c.Do(req)
	if err != nil {
		return fp, false
	}
	defer resp.Body.Close()
	// A body cut short (timeout, reset) still leaves a status and whatever
	// was read to compare.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, wildcardHTTPBodyLimit))
	return httpFingerprint{status: resp.StatusCode, length: len(body), title: extractTitle(body, host)}, true
}

// sampleHTTPBaseline requests random names under zone over scheme.
func sampleHTTPBaseline(c *http.Client, scheme, zone string) *httpBaseline {
	var samples []httpFingerprint
	// Two rounds: the absence of any answer is itself used as a baseline
	// ("random names don't answer, so a name that does is real"), and one
	// transient failure must not be enough to conclude that.
	for round := 0; round < 2 && len(samples) == 0; round++ {
		for i := 0; i < wildcardHTTPSamples; i++ {
			label, err := randomLabel()
			if err != nil {
				continue
			}
			if fp, ok := fetchFingerprint(c, scheme, zone, label+"."+zone); ok {
				samples = append(samples, fp)
			}
		}
	}
	return newHTTPBaseline(samples)
}

func validateWildcardHTTP(c *http.Client, zone string, candidates []string, concurrency int) WildcardHTTPResult {
	var res WildcardHTTPResult
	zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if zone == "" || len(candidates) == 0 {
		return res
	}
	if len(candidates) > MaxWildcardCandidates {
		logify.Errorf("Wildcard HTTP validation for *.%s: checking the first %d of %d candidate(s)", zone, MaxWildcardCandidates, len(candidates))
		candidates = candidates[:MaxWildcardCandidates]
	}
	if concurrency <= 0 {
		concurrency = 1
	}

	baselines := make(map[string]*httpBaseline, len(wildcardHTTPSchemes))
	reachable := false
	for _, scheme := range wildcardHTTPSchemes {
		b := sampleHTTPBaseline(c, scheme, zone)
		baselines[scheme] = b
		if len(b.samples) > 0 {
			reachable = true
		}
	}

	// check requests candidates[lo:hi] and returns how many of them gave an
	// HTTP response at all.
	confirmed := make([]bool, len(candidates))
	check := func(lo, hi int) (responded int) {
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			jobs = make(chan int)
		)
		for w := min(concurrency, hi-lo); w > 0; w-- {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					// https first; http only when https gave no response.
					for _, scheme := range wildcardHTTPSchemes {
						fp, ok := fetchFingerprint(c, scheme, zone, candidates[i])
						if !ok {
							continue
						}
						isReal := baselines[scheme].differs(fp)
						mu.Lock()
						responded++
						confirmed[i] = isReal
						mu.Unlock()
						break
					}
				}
			}()
		}
		for i := lo; i < hi; i++ {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		res.Checked += hi - lo
		return responded
	}

	next := 0
	if !reachable && len(candidates) > wildcardHTTPUnreachableProbe {
		next = wildcardHTTPUnreachableProbe
		if check(0, next) == 0 {
			logify.Infof("Wildcard HTTP validation for *.%s: neither random names nor the first %d candidate(s) answer over HTTP -- skipping the remaining %d", zone, next, len(candidates)-next)
			return res
		}
	}
	check(next, len(candidates))

	// Workers finish in any order; report in the order candidates came in.
	for i, isReal := range confirmed {
		if isReal {
			res.Confirmed = append(res.Confirmed, candidates[i])
		}
	}

	logify.Infof("Wildcard HTTP validation for *.%s: %d candidate(s) checked, %d answer differently from random names (real hosts)", zone, res.Checked, len(res.Confirmed))
	return res
}
