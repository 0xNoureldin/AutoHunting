package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/cyinnove/logify"

	"github.com/zomaxsec/vhoster/pkg/dns"
	"github.com/zomaxsec/vhoster/pkg/utils"
)

// Detail is one entry of <output>_details.json: one reported candidate (a
// hit or a distinct 403) with what its response looked like.
type Detail struct {
	// Target is the first field of the target's line in the targets file.
	Target string `json:"target"`
	// Base is the endpoint the candidate was requested on,
	// "scheme://ip:port".
	Base   string `json:"base"`
	Host   string `json:"host"`
	Status int    `json:"status"`
	// Length is the size of the response body.
	Length int64  `json:"length"`
	Title  string `json:"title"`
	// Forbidden is true for a candidate listed in <output>_403.json.
	Forbidden bool `json:"forbidden"`
}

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

	// map[target][]hosts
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
	// all. See targetScan.test.
	forbiddenMap := map[string][]string{}
	details := []Detail{}

	if !opts.skipDNSResolve {
		resultMap = resolveHosts(opts)
	} else {
		res, err := scanTargets(context.Background(), opts)
		if err != nil {
			return err
		}
		resultMap, forbiddenMap, details = res.hits, res.forbidden, res.details
	}

	// Output results
	return outputResults(resultMap, forbiddenMap, details, opts)
}

// resolveHosts is the mode without targets: the hosts are grouped by the IP
// they resolve to.
func resolveHosts(opts *Options) map[string][]string {
	resultMap := map[string][]string{}
	var mu sync.Mutex

	// Create semaphore for concurrency control
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 10 // Default concurrency
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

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
	return resultMap
}

// outputResults writes the JSON files (when -output is given) and prints the
// results to the console (unless -silent).
//
// With -output <base> (a trailing ".json" on <base> is ignored):
//
//	<base>.json          {"<target>": ["host", ...]}   always written, {} when empty
//	<base>_403.json      same shape, distinct 403s     only when there are any
//	<base>_details.json  [Detail, ...]                 always written, [] when empty
func outputResults(resultMap, forbiddenMap map[string][]string, details []Detail, opts *Options) error {
	// Write JSON output to file
	if opts.OutputFile != "" {
		if resultMap == nil {
			resultMap = map[string][]string{} // "{}" on disk, not "null"
		}
		if err := writeJSON(resultMap, jsonOutputPath(opts.OutputFile)); err != nil {
			return fmt.Errorf("failed to write output file: %w", err)
		}
		forbiddenPath := forbiddenOutputPath(opts.OutputFile)
		if len(forbiddenMap) > 0 {
			if err := writeJSON(forbiddenMap, forbiddenPath); err != nil {
				return fmt.Errorf("failed to write 403 output file: %w", err)
			}
		} else if err := os.Remove(forbiddenPath); err != nil && !os.IsNotExist(err) {
			// The 403 file only exists when this run found distinct 403s. A
			// file left behind by an earlier run with the same -output would
			// be read as this run's result, so it must not survive.
			return fmt.Errorf("failed to remove stale 403 output file: %w", err)
		}
		if details == nil {
			details = []Detail{} // "[]" on disk, not "null"
		}
		if err := writeJSON(details, detailsOutputPath(opts.OutputFile)); err != nil {
			return fmt.Errorf("failed to write details output file: %w", err)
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

func writeJSON(v any, path string) error {
	jsonData, err := json.MarshalIndent(v, "", "  ")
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

// detailsOutputPath derives the sibling file holding one Detail per reported
// candidate, e.g. "results" and "results.json" both become
// "results_details.json".
func detailsOutputPath(outputFile string) string {
	base := strings.TrimSuffix(outputFile, ".json")
	return base + "_details.json"
}

func printCLIResults(resultMap map[string][]string) {
	if len(resultMap) == 0 {
		fmt.Println("No results found.")
		return
	}

	targets := make([]string, 0, len(resultMap))
	for target := range resultMap {
		targets = append(targets, target)
	}
	sort.Strings(targets)

	for _, ip := range targets {
		hosts := resultMap[ip]
		if len(hosts) > 0 {
			logify.Infof("%s", ip)
			for _, host := range hosts {
				fmt.Printf("  - %s\n", host)
			}
			fmt.Println()
		}
	}
}
