// Command oneclick is a one-command recon pipeline for AutoHunting.
//
// Give it a domain (or a file of domains) and it chains together:
//  1. SubEnum    -> subdomain enumeration
//  2. URLEnum    -> URL enumeration on the discovered subdomains
//  3. jsAnalyzer -> secret scanning on the discovered .js files
//
// Usage (run from this directory):
//
//	go run . -d example.com
//	go run . -f domains.txt
//	go run . -d example.com -active -o /tmp/out
//	go run . -d example.com -fuzz-subs             // wordlist-based subdomain fuzzing
//	go run . -d example.com -fuzz-urls             // wordlist-based URL fuzzing
//	go run . -d example.com -fuzz-subs -fuzz-urls  // both
//	go run . -d example.com -vhost                 // Host-header vhost discovery
//	go run . -d example.com -port-scan             // TCP-connect port scan of discovered subdomains
//	go run . -resume ./example.com_20260909_030405 // resume an interrupted run
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	bold, dim, green, yellow, red, cyan, reset string
)

func init() {
	if os.Getenv("NO_COLOR") == "" {
		bold, dim = "\x1b[1m", "\x1b[2m"
		green, yellow, red, cyan = "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[36m"
		reset = "\x1b[0m"
	}
}

func logf(format string, a ...any) {
	fmt.Printf("%s[%s]%s %s\n", dim, time.Now().Format("15:04:05"), reset, fmt.Sprintf(format, a...))
}
func step(format string, a ...any) {
	fmt.Printf("\n%s%s==> %s%s\n", bold, cyan, fmt.Sprintf(format, a...), reset)
}
func ok(format string, a ...any) {
	fmt.Printf("%s[ok]%s %s\n", green, reset, fmt.Sprintf(format, a...))
}
func warn(format string, a ...any) {
	fmt.Printf("%s[!]%s %s\n", yellow, reset, fmt.Sprintf(format, a...))
}
func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s[x]%s %s\n", red, reset, fmt.Sprintf(format, a...))
}

func usage() {
	fmt.Fprintf(os.Stderr, `%soneClick%s - one command recon pipeline
  subdomains -> vhosts -> DNS -> takeover check -> 403 -> ports -> HTTP probe -> URLs -> JS -> URL intel

For the "don't miss anything" run, use -full (every technique on):
  oneclick -d example.com -full

Install once (from the AutoHunting repo root), then run from any folder:
  go install ./oneClick/cmd/oneclick
  Results are saved in a <target>_<timestamp> folder inside the folder you run it from.
  (If you move the clone, re-run the install or set AUTOHUNTING_HOME to its path.)

Usage:
  oneclick -d <domain>       Run the pipeline against a single domain
  oneclick -f <file>         Run the pipeline against a file of domains (one per line)
  oneclick -resume <dir>     Resume a previous (e.g. interrupted) run from its output directory
  (Or, without installing: "go run ." from oneClick/cmd/oneclick, same flags.)

Options:
  -full, -all                Turn on every discovery technique: -active -mutations -fuzz-subs
                              -fuzz-urls -vhost -port-scan. Slowest, most complete run.
  -d, -domain <domain>      Target domain, or comma separated domains
  -f, -file <path>          File with a list of domains, one per line
  -o, -output <dir>         Output directory (default: ./<target>_<timestamp> inside the
                              folder you run oneclick from)
  -a, -active                Enable active enumeration (slower, deeper: zone transfer, crawling,
                              headless browsing). Off by default for a fast passive-only run.
  -mu, -mutations             Enable alterx permutation-based subdomain guessing (e.g. dev-api,
                              api-dev from a known subdomain). Off by default; independent of
                              -active, -fuzz-subs, and -fuzz-urls, and can be combined with any.
  -fs, -fuzz-subs             Enable wordlist-based DNS brute-force fuzzing for subdomain
                              enumeration. Downloads and caches a well-known SecLists subdomain
                              wordlist on first use (oneClick/wordlists/), unless -sw is given.
                              Off by default; independent of -active, -mutations, and -fuzz-urls,
                              and can be combined with any of them.
  -fu, -fuzz-urls             Enable wordlist-based path/content fuzzing for URL enumeration.
                              Downloads and caches a well-known SecLists content wordlist on
                              first use (oneClick/wordlists/), unless -uw is given. Off by
                              default; independent of -active, -mutations, and -fuzz-subs, and
                              can be combined with any of them.
  -vh, -vhost                 Enable virtual host discovery: probes each target directly over
                              HTTP(S) with the Host header swapped to "word.domain" for every
                              entry in the subdomain wordlist (same one -fuzz-subs uses/
                              downloads, or -sw), reporting hosts whose response is confirmed,
                              against a live control probe in the same target zone, to be
                              genuinely different -- not just "status happens to be 403" or
                              "looks different from a stale baseline", which is what a WAF/rate
                              limit triggered mid-scan (or a target that 403s every unconfigured
                              name in its own zone) would otherwise turn every candidate into.
                              Finds vhosts
                              that exist only in the server's own routing config, with no DNS
                              record at all -- invisible to every other technique here. Off by
                              default; independent of -active, -mutations, -fuzz-subs, and
                              -fuzz-urls, and can be combined with any of them.
  -sw, -subs-wordlist <path> Use this wordlist for subdomain fuzzing/vhost discovery instead of
                              downloading one (implies -fuzz-subs)
  -uw, -urls-wordlist <path> Use this wordlist for URL fuzzing instead of downloading one
                              (implies -fuzz-urls)
  -ps, -port-scan             Enable TCP-connect port scanning across every discovered
                              subdomain. Scans the top 100 most common ports by default;
                              see -all-ports and -ports to scan differently. Only "notable"
                              open ports -- not 80/443/8080/8443, the common web ports
                              already covered elsewhere -- are written to ports.txt and
                              merged into subdomains.txt (as host:port, so URL enumeration
                              also targets that exact port). Off by default; independent of
                              every other stage, and can be combined with any of them.
  -ap, -all-ports             Scan all 65535 ports instead of the default top 100 (implies
                              -port-scan; ignored if -ports is also set).
  -ports <spec>               Scan this specific comma-separated list of ports and/or port
                              ranges instead of the default top 100 (e.g. 80,443,8000-8100).
                              Implies -port-scan and overrides -all-ports.
  -c, -concurrency <n>       Concurrency used across stages (default: 10)
  -t, -timeout <seconds>     Per-request timeout for every "normal" request across stages --
                              subdomain enumeration, vhost discovery, the 403 check, port
                              scanning, and JS secret scanning (default: 60, 300 with -active,
                              -fuzz-subs, -fuzz-urls, or -vhost). Does not affect URL
                              enumeration; see -url-timeout for that.
  -ut, -url-timeout <seconds> Per-request timeout for URL enumeration specifically, both its
                              passive and active phases (default: 60, 300 with -active or
                              -fuzz-urls). Kept separate from -timeout because URL
                              enumeration's own requests (a full page crawl/headless load per
                              seed with -active, or a wordlist fuzz of thousands of paths per
                              seed with -fuzz-urls) can legitimately need much more time per
                              request than a plain subdomain/vhost/port probe does -- sharing
                              one timeout meant bumping it for URL enumeration also made every
                              other stage wait just as long on a single slow request.
  -lv, -live                  Stream each stage's live output to the terminal as it runs, not
                              just to the log file. Off by default (quiet, log-file-only).
  -qs, -quiet-stages          With -live, suppress each stage's raw internal output (every
                              discovery/error line a sub-tool logs as it runs) from the
                              terminal, while still printing oneClick's own stage banners and
                              the summary line after each stage finishes. The full raw output
                              is always written to the log file regardless -- this only
                              affects what's mirrored to the terminal. No effect without
                              -live (nothing streams to the terminal either way).
  -r, -resume <dir>          Resume an interrupted run from its output directory (the one
                              printed as "output:" and in the interrupt message). Skips
                              every pipeline phase (subdomain enumeration, vhost discovery,
                              403 detection, port scanning, URL enumeration, secret scanning)
                              that already finished, and continues with whatever's left.
                              Restores the original run's target and flags automatically --
                              don't combine -resume with any other flag.
  -h, -help                  Show this help

After every subdomain is known (from passive sources, DNS brute-force, and vhost discovery
alike), every one of them is probed directly for a 403 Forbidden response -- always, not
gated behind any flag above. Only 403s genuinely distinct from whatever the majority of
other 403s on the run look like are kept, so a WAF/CDN 403-ing every request indiscriminately
(or upstream over-collection handing this stage lots of hosts that were never really
distinct) doesn't flood the results the same way an unconfirmed vhost guess could. Combined
with -vhost's own findings and deduped, this becomes 403.txt, which is then merged into
subdomains.txt: a 403 usually means the host exists and is worth a closer look, not that it
doesn't exist, so it gets the same downstream treatment (URL enumeration, port scanning) as
anything else discovered.

Always-on stages (no flag needed): DNS resolution (resolved.txt, ips.txt, cnames.txt,
unresolved.txt, dns_records.txt), subdomain takeover check (takeovers.txt,
dangling_cnames.txt), HTTP probing (live_hosts.txt, http_probe.txt/json: status, title,
server, technologies), robots.txt/sitemap.xml URL collection, JS analysis (secrets.json,
js_endpoints.txt, js_params.txt, cloud_buckets.txt, npm_packages.txt, js_subdomains.txt) and
URL intel (params.txt, urls_with_params.txt, gf/{xss,ssrf,sqli,lfi,redirect,rce,idor,ssti,
debug}.txt, sensitive_files.txt, documents.txt).

Results per source: every passive source and active method reports how many results it
returned (raw), how many were usable/in scope (valid) and how many nobody else found (new).
The table is printed at the end of the run and saved to source_stats.txt/.json; sources that
returned 0 results or failed are flagged RETEST, and keyed sources without an API key are
listed as skipped. Add API keys once, in SubEnum/cmd/subenum/config.yaml (template:
config.example.yaml) -- URLEnum reads the same file.

Output highlights (in the output directory, alongside the full per-stage files):
  admin.txt   Every subdomain and URL whose name suggests an admin interface (admin,
              administrator, wp-admin, phpmyadmin, cpanel, dashboard, console, manage...).
  dev.txt     Every subdomain and URL whose name suggests a non-production environment
              (dev, test, qa, uat, stage/staging, preprod, sandbox, demo, beta, debug...).
  api.txt     Every subdomain and URL whose name suggests an API (api, apidocs, devapi,
              graphql, swagger, openapi, rest, rpc, soap/wsdl, gateway, /v1/, /v2/...).
  Each lists matching hosts first, then matching URLs. The target domain itself is
  ignored when matching, so a target like "devcorp.com" doesn't flag every host.

Examples:
  go run . -d example.com
  go run . -d example.com -full                // everything on
  go run . -f domains.txt -o results/acme
  go run . -d example.com -active -c 20
  go run . -d example.com -active -fuzz-urls -t 30 -ut 600  // short timeout everywhere except URL enumeration
  go run . -d example.com -fuzz-subs
  go run . -d example.com -fuzz-urls
  go run . -d example.com -fuzz-subs -sw my-subs.txt -fuzz-urls -uw my-paths.txt
  go run . -d example.com -vhost
  go run . -d example.com -active -mutations -vhost -live
  go run . -d example.com -port-scan
  go run . -d example.com -port-scan -all-ports
  go run . -d example.com -port-scan -ports 1-1000,8080,8443
  go run . -d example.com -fuzz-subs -vhost -live -quiet-stages  // live progress, no per-item spam
  go run . -d example.com -o results/example -active -fs -fu -vh -ps -lv -c 50
  go run . -resume ./example.com_20260909_030405  // pick up an interrupted run
`, bold, reset)
}

func main() {
	os.Exit(run())
}

func run() int {
	var domain, domainFile, outputDir string
	var active bool
	var concurrency int
	var timeout int
	var urlTimeout int
	var help bool
	var fuzzSubs, fuzzUrls bool
	var live bool
	var quietStages bool
	var mutations bool
	var vhost bool
	var portScan, allPorts bool
	var portsSpec string
	var subsWordlistOverride, urlsWordlistOverride string
	var resumeDir string
	var full bool
	timeoutSet := false
	urlTimeoutSet := false

	fs := flag.NewFlagSet("oneclick", flag.ContinueOnError)
	fs.Usage = usage
	fs.StringVar(&domain, "d", "", "")
	fs.StringVar(&domain, "domain", "", "")
	fs.StringVar(&domainFile, "f", "", "")
	fs.StringVar(&domainFile, "file", "", "")
	fs.StringVar(&outputDir, "o", "", "")
	fs.StringVar(&outputDir, "output", "", "")
	fs.BoolVar(&active, "a", false, "")
	fs.BoolVar(&active, "active", false, "")
	fs.IntVar(&concurrency, "c", 10, "")
	fs.IntVar(&concurrency, "concurrency", 10, "")
	fs.IntVar(&timeout, "t", 60, "")
	fs.IntVar(&timeout, "timeout", 60, "")
	fs.IntVar(&urlTimeout, "ut", 60, "")
	fs.IntVar(&urlTimeout, "url-timeout", 60, "")
	fs.BoolVar(&fuzzSubs, "fs", false, "")
	fs.BoolVar(&fuzzSubs, "fuzz-subs", false, "")
	fs.BoolVar(&fuzzUrls, "fu", false, "")
	fs.BoolVar(&fuzzUrls, "fuzz-urls", false, "")
	fs.StringVar(&subsWordlistOverride, "sw", "", "")
	fs.StringVar(&subsWordlistOverride, "subs-wordlist", "", "")
	fs.StringVar(&urlsWordlistOverride, "uw", "", "")
	fs.StringVar(&urlsWordlistOverride, "urls-wordlist", "", "")
	fs.BoolVar(&mutations, "mu", false, "")
	fs.BoolVar(&mutations, "mutations", false, "")
	fs.BoolVar(&vhost, "vh", false, "")
	fs.BoolVar(&vhost, "vhost", false, "")
	fs.BoolVar(&portScan, "ps", false, "")
	fs.BoolVar(&portScan, "port-scan", false, "")
	fs.BoolVar(&allPorts, "ap", false, "")
	fs.BoolVar(&allPorts, "all-ports", false, "")
	fs.StringVar(&portsSpec, "ports", "", "")
	fs.BoolVar(&live, "live", false, "")
	fs.BoolVar(&live, "lv", false, "")
	fs.BoolVar(&quietStages, "quiet-stages", false, "")
	fs.BoolVar(&quietStages, "qs", false, "")
	fs.StringVar(&resumeDir, "resume", "", "")
	fs.StringVar(&resumeDir, "r", "", "")
	fs.BoolVar(&full, "full", false, "")
	fs.BoolVar(&full, "all", false, "")
	fs.BoolVar(&help, "h", false, "")
	fs.BoolVar(&help, "help", false, "")

	if err := fs.Parse(os.Args[1:]); err != nil {
		return 1
	}
	if help {
		usage()
		return 0
	}
	var explicitFlags []string
	fs.Visit(func(f *flag.Flag) {
		explicitFlags = append(explicitFlags, f.Name)
		if f.Name == "t" || f.Name == "timeout" {
			timeoutSet = true
		}
		if f.Name == "ut" || f.Name == "url-timeout" {
			urlTimeoutSet = true
		}
	})

	if resumeDir != "" {
		for _, name := range explicitFlags {
			if name == "resume" || name == "r" {
				continue
			}
			fail("-resume restores the original run's settings automatically; don't combine it with other flags (got -%s)", name)
			return 1
		}

		st, err := loadRunState(resumeDir)
		if err != nil {
			fail("Could not load resume state from %s: %v", resumeDir, err)
			return 1
		}
		cfg := st.Config
		domain = cfg.Domain
		domainFile = cfg.DomainFile
		active = cfg.Active
		concurrency = cfg.Concurrency
		timeout = cfg.Timeout
		timeoutSet = cfg.TimeoutSet
		urlTimeout = cfg.URLTimeout
		urlTimeoutSet = cfg.URLTimeoutSet
		fuzzSubs = cfg.FuzzSubs
		fuzzUrls = cfg.FuzzUrls
		mutations = cfg.Mutations
		vhost = cfg.Vhost
		portScan = cfg.PortScan
		allPorts = cfg.AllPorts
		portsSpec = cfg.PortsSpec
		live = cfg.Live
		quietStages = cfg.QuietStages
		subsWordlistOverride = cfg.SubsWordlistOverride
		urlsWordlistOverride = cfg.UrlsWordlistOverride
		full = cfg.Full
		outputDir = resumeDir
	}

	if domain == "" && domainFile == "" {
		fail("You must provide either -d <domain> or -f <file>")
		usage()
		return 1
	}
	if domain != "" && domainFile != "" {
		fail("Use either -d or -f, not both")
		return 1
	}
	// Every sub-tool runs with its working directory inside the repo, not
	// the folder oneclick was launched from, so any user-supplied relative
	// path must be resolved now -- a relative -sw/-uw wordlist used to be
	// looked up inside SubEnum/URLEnum's own directory and silently not
	// found. Absolute paths also keep -resume working from any folder.
	domainFile = absPath(domainFile)
	subsWordlistOverride = absPath(subsWordlistOverride)
	urlsWordlistOverride = absPath(urlsWordlistOverride)

	// Reject a -d with no usable domain before anything (results folder,
	// wordlist download) is created for it.
	if domain != "" {
		valid := false
		for _, d := range strings.Split(domain, ",") {
			if normalizeRoot(d) != "" {
				valid = true
				break
			}
		}
		if !valid {
			fail("No valid domain in -d %q", domain)
			return 1
		}
	}

	if domainFile != "" {
		info, err := os.Stat(domainFile)
		if err != nil || info.Size() == 0 {
			fail("Domain file not found or empty: %s", domainFile)
			return 1
		}
	}
	if _, err := exec.LookPath("go"); err != nil {
		fail("Go is required but was not found in PATH")
		return 1
	}
	// -full turns on every discovery technique at once: the "don't miss
	// anything" mode. Each one can still be tuned with its own flags (-ports,
	// -sw/-uw, -t/-ut...).
	if full {
		active, mutations, fuzzSubs, fuzzUrls, vhost, portScan = true, true, true, true, true, true
	}

	// Passing a custom wordlist is a clear signal of intent, so it enables
	// the corresponding fuzzing stage even without the -fuzz-subs/-fuzz-urls
	// flag.
	if subsWordlistOverride != "" {
		fuzzSubs = true
	}
	if urlsWordlistOverride != "" {
		fuzzUrls = true
	}
	// Asking for all ports or a specific port spec is a clear signal of
	// intent, so it enables the port-scanning stage even without -port-scan.
	if allPorts || portsSpec != "" {
		portScan = true
	}

	timeout, urlTimeout = resolveTimeouts(timeout, timeoutSet, urlTimeout, urlTimeoutSet, active, fuzzSubs, fuzzUrls, vhost)

	repoRoot, err := findRepoRoot()
	if err != nil {
		fail("%v", err)
		return 1
	}

	var subsWordlist, urlsWordlist string
	if fuzzSubs || fuzzUrls || vhost {
		step("Preparing fuzzing wordlists")
		cacheDir := filepath.Join(repoRoot, "oneClick", "wordlists")

		if fuzzSubs || vhost {
			if subsWordlistOverride != "" {
				subsWordlist = subsWordlistOverride
				ok("Using subdomain wordlist -> %s", subsWordlist)
			} else if p, err := ensureWordlist(cacheDir, "subdomains.txt", defaultSubdomainWordlistURL); err != nil {
				warn("Could not prepare subdomain wordlist, subdomain fuzzing/vhost discovery disabled: %v", err)
			} else {
				subsWordlist = p
				ok("Subdomain wordlist ready -> %s", p)
			}
		}

		if fuzzUrls {
			if urlsWordlistOverride != "" {
				urlsWordlist = urlsWordlistOverride
				ok("Using URL wordlist -> %s", urlsWordlist)
			} else if p, err := ensureWordlist(cacheDir, "paths.txt", defaultPathWordlistURL); err != nil {
				warn("Could not prepare URL wordlist, URL fuzzing disabled: %v", err)
			} else {
				urlsWordlist = p
				ok("URL wordlist ready -> %s", p)
			}
		}
	}

	targetName := sanitizeName(domain)
	if targetName == "" {
		targetName = sanitizeName(filepath.Base(domainFile))
	}

	// Results go into the folder you ran oneclick from, so it works the
	// same from any project/engagement directory.
	if outputDir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fail("Could not determine the current directory: %v", err)
			return 1
		}
		outputDir = filepath.Join(cwd, fmt.Sprintf("%s_%s", targetName, time.Now().Format("20060102_150405")))
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		fail("Could not create output directory: %v", err)
		return 1
	}
	if abs, err := filepath.Abs(outputDir); err == nil {
		outputDir = abs
	}

	// st is the resume checkpoint for this output directory: loaded back
	// from a previous run when -resume was given (its Completed phases
	// tell the pipeline below what to skip), or freshly created and
	// immediately saved otherwise, so that even an interruption before
	// any phase finishes can still be resumed with the right config.
	var st *runState
	if resumeDir != "" {
		st, err = loadRunState(outputDir)
		if err != nil {
			fail("Could not load resume state from %s: %v", outputDir, err)
			return 1
		}
		ok("Resuming previous run in %s", outputDir)
	} else {
		st = newRunState(outputDir, runConfig{
			Domain:               domain,
			DomainFile:           domainFile,
			Active:               active,
			Concurrency:          concurrency,
			Timeout:              timeout,
			TimeoutSet:           timeoutSet,
			URLTimeout:           urlTimeout,
			URLTimeoutSet:        urlTimeoutSet,
			FuzzSubs:             fuzzSubs,
			FuzzUrls:             fuzzUrls,
			Mutations:            mutations,
			Vhost:                vhost,
			PortScan:             portScan,
			AllPorts:             allPorts,
			PortsSpec:            portsSpec,
			Live:                 live,
			QuietStages:          quietStages,
			SubsWordlistOverride: subsWordlistOverride,
			UrlsWordlistOverride: urlsWordlistOverride,
			Full:                 full,
		})
		if err := st.save(); err != nil {
			fail("Could not write resume state: %v", err)
			return 1
		}
	}

	// A signal doesn't stop any sub-tool subprocess already running --
	// Ctrl+C delivers SIGINT to this whole foreground process group, so
	// the subprocess dies on its own too -- this just makes sure the user
	// sees how to pick the run back up instead of losing that information
	// when the terminal returns to a bare prompt.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println()
		warn("Interrupted -- progress so far is saved. Resume with:")
		fmt.Printf("  oneclick -resume \"%s\"\n", outputDir)
		os.Exit(130)
	}()

	logPath := filepath.Join(outputDir, "oneclick.log")
	logFile, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		fail("Could not open log file: %v", err)
		return 1
	}
	defer logFile.Close()
	if resumeDir != "" {
		fmt.Fprintf(logFile, "\n=== Resumed at %s ===\n", time.Now().UTC().Format(time.RFC3339))
	}

	inputDomainsPath := filepath.Join(outputDir, "input_domains.txt")
	var rawDomains []string
	if domain != "" {
		for _, d := range strings.Split(domain, ",") {
			d = strings.TrimSpace(d)
			if d != "" {
				rawDomains = append(rawDomains, d)
			}
		}
	} else {
		lines, err := readLines(domainFile)
		if err != nil {
			fail("Could not read domain file: %v", err)
			return 1
		}
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l != "" {
				rawDomains = append(rawDomains, l)
			}
		}
	}
	// Normalize every target to a bare lowercase domain ("https://Example.com/"
	// -> "example.com"). These double as the run's scope: every host any
	// later stage merges into subdomains.txt must be one of them or a
	// subdomain of one, so a loose passive source can't steer the active
	// stages (port scan, 403 probe, crawling, fuzzing) onto hosts outside
	// the program you're testing.
	var scopeRoots []string
	seenRoot := map[string]struct{}{}
	for _, d := range rawDomains {
		r := normalizeRoot(d)
		if r == "" {
			warn("Ignoring invalid target %q", d)
			continue
		}
		if _, dup := seenRoot[r]; dup {
			continue
		}
		seenRoot[r] = struct{}{}
		scopeRoots = append(scopeRoots, r)
	}
	rawDomains = scopeRoots
	if len(rawDomains) == 0 {
		fail("No valid domains found in input")
		return 1
	}
	if err := writeLines(inputDomainsPath, rawDomains); err != nil {
		fail("Could not write input domains: %v", err)
		return 1
	}

	// stageLive gates only the raw, unfiltered stdout/stderr of each
	// sub-tool subprocess (discovery/error logs among it) being mirrored
	// to the terminal. quiet-stages overrides -live for that mirror alone
	// -- oneClick's own stage banners and per-stage summaries (step/ok/
	// warn/logf) are printed directly by this process and always show
	// regardless, and the full raw output always still goes to the log
	// file either way (see runGoTool).
	stageLive := live && !quietStages

	mode, modeShort := "passive (fast)", "passive"
	if active {
		mode, modeShort = "active (deep, slower)", "active"
	}
	fmt.Printf("%soneClick recon pipeline%s\n", bold, reset)
	fmt.Printf("  targets:     %d domain(s)\n", len(rawDomains))
	fmt.Printf("  mode:        %s\n", mode)
	fmt.Printf("  full:        %s\n", onOff(full))
	fmt.Printf("  mutations:   %s\n", onOff(mutations))
	fmt.Printf("  fuzz subs:   %s\n", wordlistStatus(fuzzSubs, subsWordlist))
	fmt.Printf("  fuzz urls:   %s\n", wordlistStatus(fuzzUrls, urlsWordlist))
	fmt.Printf("  vhost:       %s\n", wordlistStatus(vhost, subsWordlist))
	fmt.Printf("  port scan:   %s\n", portScanStatus(portScan, allPorts, portsSpec))
	fmt.Printf("  always on:   DNS resolution, takeover check, 403 check, HTTP probe, robots/sitemap,\n")
	fmt.Printf("               JS analysis, URL intel (params/gf/sensitive files), per-source stats\n")
	fmt.Printf("  live logs:   %s\n", liveLogsStatus(live, quietStages))
	fmt.Printf("  concurrency: %d\n", concurrency)
	fmt.Printf("  timeout:     %ds (normal requests)\n", timeout)
	fmt.Printf("  url timeout: %ds (URL enumeration)\n", urlTimeout)
	fmt.Printf("  output:      %s\n", outputDir)

	subsPath := filepath.Join(outputDir, "subdomains.txt")
	vhostSubsPath := filepath.Join(outputDir, "vhost_subdomains.txt")
	vhostForbiddenPath := filepath.Join(outputDir, "vhost_403.txt")
	forbiddenPath := filepath.Join(outputDir, "403.txt")
	urlsPath := filepath.Join(outputDir, "urls.txt")
	jsPath := filepath.Join(outputDir, "js_urls.txt")
	secretsPath := filepath.Join(outputDir, "secrets.json")
	portsPath := filepath.Join(outputDir, "ports.txt")
	resolvedPath := filepath.Join(outputDir, "resolved.txt")
	ipsPath := filepath.Join(outputDir, "ips.txt")
	cnamesPath := filepath.Join(outputDir, "cnames.txt")
	unresolvedPath := filepath.Join(outputDir, "unresolved.txt")
	dnsRecordsPath := filepath.Join(outputDir, "dns_records.txt")
	takeoverPath := filepath.Join(outputDir, "takeovers.txt")
	danglingPath := filepath.Join(outputDir, "dangling_cnames.txt")
	liveHostsPath := filepath.Join(outputDir, "live_hosts.txt")
	probeTxtPath := filepath.Join(outputDir, "http_probe.txt")
	probeJSONPath := filepath.Join(outputDir, "http_probe.json")
	probeScriptsPath := filepath.Join(outputDir, "probe_scripts.txt")
	jsAnalysisPath := filepath.Join(outputDir, "js_analysis.json")
	jsEndpointsPath := filepath.Join(outputDir, "js_endpoints.txt")
	jsParamsPath := filepath.Join(outputDir, "js_params.txt")
	bucketsPath := filepath.Join(outputDir, "cloud_buckets.txt")
	jsSubsPath := filepath.Join(outputDir, "js_subdomains.txt")
	npmPath := filepath.Join(outputDir, "npm_packages.txt")
	statsTxtPath := filepath.Join(outputDir, "source_stats.txt")
	statsJSONPath := filepath.Join(outputDir, "source_stats.json")

	// Per-source/per-method result counts (see stats.go): SubEnum and
	// URLEnum each write their own report into stats/, oneClick adds its
	// own stages, and everything is merged into source_stats.txt.
	statsDir := filepath.Join(outputDir, "stats")
	if err := os.MkdirAll(statsDir, 0o755); err != nil {
		fail("Could not create %s: %v", statsDir, err)
		return 1
	}
	stats := loadStageStats(statsDir)

	// API keys are configured once, in SubEnum's config.yaml: URLEnum reads
	// the same file through this variable (see URLEnum/pkg/scraper), so its
	// virustotal/alienvault/urlscan sources pick up keys added there.
	toolEnv = []string{"AUTOHUNTING_SHARED_CONFIG=" + filepath.Join(repoRoot, "SubEnum", "cmd", "subenum", "config.yaml")}

	var activeFlag []string
	if active {
		activeFlag = []string{"-active"}
	}
	const totalStages = 11
	stage := func(n int, format string, a ...any) {
		step("[%d/%d] %s", n, totalStages, fmt.Sprintf(format, a...))
	}

	// -------------------------------------------------------------------
	// 1. Subdomain enumeration (SubEnum)
	// -------------------------------------------------------------------
	stage(1, "Subdomain enumeration (passive sources%s)", subEnumExtras(active, fuzzSubs && subsWordlist != "", mutations))
	subEnumRC := 0
	if st.Completed.Subdomains {
		ok("Already completed (resumed), skipping")
	} else {
		// DNS brute-force queries are cheap and parallelize far better than
		// HTTP work (a dead candidate can mean up to 8 sequential resolver
		// round trips), so a wordlist of thousands of candidates needs more
		// concurrency than the default to finish in reasonable time.
		subEnumConcurrency := concurrency
		if fuzzSubs && subsWordlist != "" && subEnumConcurrency < 50 {
			subEnumConcurrency = 50
		}
		subEnumArgs := append([]string{
			"-i", inputDomainsPath,
			"-o", subsPath,
			"-c", strconv.Itoa(subEnumConcurrency),
			"-timeout", strconv.Itoa(timeout),
			"-stats", filepath.Join(statsDir, "subenum.json"),
		}, activeFlag...)
		// subsWordlist is also prepared for -vhost alone, which must NOT
		// imply SubEnum's own DNS brute-force -- only pass -w through when
		// the user actually asked for -fuzz-subs (or -sw, which implies
		// it above).
		if fuzzSubs && subsWordlist != "" {
			subEnumArgs = append(subEnumArgs, "-w", subsWordlist)
		}
		if mutations {
			subEnumArgs = append(subEnumArgs, "-mutations")
		}
		subEnumRC = runGoTool(filepath.Join(repoRoot, "SubEnum", "cmd", "subenum"), subEnumArgs, logFile, stageLive)

		// Always seed the discovered subdomains with the original
		// target(s) so later stages still have something to work with
		// even if enumeration finds nothing, and drop any garbage lines a
		// flaky source may inject.
		if err := mergeSanitizedHostsInScope(inputDomainsPath, subsPath, scopeRoots); err != nil {
			fail("Could not merge subdomain results: %v", err)
			return 1
		}
		if err := st.markDone(func(c *completedPhases) { c.Subdomains = true }); err != nil {
			warn("Could not save resume state: %v", err)
		}
	}
	subsCount := countNonEmptyLines(subsPath)
	if subEnumRC != 0 {
		warn("SubEnum exited with an error (see %s), continuing with %d known host(s)", logPath, subsCount)
	} else {
		ok("Found %d unique subdomain(s) -> %s", subsCount, subsPath)
	}
	printToolStats(filepath.Join(statsDir, "subenum.json"))

	// -------------------------------------------------------------------
	// 2. Virtual host discovery (-vhost)
	// -------------------------------------------------------------------
	// Subdomains found via DNS (passive sources, brute-force, permutation)
	// all require a DNS record to exist. A vhost that's only routed by the
	// server's own config (nginx/Apache/an LB) has no such record and is
	// invisible to every technique above. This probes the target(s)
	// directly over HTTP(S) with the Host header swapped to each wordlist
	// candidate, keeping the same connection target throughout -- the same
	// effect as pinning the domain to an IP in /etc/hosts and fuzzing the
	// Host header, without touching system DNS config.
	vhostCount, vhostForbiddenCount := 0, 0
	if vhost {
		stage(2, "Virtual host discovery")
		if st.Completed.Vhost {
			vhostCount = countNonEmptyLines(vhostSubsPath)
			vhostForbiddenCount = countNonEmptyLines(vhostForbiddenPath)
			subsCount = countNonEmptyLines(subsPath)
			ok("Already completed (resumed), skipping: %d vhost(s), %d 403(s)", vhostCount, vhostForbiddenCount)
		} else {
			start := time.Now()
			var vhostRC int
			vhostRC, vhostCount, vhostForbiddenCount = runVhostFuzz(repoRoot, rawDomains, subsWordlist, subsPath, vhostSubsPath, vhostForbiddenPath, concurrency, timeout, logFile, stageLive)
			subsCount = countNonEmptyLines(subsPath)
			var vhErr error
			if vhostRC != 0 {
				vhErr = fmt.Errorf("vhoster exited with code %d (see oneclick.log)", vhostRC)
				warn("vhost discovery exited with an error (see %s)", logPath)
			} else if vhostCount == 0 {
				ok("No vhosts discovered")
			} else {
				ok("Discovered %d vhost(s) -> %s (merged into %s, now %d total)", vhostCount, vhostSubsPath, subsPath, subsCount)
			}
			if vhostForbiddenCount > 0 {
				ok("%d candidate(s) returned a distinct 403 Forbidden -> %s", vhostForbiddenCount, vhostForbiddenPath)
			}
			stats.found("vhost", "vhost-fuzz", vhostCount, time.Since(start), vhErr)
			stats.found("vhost", "vhost-403", vhostForbiddenCount, time.Since(start), vhErr)
			if err := st.markDone(func(c *completedPhases) { c.Vhost = true }); err != nil {
				warn("Could not save resume state: %v", err)
			}
		}
	} else {
		stage(2, "Virtual host discovery -- off (enable with -vhost or -full)")
		stats.skip("vhost", "vhost-fuzz", "disabled (needs -vhost or -full)")
	}
	// Always leave vhost_subdomains.txt and vhost_403.txt in place (empty
	// if -vhost wasn't used or nothing was found), so they're reliable
	// paths to reference rather than sometimes missing.
	touchFile(vhostSubsPath)
	touchFile(vhostForbiddenPath)

	// -------------------------------------------------------------------
	// 3. DNS resolution + zone records (always)
	// -------------------------------------------------------------------
	// Splits the subdomain list into hosts that resolve right now (and to
	// which IPs/CNAMEs) and stale names, and records the root domains'
	// NS/MX/TXT/DMARC records (SaaS verification tokens and SPF includes
	// regularly reveal third-party services in use).
	stage(3, "DNS resolution (A/AAAA/CNAME) and zone records")
	var dnsResults []hostDNS
	resolvedCount, ipsCount, cnameCount := 0, 0, 0
	{
		start := time.Now()
		hosts, _ := readLines(subsPath)
		dnsResults = resolveAll(hosts, concurrency)
		resolved, ips, cnames, unresolved := dnsOutputs(dnsResults)
		_ = writeLines(resolvedPath, resolved)
		_ = writeLines(ipsPath, ips)
		_ = writeLines(cnamesPath, cnames)
		_ = writeLines(unresolvedPath, unresolved)
		resolvedCount, ipsCount, cnameCount = len(resolved), len(ips), len(cnames)
		var dnsErr error
		if len(dnsResults) > 0 && resolvedCount == 0 {
			dnsErr = fmt.Errorf("none of %d host(s) resolved -- check DNS connectivity", len(dnsResults))
		}
		stats.set("dns", "resolve", resolvedCount, time.Since(start), dnsErr)
		stats.found("dns", "cname", cnameCount, time.Since(start), nil)
		ok("%d/%d host(s) resolve (%d unique IP(s), %d CNAME(s)) -> %s, %s, %s; %d stale -> %s",
			resolvedCount, len(dnsResults), ipsCount, cnameCount, resolvedPath, ipsPath, cnamesPath, len(unresolved), unresolvedPath)

		recStart := time.Now()
		records, recErr := rootDNSRecords(rawDomains)
		_ = writeLines(dnsRecordsPath, records)
		recCount := len(records) - len(rawDomains) // minus the "# root" headers
		stats.set("dns", "zone-records", recCount, time.Since(recStart), recErr)
		if recErr != nil {
			warn("DNS record lookups failed: %v", recErr)
		}
		ok("%d NS/MX/TXT/DMARC record(s) for the root domain(s) -> %s", recCount, dnsRecordsPath)
	}

	// -------------------------------------------------------------------
	// 4. Subdomain takeover check (always)
	// -------------------------------------------------------------------
	stage(4, "Subdomain takeover check (dangling CNAMEs, unclaimed-service fingerprints)")
	takeoverCount, danglingCount := 0, 0
	{
		start := time.Now()
		candidates, dangling := checkTakeovers(dnsResults, concurrency, timeout)
		_ = writeLines(takeoverPath, candidates)
		_ = writeLines(danglingPath, dangling)
		takeoverCount, danglingCount = len(candidates), len(dangling)
		stats.found("takeover", "fingerprints", takeoverCount, time.Since(start), nil)
		stats.found("takeover", "dangling-cname", danglingCount, time.Since(start), nil)
		if takeoverCount > 0 {
			fmt.Printf("%s[!!]%s %d possible subdomain takeover(s) -> %s\n", red, reset, takeoverCount, takeoverPath)
			for _, c := range candidates[:min(len(candidates), 10)] {
				fmt.Printf("     %s\n", c)
			}
		} else {
			ok("No takeover candidates among %d CNAME(s)", cnameCount)
		}
		if danglingCount > 0 {
			ok("%d dangling CNAME(s) (target NXDOMAIN) -> %s", danglingCount, danglingPath)
		}
	}

	// -------------------------------------------------------------------
	// 5. 403 detection (always)
	// -------------------------------------------------------------------
	// A direct probe of the confirmed subdomain list, on each host's own
	// name. Being a confirmed, real subdomain doesn't guarantee its 403 is
	// host-specific signal, though -- a WAF/CDN can 403 every request
	// indiscriminately, and upstream over-collection (e.g. wildcard DNS
	// making unrelated brute-force words all resolve) can hand this stage
	// thousands of "confirmed" hosts that were never really distinct in
	// the first place. So probeSubdomainsForForbidden only reports a 403
	// that's genuinely distinct from whatever the overwhelming majority of
	// other 403s on this run look like (see filterGenericForbidden),
	// mirroring the same reasoning vhost fuzzing's live-control check
	// applies to its own wordlist guesses. Combined with vhost's own
	// (DNS-less) 403 findings and deduped, then merged into
	// subdomains.txt so a 403-gated host gets the same downstream
	// treatment as anything else discovered -- a 403 usually means the
	// host exists and is worth a closer look, not that it doesn't exist.
	stage(5, "Checking for 403 Forbidden across all subdomains")
	forbiddenCount := 0
	if st.Completed.Forbidden {
		forbiddenCount = countNonEmptyLines(forbiddenPath)
		subsCount = countNonEmptyLines(subsPath)
		ok("Already completed (resumed), skipping: %d 403(s)", forbiddenCount)
	} else {
		start := time.Now()
		vhostForbidden, err := readLines(vhostForbiddenPath)
		if err != nil && !os.IsNotExist(err) {
			warn("Could not read %s: %v", vhostForbiddenPath, err)
		}
		allSubs, err := readLines(subsPath)
		if err != nil {
			warn("Could not read %s for 403 probing: %v", subsPath, err)
		}
		directForbidden := probeSubdomainsForForbidden(allSubs, concurrency, timeout)
		combined := sanitizeHostLines(append(vhostForbidden, directForbidden...))
		if err := writeLines(forbiddenPath, combined); err != nil {
			warn("Could not write %s: %v", forbiddenPath, err)
		} else {
			forbiddenCount = len(combined)
		}
		if forbiddenCount > 0 {
			if err := mergeSanitizedHostsInScope(forbiddenPath, subsPath, scopeRoots); err != nil {
				warn("Could not merge 403 hosts into %s: %v", subsPath, err)
			} else {
				subsCount = countNonEmptyLines(subsPath)
			}
			ok("%d subdomain(s) returned 403 Forbidden -> %s (merged into %s, now %d total)", forbiddenCount, forbiddenPath, subsPath, subsCount)
		} else {
			ok("No 403 Forbidden responses found")
		}
		stats.found("403", "403-probe", len(directForbidden), time.Since(start), nil)
		if err := st.markDone(func(c *completedPhases) { c.Forbidden = true }); err != nil {
			warn("Could not save resume state: %v", err)
		}
	}
	touchFile(forbiddenPath)

	// -------------------------------------------------------------------
	// 6. Port scanning (-port-scan)
	// -------------------------------------------------------------------
	// A TCP-connect scan across every discovered subdomain (including any
	// found via vhost discovery). Catches non-web services and
	// non-standard ports that URL enumeration, which only ever looks at
	// http(s) endpoints, would never see. Only "notable" ports (not
	// 80/443/8080/8443, the common web ports already covered elsewhere)
	// are kept, and merged into subdomains.txt as host:port so URL
	// enumeration also targets that specific port.
	portsCount := 0
	portScanRC := 0
	if portScan {
		stage(6, "Port scanning (%s)", portScanStatus(portScan, allPorts, portsSpec))
		if st.Completed.PortScan {
			portsCount = countNonEmptyLines(portsPath)
			subsCount = countNonEmptyLines(subsPath)
			ok("Already completed (resumed), skipping: %d notable open port(s)", portsCount)
		} else {
			start := time.Now()
			var totalPorts int
			portScanRC, totalPorts, portsCount = runPortScan(repoRoot, subsPath, portsPath, portsSpec, allPorts, concurrency, timeout, logFile, stageLive)
			subsCount = countNonEmptyLines(subsPath)
			var psErr error
			if portScanRC != 0 {
				psErr = fmt.Errorf("portScanner exited with code %d (see oneclick.log)", portScanRC)
				warn("portScanner exited with an error (see %s)", logPath)
			} else if portsCount == 0 {
				ok("No notable open ports found (%d total, all on 80/443/8080/8443)", totalPorts)
			} else {
				ok("Found %d notable open port(s) (%d total) -> %s (merged into %s, now %d total)", portsCount, totalPorts, portsPath, subsPath, subsCount)
			}
			stats.set("ports", "open-ports", totalPorts, time.Since(start), psErr)
			stats.found("ports", "notable-ports", portsCount, time.Since(start), psErr)
			if err := st.markDone(func(c *completedPhases) { c.PortScan = true }); err != nil {
				warn("Could not save resume state: %v", err)
			}
		}
	} else {
		stage(6, "Port scanning -- off (enable with -port-scan or -full)")
		stats.skip("ports", "open-ports", "disabled (needs -port-scan or -full)")
	}
	// Always leave ports.txt in place (empty if -port-scan wasn't used or
	// nothing notable was found), so it's a reliable path to reference
	// rather than sometimes missing.
	touchFile(portsPath)

	// -------------------------------------------------------------------
	// 7. HTTP probing (always): live web services, titles, tech
	// -------------------------------------------------------------------
	stage(7, "HTTP probing (live hosts, status, title, server, technologies)")
	liveCount := 0
	if st.Completed.Probe {
		liveCount = countNonEmptyLines(liveHostsPath)
		ok("Already completed (resumed), skipping: %d live web service(s)", liveCount)
	} else {
		start := time.Now()
		hosts, _ := readLines(subsPath)
		results := probeHosts(hosts, concurrency, timeout)
		live, detail, statusCounts, js := probeOutputs(results)
		_ = writeLines(liveHostsPath, live)
		_ = writeLines(probeTxtPath, detail)
		_ = os.WriteFile(probeJSONPath, js, 0o644)
		liveCount = len(live)
		// In-scope <script src> files seen on the probed pages: fed into JS
		// analysis (stage 9) alongside whatever URL enumeration finds.
		scriptSet := map[string]struct{}{}
		for _, r := range results {
			for _, sc := range r.Scripts {
				if u, err := url.Parse(sc); err == nil && inScope(strings.ToLower(u.Hostname()), scopeRoots) {
					scriptSet[sc] = struct{}{}
				}
			}
		}
		scripts := keys(scriptSet)
		_ = writeLines(probeScriptsPath, scripts)
		stats.found("http", "script-tags", len(scripts), time.Since(start), nil)
		ok("%d in-scope <script src> file(s) on live pages -> %s", len(scripts), probeScriptsPath)
		var prErr error
		if len(hosts) > 0 && liveCount == 0 {
			prErr = fmt.Errorf("none of %d host(s) answered HTTP(S)", len(hosts))
		}
		stats.set("http", "http-probe", liveCount, time.Since(start), prErr)
		ok("%d live web service(s) on %d host(s) -> %s (details: %s)", liveCount, len(hosts), liveHostsPath, probeTxtPath)
		if liveCount > 0 {
			logf("status codes: %s", formatStatusCounts(statusCounts))
		}
		if err := st.markDone(func(c *completedPhases) { c.Probe = true }); err != nil {
			warn("Could not save resume state: %v", err)
		}
	}

	// -------------------------------------------------------------------
	// 8. URL enumeration (URLEnum)
	// -------------------------------------------------------------------
	stage(8, "URL enumeration (wayback, commoncrawl, urlscan, OTX, VirusTotal, robots.txt, sitemap.xml%s)", urlEnumExtras(active, urlsWordlist != ""))
	urlEnumRC := 0
	if st.Completed.URLEnum {
		ok("Already completed (resumed), skipping")
	} else {
		urlEnumArgs := append([]string{
			"-i", subsPath, "-subs",
			"-o", urlsPath,
			"-pc", strconv.Itoa(concurrency),
			"-ac", strconv.Itoa(concurrency * 2),
			"-timeout", strconv.Itoa(urlTimeout),
			"-stats", filepath.Join(statsDir, "urlenum.json"),
		}, activeFlag...)
		if urlsWordlist != "" {
			urlEnumArgs = append(urlEnumArgs, "-w", urlsWordlist)
		}
		urlEnumRC = runGoTool(filepath.Join(repoRoot, "URLEnum", "cmd", "URLEnum"), urlEnumArgs, logFile, stageLive)
		if err := st.markDone(func(c *completedPhases) { c.URLEnum = true }); err != nil {
			warn("Could not save resume state: %v", err)
		}
	}

	touchFile(urlsPath)
	touchFile(probeScriptsPath)
	// Add the probe's <script src> files to urls.txt (URLEnum rewrites
	// urls.txt, so this merge happens after it): they're real URLs, and
	// JS analysis below selects its input from urls.txt.
	if added, err := mergeLinesInto(probeScriptsPath, urlsPath); err != nil {
		warn("Could not merge %s into %s: %v", probeScriptsPath, urlsPath, err)
	} else if added > 0 {
		logf("added %d <script src> URL(s) from the HTTP probe to %s", added, urlsPath)
	}
	urlsCount := countNonEmptyLines(urlsPath)
	if urlEnumRC != 0 {
		warn("URLEnum exited with an error (see %s), continuing with %d known URL(s)", logPath, urlsCount)
	} else {
		ok("Found %d unique URL(s) -> %s", urlsCount, urlsPath)
	}
	printToolStats(filepath.Join(statsDir, "urlenum.json"))

	// -------------------------------------------------------------------
	// 9. JS analysis (jsAnalyzer): secrets, endpoints, buckets, subdomains
	// -------------------------------------------------------------------
	// One pass over every JS file extracts everything at once: secrets
	// (grouped by value into secrets.json, as before), plus endpoints,
	// parameter names, cloud buckets, npm package names (dependency-
	// confusion candidates) and subdomains referenced only from JS.
	stage(9, "JS analysis (secrets, endpoints, parameters, cloud buckets, subdomains, npm packages)")
	jsAnalyzerRC := 0
	var jsCount int
	var jsf jsFindings
	jsNewSubs := 0
	if st.Completed.Secrets {
		jsCount = countNonEmptyLines(jsPath)
		ok("Already completed (resumed), skipping -> %s", secretsPath)
		jsf, _ = parseJSAnalysis(jsAnalysisPath, scopeRoots)
	} else {
		start := time.Now()
		if err := filterJSURLs(urlsPath, jsPath); err != nil {
			fail("Could not filter JS URLs: %v", err)
			return 1
		}
		jsCount = countNonEmptyLines(jsPath)
		if jsCount == 0 {
			warn("No JS files found in URLEnum output, skipping JS analysis")
			_ = os.WriteFile(jsAnalysisPath, []byte("[]\n"), 0o644)
		} else {
			logf("Analyzing %d JS file(s)", jsCount)
			jsAnalyzerArgs := []string{
				"-i", jsPath,
				"-o", jsAnalysisPath,
				"-only", "secrets,endpoints,params,cloud,subdomains,npm",
				"-c", strconv.Itoa(concurrency),
				"-timeout", strconv.Itoa(timeout),
			}
			jsAnalyzerRC = runGoTool(filepath.Join(repoRoot, "jsAnalyzer", "cmd"), jsAnalyzerArgs, logFile, stageLive)
			if jsAnalyzerRC != 0 {
				warn("jsAnalyzer exited with an error (see %s)", logPath)
			}
		}
		var parseErr error
		jsf, parseErr = parseJSAnalysis(jsAnalysisPath, scopeRoots)
		if parseErr != nil && jsCount > 0 {
			warn("Could not read %s: %v", jsAnalysisPath, parseErr)
		}
		var jsErr error
		if jsAnalyzerRC != 0 {
			jsErr = fmt.Errorf("jsAnalyzer exited with code %d (see oneclick.log)", jsAnalyzerRC)
		}
		dur := time.Since(start)
		if jsCount == 0 {
			stats.skip("js", "js-files", "no .js URLs found by URL enumeration")
		} else {
			stats.set("js", "js-files", jsCount, dur, nil)
			stats.found("js", "secrets", len(jsf.Secrets), dur, jsErr)
			stats.set("js", "endpoints", len(jsf.Endpoints), dur, jsErr)
			stats.found("js", "parameters", len(jsf.Params), dur, jsErr)
			stats.found("js", "cloud-buckets", len(jsf.Buckets), dur, jsErr)
			stats.found("js", "subdomains", len(jsf.Subdomains), dur, jsErr)
			stats.found("js", "npm-packages", len(jsf.NpmPkgs), dur, jsErr)
		}
		if err := st.markDone(func(c *completedPhases) { c.Secrets = true }); err != nil {
			warn("Could not save resume state: %v", err)
		}
	}
	{
		secrets := jsf.Secrets
		if secrets == nil {
			secrets = []secretGroup{}
		}
		data, _ := json.MarshalIndent(secrets, "", "  ")
		if err := os.WriteFile(secretsPath, append(data, '\n'), 0o644); err != nil {
			fail("Could not write %s: %v", secretsPath, err)
			return 1
		}
		_ = writeLines(jsEndpointsPath, jsf.Endpoints)
		_ = writeLines(jsParamsPath, jsf.Params)
		_ = writeLines(bucketsPath, jsf.Buckets)
		_ = writeLines(npmPath, jsf.NpmPkgs)
		// Subdomains seen only inside JS were never enumerated, probed or
		// crawled: list them separately (and add them to subdomains.txt)
		// so they're not lost -- a re-run, or a manual look, covers them.
		known := map[string]struct{}{}
		if lines, err := readLines(subsPath); err == nil {
			for _, l := range lines {
				known[stripPort(l)] = struct{}{}
			}
		}
		var newSubs []string
		for _, s := range jsf.Subdomains {
			if _, ok := known[s]; !ok {
				newSubs = append(newSubs, s)
			}
		}
		_ = writeLines(jsSubsPath, newSubs)
		jsNewSubs = len(newSubs)
		if jsNewSubs > 0 {
			if err := mergeSanitizedHostsInScope(jsSubsPath, subsPath, scopeRoots); err == nil {
				subsCount = countNonEmptyLines(subsPath)
			}
		}
		ok("%d distinct secret(s) -> %s", len(jsf.Secrets), secretsPath)
		ok("%d endpoint(s) -> %s, %d parameter(s) -> %s", len(jsf.Endpoints), jsEndpointsPath, len(jsf.Params), jsParamsPath)
		ok("%d cloud bucket(s) -> %s, %d npm package(s) -> %s", len(jsf.Buckets), bucketsPath, len(jsf.NpmPkgs), npmPath)
		if jsNewSubs > 0 {
			warn("%d subdomain(s) found only in JS (never enumerated/probed) -> %s (added to %s; re-run or check manually)", jsNewSubs, jsSubsPath, subsPath)
		}
	}

	// -------------------------------------------------------------------
	// 10. URL intelligence: params, gf-style buckets, sensitive files
	// -------------------------------------------------------------------
	stage(10, "URL intelligence (parameters, xss/ssrf/sqli/lfi/redirect/rce/idor candidates, sensitive files)")
	var intelCounts map[string]int
	{
		start := time.Now()
		urls, _ := readLines(urlsPath)
		intel := analyzeURLs(urls)
		intelCounts = writeURLIntel(outputDir, intel)
		dur := time.Since(start)
		stats.found("intel", "parameters", intelCounts["params.txt"], dur, nil)
		stats.found("intel", "urls-with-params", intelCounts["urls_with_params.txt"], dur, nil)
		stats.found("intel", "sensitive-files", intelCounts["sensitive_files.txt"], dur, nil)
		stats.found("intel", "documents", intelCounts["documents.txt"], dur, nil)
		ok("%d parameter name(s) -> params.txt, %d URL(s) with parameters -> urls_with_params.txt", intelCounts["params.txt"], intelCounts["urls_with_params.txt"])
		ok("%d sensitive file(s) -> sensitive_files.txt, %d document(s) -> documents.txt", intelCounts["sensitive_files.txt"], intelCounts["documents.txt"])
		var gfParts []string
		for _, c := range sortedKeys(gfPatterns) {
			gfParts = append(gfParts, fmt.Sprintf("%s=%d", c, intelCounts[filepath.Join("gf", c+".txt")]))
		}
		ok("vulnerability-class candidates -> gf/: %s", strings.Join(gfParts, " "))
	}

	// -------------------------------------------------------------------
	// 11. Categorize: admin.txt / dev.txt / api.txt
	// -------------------------------------------------------------------
	// Always regenerated from the final subdomain and URL lists (cheap, and
	// keeps the files in sync with whatever a resumed run added).
	stage(11, "Categorizing admin, dev/test and API targets")
	adminPath := filepath.Join(outputDir, "admin.txt")
	devPath := filepath.Join(outputDir, "dev.txt")
	apiPath := filepath.Join(outputDir, "api.txt")
	adminCount, devCount, apiCount := writeCategoryFiles(scopeRoots, subsPath, urlsPath, adminPath, devPath, apiPath)
	ok("%d admin-looking host(s)/URL(s) -> %s", adminCount, adminPath)
	ok("%d dev/test/staging-looking host(s)/URL(s) -> %s", devCount, devPath)
	ok("%d API host(s)/URL(s) -> %s", apiCount, apiPath)

	// -------------------------------------------------------------------
	// Results per source / method
	// -------------------------------------------------------------------
	step("Results per source / method")
	entries := writeStatsReport(statsDir, statsTxtPath, statsJSONPath)
	report := renderStats(entries)
	fmt.Print(report)
	fmt.Fprintf(logFile, "\n%s\n", report)
	srcOK, srcEmpty, srcFailed, srcSkipped := statsCounts(entries)

	// -------------------------------------------------------------------
	// Summary
	// -------------------------------------------------------------------
	summaryPath := filepath.Join(outputDir, "SUMMARY.txt")
	summary := fmt.Sprintf(
		"oneClick recon summary\n"+
			"target(s):          %s\n"+
			"mode:               %s\n"+
			"mutations:          %s\n"+
			"fuzz subs:          %s\n"+
			"fuzz urls:          %s\n"+
			"vhost:              %s\n"+
			"port scan:          %s\n"+
			"generated:          %s\n"+
			"subdomains found:   %d   (%s)\n"+
			"  ...via vhost:     %d   (%s)\n"+
			"  ...only in JS:    %d   (%s)\n"+
			"resolving hosts:    %d   (%s)\n"+
			"unique IPs:         %d   (%s)\n"+
			"CNAMEs:             %d   (%s)\n"+
			"TAKEOVER leads:     %d   (%s)\n"+
			"dangling CNAMEs:    %d   (%s)\n"+
			"403 found:          %d   (%s)\n"+
			"  ...via vhost:     %d   (%s)\n"+
			"notable ports:      %d   (%s)\n"+
			"live web services:  %d   (%s, details %s)\n"+
			"urls found:         %d   (%s)\n"+
			"js files found:     %d   (%s)\n"+
			"secrets:            %d   (%s)\n"+
			"js endpoints:       %d   (%s)\n"+
			"cloud buckets:      %d   (%s)\n"+
			"npm packages:       %d   (%s)\n"+
			"parameters:         %d   (params.txt, urls_with_params.txt: %d)\n"+
			"sensitive files:    %d   (sensitive_files.txt)\n"+
			"documents:          %d   (documents.txt)\n"+
			"gf candidates:      %s   (gf/)\n"+
			"admin targets:      %d   (%s)\n"+
			"dev/test targets:   %d   (%s)\n"+
			"api targets:        %d   (%s)\n"+
			"sources/methods:    %d with results, %d empty, %d failed, %d skipped   (%s)\n"+
			"full log:           %s\n",
		strings.Join(rawDomains, ","),
		modeShort,
		onOff(mutations),
		wordlistStatus(fuzzSubs, subsWordlist),
		wordlistStatus(fuzzUrls, urlsWordlist),
		wordlistStatus(vhost, subsWordlist),
		portScanStatus(portScan, allPorts, portsSpec),
		time.Now().UTC().Format(time.RFC3339),
		subsCount, subsPath,
		vhostCount, vhostSubsPath,
		jsNewSubs, jsSubsPath,
		resolvedCount, resolvedPath,
		ipsCount, ipsPath,
		cnameCount, cnamesPath,
		takeoverCount, takeoverPath,
		danglingCount, danglingPath,
		forbiddenCount, forbiddenPath,
		vhostForbiddenCount, vhostForbiddenPath,
		portsCount, portsPath,
		liveCount, liveHostsPath, probeTxtPath,
		urlsCount, urlsPath,
		jsCount, jsPath,
		len(jsf.Secrets), secretsPath,
		len(jsf.Endpoints), jsEndpointsPath,
		len(jsf.Buckets), bucketsPath,
		len(jsf.NpmPkgs), npmPath,
		intelCounts["params.txt"], intelCounts["urls_with_params.txt"],
		intelCounts["sensitive_files.txt"],
		intelCounts["documents.txt"],
		gfSummary(intelCounts),
		adminCount, adminPath,
		devCount, devPath,
		apiCount, apiPath,
		srcOK, srcEmpty, srcFailed, srcSkipped, statsTxtPath,
		logPath,
	)
	if err := os.WriteFile(summaryPath, []byte(summary), 0o644); err != nil {
		fail("Could not write summary: %v", err)
		return 1
	}
	step("Summary")
	fmt.Print(summary)

	step("Done")
	fmt.Printf("Results saved in: %s%s%s\n", bold, outputDir, reset)
	if srcEmpty+srcFailed > 0 {
		warn("%d source(s)/method(s) returned nothing or failed -- see %s and retest them", srcEmpty+srcFailed, statsTxtPath)
	}

	if subEnumRC != 0 || urlEnumRC != 0 || jsAnalyzerRC != 0 || portScanRC != 0 {
		warn("One or more stages reported errors, check %s for details", logPath)
		return 2
	}
	return 0
}

// toolEnv is added to the environment of every sub-tool run by runGoTool.
var toolEnv []string

// subEnumExtras / urlEnumExtras describe the optional techniques enabled
// for a stage, for its banner.
func subEnumExtras(active, bruteforce, mutations bool) string {
	var parts []string
	if active {
		parts = append(parts, "zone transfer")
	}
	if bruteforce {
		parts = append(parts, "DNS brute-force")
	}
	if mutations {
		parts = append(parts, "permutations")
	}
	if len(parts) == 0 {
		return ""
	}
	return " + " + strings.Join(parts, " + ")
}

func urlEnumExtras(active, fuzz bool) string {
	s := ""
	if active {
		s += ", crawling, headless browser"
	}
	if fuzz {
		s += ", path fuzzing"
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func gfSummary(counts map[string]int) string {
	var parts []string
	for _, c := range sortedKeys(gfPatterns) {
		parts = append(parts, fmt.Sprintf("%s=%d", c, counts[filepath.Join("gf", c+".txt")]))
	}
	return strings.Join(parts, " ")
}

// printToolStats prints a one-line-per-source digest of a sub-tool's stats
// report right after that stage, so empty/broken sources show up in the
// terminal while the run is still going, not only in the final report.
func printToolStats(path string) {
	f, err := readStatsFile(path)
	if err != nil {
		return
	}
	var good, bad []string
	for _, e := range f.Entries {
		switch e.Status {
		case statOK, statPartial:
			good = append(good, fmt.Sprintf("%s=%d", e.Source, e.Valid))
		case statEmpty:
			bad = append(bad, e.Source+"(0)")
		case statError:
			bad = append(bad, e.Source+"(failed)")
		}
	}
	if len(good) > 0 {
		logf("per source: %s", strings.Join(good, " "))
	}
	if len(bad) > 0 {
		warn("returned nothing / failed (retest): %s", strings.Join(bad, " "))
	}
}

// runGoTool runs `go run .` in dir with the given args, sending combined
// stdout/stderr to logFile (and, when live is true, also streaming it to
// the terminal as it's produced instead of only being visible in the log
// file afterward), and returns the process exit code (0 on success,
// non-zero on failure, 1 if the process could not even start).
func runGoTool(dir string, args []string, logFile io.Writer, live bool) int {
	fmt.Fprintf(logFile, "\n--- go run . %s (in %s) ---\n", strings.Join(args, " "), dir)
	cmd := exec.Command("go", append([]string{"run", "."}, args...)...)
	cmd.Dir = dir
	if len(toolEnv) > 0 {
		cmd.Env = append(os.Environ(), toolEnv...)
	}
	out := logFile
	if live {
		out = io.MultiWriter(logFile, os.Stdout)
	}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(logFile, "failed to run: %v\n", err)
		return 1
	}
	return 0
}

// findRepoRoot locates the AutoHunting repo root by walking up from the
// current working directory (covers `go run ./oneClick/cmd/oneclick ...`
// invoked from anywhere inside the repo) and, failing that, from this
// source file's own location (covers `cd oneClick/cmd/oneclick && go run .`).
//
// Lookup order:
//  1. $AUTOHUNTING_HOME, if set (explicit override, e.g. after moving the clone)
//  2. the current directory and its parents
//  3. the executable's directory and its parents
//  4. the directory this source file was compiled from -- which is what
//     makes an installed binary (`go install ./oneClick/cmd/oneclick`, then
//     `oneclick ...` from any folder) find the clone it was built from.
func findRepoRoot() (string, error) {
	if home := strings.TrimSpace(os.Getenv("AUTOHUNTING_HOME")); home != "" {
		if root, ok := searchUpwardForRepoRoot(home); ok {
			return root, nil
		}
		return "", fmt.Errorf("AUTOHUNTING_HOME=%s is not an AutoHunting checkout (expected SubEnum, URLEnum, jsAnalyzer, vhosts and portScanner inside it)", home)
	}
	if wd, err := os.Getwd(); err == nil {
		if root, ok := searchUpwardForRepoRoot(wd); ok {
			return root, nil
		}
	}
	if execPath, err := os.Executable(); err == nil {
		if root, ok := searchUpwardForRepoRoot(filepath.Dir(execPath)); ok {
			return root, nil
		}
	}
	if _, file, _, ok := runtime.Caller(0); ok && filepath.IsAbs(file) {
		if root, ok := searchUpwardForRepoRoot(filepath.Dir(file)); ok {
			return root, nil
		}
	}
	return "", fmt.Errorf("could not locate the AutoHunting repo root (expected SubEnum, URLEnum, jsAnalyzer, vhosts and portScanner as siblings); set AUTOHUNTING_HOME to your AutoHunting clone")
}

// absPath makes a user-supplied path absolute relative to the current
// directory ("" stays "").
func absPath(p string) string {
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func searchUpwardForRepoRoot(start string) (string, bool) {
	dir := start
	for {
		if isRepoRoot(dir) {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func isRepoRoot(dir string) bool {
	for _, sub := range []string{"SubEnum", "URLEnum", "jsAnalyzer", "vhosts", "portScanner"} {
		info, err := os.Stat(filepath.Join(dir, sub))
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// hostnameRe accepts a bare hostname or, so notable-port discoveries can
// be merged in as "host:port" and still reach URL enumeration targeting
// that exact port (see runPortScan), one with a trailing :port (1-5
// digits -- an approximation of the 1-65535 range, precise enough for
// sanitizing against injected garbage without a separate numeric check).
var hostnameRe = regexp.MustCompile(
	`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+(:[0-9]{1,5})?$`,
)

// sanitizeHostLines keeps only lines that look like a valid hostname
// (dropping garbage a flaky/blocked source may have injected, such as
// error messages), dedupes, and sorts.
func sanitizeHostLines(lines []string) []string {
	return sanitizeHostLinesInScope(lines, nil)
}

// sanitizeHostLinesInScope is sanitizeHostLines plus a scope filter (see
// inScope; nil roots disables it). Lines are lowercased and stripped of a
// "*." wildcard prefix and trailing dot first, so "API.example.com",
// "api.example.com." and "*.api.example.com" all collapse into one entry
// instead of being kept as duplicates or dropped as invalid.
func sanitizeHostLinesInScope(lines []string, roots []string) []string {
	seen := make(map[string]struct{})
	var hosts []string
	for _, l := range lines {
		l = strings.ToLower(strings.TrimSpace(l))
		l = strings.TrimLeft(l, "*.")
		l = strings.TrimSuffix(l, ".")
		if l == "" || !hostnameRe.MatchString(l) || !inScope(l, roots) {
			continue
		}
		if _, ok := seen[l]; ok {
			continue
		}
		seen[l] = struct{}{}
		hosts = append(hosts, l)
	}
	sort.Strings(hosts)
	return hosts
}

// mergeSanitizedHosts merges inputPath and subsPath, sanitizes the union
// (see sanitizeHostLines), and writes the result back to subsPath.
func mergeSanitizedHosts(inputPath, subsPath string) error {
	return mergeSanitizedHostsInScope(inputPath, subsPath, nil)
}

// mergeSanitizedHostsInScope is mergeSanitizedHosts that also drops every
// host outside roots (nil roots: no scope filtering).
func mergeSanitizedHostsInScope(inputPath, subsPath string, roots []string) error {
	touchFile(subsPath)
	inputLines, err := readLines(inputPath)
	if err != nil {
		return err
	}
	subLines, err := readLines(subsPath)
	if err != nil {
		return err
	}

	hosts := sanitizeHostLinesInScope(append(inputLines, subLines...), roots)
	return writeLines(subsPath, hosts)
}

var (
	jsIncludeRe = regexp.MustCompile(`(?i)\.js([?#].*)?$`)
	jsExcludeRe = regexp.MustCompile(`(?i)\.map([?#]|$)|\.json\.js`)
)

// filterJSURLs mirrors jsAnalyzer/GetJSOnlyCMD.txt: keep URLs that look
// like a .js file, drop source maps and .json.js false positives, dedupe
// and sort.
func filterJSURLs(urlsPath, jsPath string) error {
	lines, err := readLines(urlsPath)
	if err != nil {
		if os.IsNotExist(err) {
			lines = nil
		} else {
			return err
		}
	}

	seen := make(map[string]struct{})
	var jsURLs []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || !jsIncludeRe.MatchString(l) || jsExcludeRe.MatchString(l) {
			continue
		}
		if _, ok := seen[l]; ok {
			continue
		}
		seen[l] = struct{}{}
		jsURLs = append(jsURLs, l)
	}
	sort.Strings(jsURLs)
	return writeLines(jsPath, jsURLs)
}

// wordlistStatus reports the state of one independent fuzzing stage: off
// (not requested), on (a wordlist is ready to use), or unavailable (the
// user asked for it but no wordlist could be prepared -- see warnings
// printed during wordlist preparation).
func wordlistStatus(enabled bool, wordlist string) string {
	switch {
	case !enabled:
		return "off"
	case wordlist != "":
		return "on"
	default:
		return "requested, but unavailable (see warnings above)"
	}
}

// resolveTimeouts applies the "default to 300s under a deep/slow flag,
// unless the user set it explicitly" rule to both timeouts. timeout covers
// every stage except URL enumeration (subdomain enumeration, vhost
// discovery, the 403 check, port scanning, JS secret scanning) and is
// bumped by any of the deep/slow flags. urlTimeout covers URL enumeration
// alone (both its passive and active phases) and is bumped only by the
// flags that actually slow *that* stage down (-active, -fuzz-urls) --
// -fuzz-subs and -vhost don't touch URL enumeration's own workload, so
// they leave urlTimeout at its default.
func resolveTimeouts(timeout int, timeoutSet bool, urlTimeout int, urlTimeoutSet bool, active, fuzzSubs, fuzzUrls, vhost bool) (int, int) {
	if (active || fuzzSubs || fuzzUrls || vhost) && !timeoutSet {
		timeout = 300
	}
	if (active || fuzzUrls) && !urlTimeoutSet {
		urlTimeout = 300
	}
	return timeout, urlTimeout
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// liveLogsStatus describes the -live/-quiet-stages combination: off (the
// default, nothing streams), on (full raw stage output streams), or on
// but quieted (stage banners/summaries only, raw per-item stage output
// suppressed from the terminal -- though always still written in full to
// the log file).
func liveLogsStatus(live, quietStages bool) string {
	switch {
	case !live:
		return "off"
	case quietStages:
		return "on (stage banners/summaries only, see quiet-stages)"
	default:
		return "on"
	}
}

func sanitizeName(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines, scanner.Err()
}

func writeLines(path string, lines []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriter(f)
	for _, l := range lines {
		if _, err := w.WriteString(l + "\n"); err != nil {
			return err
		}
	}
	return w.Flush()
}

func countNonEmptyLines(path string) int {
	lines, err := readLines(path)
	if err != nil {
		return 0
	}
	count := 0
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			count++
		}
	}
	return count
}

// mergeLinesInto appends to dst every non-empty line of src it doesn't
// already contain, keeping dst sorted, and returns how many were added.
func mergeLinesInto(src, dst string) (int, error) {
	add, err := readLines(src)
	if err != nil {
		return 0, err
	}
	have, err := readLines(dst)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	set := make(map[string]struct{}, len(have))
	var out []string
	for _, l := range have {
		if l = strings.TrimSpace(l); l != "" {
			if _, ok := set[l]; !ok {
				set[l] = struct{}{}
				out = append(out, l)
			}
		}
	}
	added := 0
	for _, l := range add {
		if l = strings.TrimSpace(l); l != "" {
			if _, ok := set[l]; !ok {
				set[l] = struct{}{}
				out = append(out, l)
				added++
			}
		}
	}
	if added == 0 {
		return 0, nil
	}
	sort.Strings(out)
	return added, writeLines(dst, out)
}

func touchFile(path string) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		f, err := os.Create(path)
		if err == nil {
			f.Close()
		}
	}
}
