// Command oneclick is AutoHunting's one-command recon pipeline.
//
// Give it a domain (or a file of domains) and it runs, in order:
//
//	subdomains -> address ranges -> DNS -> ports -> HTTP probe -> takeover check
//	-> virtual hosts / origin servers -> API discovery -> URLs -> JS analysis
//	-> follow-up rounds for everything found late -> cloud/package checks
//	-> URL intelligence -> categories -> report
//
// SubEnum, URLEnum, jsAnalyzer and vhoster do the heavy enumeration; DNS,
// port discovery, the HTTP probe and all the analysis run in this process,
// on one shared model of the target, so every stage builds on the previous
// ones and a resumed run continues where it stopped.
//
//	oneclick -d example.com
//	oneclick -d example.com -full
//	oneclick -resume ./example.com_20260909_030405
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
	"github.com/noureldinSAF/AutoHunting/portScanner/scan"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// headerList collects repeated -H flags.
type headerList []string

func (h *headerList) String() string { return strings.Join(*h, "\n") }
func (h *headerList) Set(v string) error {
	if !strings.Contains(v, ":") {
		return fmt.Errorf("header %q is not in \"Name: value\" form", v)
	}
	*h = append(*h, strings.TrimSpace(v))
	return nil
}

// options is what the command line asks for: the persisted run settings
// plus the few things that are not part of them.
type options struct {
	cfg       runConfig
	outputDir string
	resumeDir string
	notify    string
	help      bool
	explicit  []string
}

func parseFlags(args []string) (*options, error) {
	o := &options{}
	c := &o.cfg
	var headers headerList
	fs := flag.NewFlagSet("oneclick", flag.ContinueOnError)
	fs.Usage = usage
	str := func(p *string, def string, names ...string) {
		for _, n := range names {
			fs.StringVar(p, n, def, "")
		}
	}
	boolean := func(p *bool, names ...string) {
		for _, n := range names {
			fs.BoolVar(p, n, false, "")
		}
	}
	integer := func(p *int, def int, names ...string) {
		for _, n := range names {
			fs.IntVar(p, n, def, "")
		}
	}
	str(&c.Domain, "", "d", "domain")
	str(&c.DomainFile, "", "f", "file")
	str(&o.outputDir, "", "o", "output")
	str(&o.resumeDir, "", "r", "resume")
	boolean(&c.Full, "full", "all")
	boolean(&c.Active, "a", "active")
	boolean(&c.Mutations, "mu", "mutations")
	boolean(&c.Recursive, "rc", "recursive")
	boolean(&c.FuzzSubs, "fs", "fuzz-subs")
	boolean(&c.FuzzUrls, "fu", "fuzz-urls")
	str(&c.SubsWordlistOverride, "", "sw", "subs-wordlist")
	str(&c.UrlsWordlistOverride, "", "uw", "urls-wordlist")
	boolean(&c.Vhost, "vh", "vhost")
	integer(&c.VhostMaxTargets, 25, "vhost-max-targets")
	boolean(&c.PortScan, "ps", "port-scan")
	boolean(&c.AllPorts, "ap", "all-ports")
	str(&c.PortsSpec, "", "ports")
	str(&c.WebPorts, "", "web-ports")
	str(&c.ASN, "", "asn")
	str(&c.CIDR, "", "cidr")
	integer(&c.MaxRangeIPs, 4096, "max-range-ips")
	integer(&c.Rounds, 2, "rounds")
	str(&c.Resolvers, "", "resolvers")
	integer(&c.Concurrency, 10, "c", "concurrency")
	integer(&c.Timeout, 60, "t", "timeout")
	integer(&c.URLTimeout, 60, "ut", "url-timeout")
	str(&c.MaxStageTime, "6h", "max-stage-time")
	integer(&c.MaxJS, 0, "max-js")
	integer(&c.JSVersions, 0, "js-versions")
	boolean(&c.JSAll, "js-all")
	fs.Float64Var(&c.Rate, "rate", 0, "")
	fs.Var(&headers, "H", "")
	fs.Var(&headers, "header", "")
	str(&c.UserAgent, "", "ua", "user-agent")
	str(&c.Proxy, "", "proxy")
	str(&c.ExcludeFile, "", "exclude")
	boolean(&c.Related, "related")
	str(&c.GithubOrg, "", "github-org")
	boolean(&c.Nuclei, "nuclei")
	str(&c.NucleiArgs, "", "nuclei-args")
	boolean(&c.VerifySecrets, "verify-secrets")
	boolean(&c.Screenshots, "screenshots")
	str(&c.DiffDir, "", "diff")
	str(&o.notify, "", "notify")
	boolean(&c.Live, "lv", "live")
	boolean(&c.QuietStages, "qs", "quiet-stages")
	boolean(&o.help, "h", "help")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q (a domain goes after -d, and every flag before any stray value)", fs.Arg(0))
	}
	c.Headers = headers.String()
	fs.Visit(func(f *flag.Flag) {
		o.explicit = append(o.explicit, f.Name)
		switch f.Name {
		case "t", "timeout":
			c.TimeoutSet = true
		case "ut", "url-timeout":
			c.URLTimeoutSet = true
		case "max-js":
			c.MaxJSSet = true
		}
	})
	return o, nil
}

// finalize applies the rules that connect flags to each other and checks
// their values. It is not applied to a resumed run: the stored settings
// already went through it.
func (o *options) finalize() error {
	c := &o.cfg
	if c.Domain == "" && c.DomainFile == "" {
		return errors.New("you must provide either -d <domain> or -f <file>")
	}
	if c.Domain != "" && c.DomainFile != "" {
		return errors.New("use either -d or -f, not both")
	}
	// Every sub-tool runs with its working directory inside the repo, not
	// the folder oneclick was launched from, so user-supplied relative paths
	// are resolved now. Absolute paths also keep -resume working from any
	// folder.
	c.DomainFile = absPath(c.DomainFile)
	c.SubsWordlistOverride = absPath(c.SubsWordlistOverride)
	c.UrlsWordlistOverride = absPath(c.UrlsWordlistOverride)
	c.ExcludeFile = absPath(c.ExcludeFile)
	c.DiffDir = absPath(c.DiffDir)

	if c.Domain != "" {
		valid := false
		for _, d := range strings.Split(c.Domain, ",") {
			if normalizeRoot(d) != "" {
				valid = true
			}
		}
		if !valid {
			return fmt.Errorf("no valid domain in -d %q", c.Domain)
		}
	}
	if c.DomainFile != "" {
		if info, err := os.Stat(c.DomainFile); err != nil || info.Size() == 0 {
			return fmt.Errorf("domain file not found or empty: %s", c.DomainFile)
		}
	}
	for _, f := range []struct{ flagName, path string }{{"-sw", c.SubsWordlistOverride}, {"-uw", c.UrlsWordlistOverride}, {"-exclude", c.ExcludeFile}} {
		if f.path == "" {
			continue
		}
		if info, err := os.Stat(f.path); err != nil || info.IsDir() {
			return fmt.Errorf("%s: file not found: %s", f.flagName, f.path)
		}
	}
	if c.DiffDir != "" {
		if info, err := os.Stat(c.DiffDir); err != nil || !info.IsDir() {
			return fmt.Errorf("-diff: not a directory: %s", c.DiffDir)
		}
	}

	// -full turns on every discovery technique at once: the "don't miss
	// anything" mode. Each one can still be tuned with its own flags.
	if c.Full {
		c.Active, c.Mutations, c.Recursive, c.FuzzSubs, c.FuzzUrls, c.Vhost, c.PortScan = true, true, true, true, true, true, true
	}
	// A custom wordlist or a port list is a clear signal of intent: it
	// enables its stage without the stage's own flag.
	if c.SubsWordlistOverride != "" {
		c.FuzzSubs = true
	}
	if c.UrlsWordlistOverride != "" {
		c.FuzzUrls = true
	}
	if c.AllPorts || c.PortsSpec != "" {
		c.PortScan = true
	}
	if c.NucleiArgs != "" {
		c.Nuclei = true
	}

	if c.Concurrency < 1 {
		return errors.New("-c must be at least 1")
	}
	if c.Timeout < 1 || c.URLTimeout < 1 {
		return errors.New("-t and -ut must be at least 1 second")
	}
	if c.Rounds < 0 || c.Rounds > 10 {
		return errors.New("-rounds must be between 0 and 10")
	}
	if c.Rate < 0 {
		return errors.New("-rate cannot be negative")
	}
	if c.VhostMaxTargets < 1 || c.MaxRangeIPs < 1 {
		return errors.New("-vhost-max-targets and -max-range-ips must be at least 1")
	}
	if c.PortsSpec != "" {
		if _, err := scan.ParsePorts(c.PortsSpec); err != nil {
			return fmt.Errorf("-ports: %v", err)
		}
	}
	if c.WebPorts != "" {
		if _, err := scan.ParsePorts(c.WebPorts); err != nil {
			return fmt.Errorf("-web-ports: %v", err)
		}
	}
	if _, err := parseStageTime(c.MaxStageTime); err != nil {
		return fmt.Errorf("-max-stage-time: %v", err)
	}
	if c.Proxy != "" && !strings.Contains(c.Proxy, "://") {
		return errors.New("-proxy must be a URL such as http://127.0.0.1:8080 or socks5://127.0.0.1:1080")
	}
	c.Timeout, c.URLTimeout = resolveTimeouts(c.Timeout, c.TimeoutSet, c.URLTimeout, c.URLTimeoutSet, c.Active, c.FuzzSubs, c.FuzzUrls, c.Vhost)
	return nil
}

// parseWebPorts reads -web-ports; "" selects the default list.
func parseWebPorts(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	return scan.ParsePorts(spec)
}

// parseStageTime reads -max-stage-time: a Go duration ("6h", "90m"), or
// "0"/"off" for no limit.
func parseStageTime(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "0" || s == "off" || s == "none" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%q is not a duration (examples: 6h, 90m, 0 for no limit)", s)
	}
	return d, nil
}

// applyPolicy turns the etiquette flags into the AUTOHUNTING_* environment
// that netx reads -- in this process and, by inheritance, in every tool it
// starts. Values already present in the environment are kept when the flag
// was not given.
func applyPolicy(cfg runConfig, out string) error {
	set := func(name, value string) {
		if value != "" {
			os.Setenv(name, value)
		}
	}
	set("AUTOHUNTING_UA", cfg.UserAgent)
	set("AUTOHUNTING_HEADERS", cfg.Headers)
	set("AUTOHUNTING_PROXY", cfg.Proxy)
	set("AUTOHUNTING_EXCLUDE", cfg.ExcludeFile)
	if cfg.Rate > 0 {
		os.Setenv("AUTOHUNTING_RATE", strconv.FormatFloat(cfg.Rate, 'f', -1, 64))
	}
	// Resolve overrides live in the run directory: the vhost stage adds to
	// them, and a resumed run needs them back. A file the user already set
	// is folded in.
	runFile := filepath.Join(out, "resolve_overrides.txt")
	if user := os.Getenv("AUTOHUNTING_RESOLVE"); user != "" && user != runFile {
		lines, err := readLines(user)
		if err != nil {
			return fmt.Errorf("AUTOHUNTING_RESOLVE: %v", err)
		}
		existing, _ := readLines(runFile)
		if err := writeLines(runFile, uniqueSorted(append(existing, lines...))); err != nil {
			return err
		}
	}
	if _, err := os.Stat(runFile); err == nil {
		os.Setenv("AUTOHUNTING_RESOLVE", runFile)
	} else {
		os.Unsetenv("AUTOHUNTING_RESOLVE")
	}
	netx.Reload()
	return nil
}

// readTargets returns the normalized root domains of the run. They double
// as its scope: every host any stage adds must be one of them or a
// subdomain of one, so a loose source cannot steer the active stages onto
// hosts outside the program being tested.
func readTargets(cfg runConfig) ([]string, error) {
	var raw []string
	if cfg.Domain != "" {
		raw = strings.Split(cfg.Domain, ",")
	} else {
		lines, err := readLines(cfg.DomainFile)
		if err != nil {
			return nil, fmt.Errorf("could not read domain file: %v", err)
		}
		raw = lines
	}
	var roots []string
	seen := map[string]struct{}{}
	for _, d := range raw {
		d = strings.TrimSpace(d)
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		r := normalizeRoot(d)
		if r == "" {
			warn("Ignoring invalid target %q", d)
			continue
		}
		if _, dup := seen[r]; !dup {
			seen[r] = struct{}{}
			roots = append(roots, r)
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("no valid domains found in input")
	}
	return roots, nil
}

// newRunRedactor collects everything that must never reach a log or a
// report: the API keys in the tools' config, proxy credentials, the values
// of credential-carrying headers, the GitHub token, the webhook URL.
func newRunRedactor(repoRoot string, cfg runConfig, notifyURL string) *redactor {
	redact := newRedactor(filepath.Join(repoRoot, "SubEnum", "cmd", "subenum", "config.yaml"))
	redact.add(notifyURL)
	redact.add(os.Getenv("GITHUB_TOKEN"))
	redact.add(os.Getenv("HF_TOKEN"))
	if i := strings.LastIndex(cfg.Proxy, "@"); i > 0 {
		if j := strings.Index(cfg.Proxy, "://"); j >= 0 && j+3 < i {
			redact.add(cfg.Proxy[j+3 : i])
		}
	}
	for _, h := range strings.Split(cfg.Headers, "\n") {
		if name, value, found := strings.Cut(h, ":"); found {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token":
				redact.add(strings.TrimSpace(value))
			}
		}
	}
	return redact
}

func run(args []string) int {
	o, err := parseFlags(args)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fail("%v", err)
		}
		return 1
	}
	if o.help {
		usage()
		return 0
	}

	resuming := o.resumeDir != ""
	var st *runState
	if resuming {
		for _, name := range o.explicit {
			switch name {
			case "resume", "r", "notify":
				continue
			}
			fail("-resume restores the original run's settings automatically; don't combine it with other flags (got -%s)", name)
			return 1
		}
		o.outputDir = absPath(o.resumeDir)
		st, err = loadRunState(o.outputDir)
		if err != nil {
			fail("Could not load resume state from %s: %v", o.resumeDir, err)
			return 1
		}
		o.cfg = st.Config
	} else if err := o.finalize(); err != nil {
		fail("%v", err)
		if o.cfg.Domain == "" && o.cfg.DomainFile == "" {
			usage()
		}
		return 1
	}
	cfg := o.cfg

	repoRoot, err := findRepoRoot()
	if err != nil {
		fail("%v", err)
		return 1
	}
	if _, err := exec.LookPath("go"); err != nil && os.Getenv("AUTOHUNTING_BIN") == "" {
		if _, statErr := os.Stat(filepath.Join(repoRoot, "bin")); statErr != nil {
			fail("Go is required to build the tools on first use and was not found in PATH (or point AUTOHUNTING_BIN at prebuilt binaries)")
			return 1
		}
	}

	roots, err := readTargets(cfg)
	if err != nil {
		fail("%v", err)
		return 1
	}

	// Results go into the folder oneclick was started from, so it works the
	// same from any project/engagement directory.
	if o.outputDir == "" {
		name := sanitizeName(cfg.Domain)
		if name == "" {
			name = sanitizeName(filepath.Base(cfg.DomainFile))
		}
		cwd, err := os.Getwd()
		if err != nil {
			fail("Could not determine the current directory: %v", err)
			return 1
		}
		o.outputDir = filepath.Join(cwd, fmt.Sprintf("%s_%s", name, time.Now().Format("20060102_150405")))
	}
	out := absPath(o.outputDir)
	if !resuming {
		// A directory that already holds a run would mix two runs' results.
		if _, err := os.Stat(filepath.Join(out, stateFileName)); err == nil {
			fail("%s already holds a oneClick run: continue it with -resume, or choose another -o", out)
			return 1
		}
	}
	for _, dir := range []string{out, filepath.Join(out, "stats"), filepath.Join(out, "state")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fail("Could not create output directory: %v", err)
			return 1
		}
	}
	if folder := inSyncedFolder(out); folder != "" {
		warn("The output folder is inside %s. Sync clients lock files while uploading them, and a run rewrites large files many times: that slows the run down and can make saves fail. A folder outside it is better (for example C:\\recon or ~/recon).", folder)
	}
	if resuming {
		ok("Resuming previous run in %s", out)
	} else {
		st = newRunState(out, cfg)
		if err := st.save(); err != nil {
			fail("Could not write resume state: %v", err)
			return 1
		}
	}
	if err := writeLines(filepath.Join(out, "input_domains.txt"), roots); err != nil {
		fail("Could not write input domains: %v", err)
		return 1
	}

	notifyURL := o.notify
	if notifyURL == "" {
		notifyURL = strings.TrimSpace(os.Getenv("ONECLICK_NOTIFY_URL"))
	}
	redact := newRunRedactor(repoRoot, cfg, notifyURL)

	if err := applyPolicy(cfg, out); err != nil {
		fail("%v", err)
		return 1
	}

	logPath := filepath.Join(out, "oneclick.log")
	logFile, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		fail("Could not open log file: %v", err)
		return 1
	}
	defer logFile.Close()
	logW := &redactWriter{w: logFile, r: redact}
	defer logW.Flush()
	if resuming {
		fmt.Fprintf(logW, "\n=== Resumed at %s ===\n", time.Now().UTC().Format(time.RFC3339))
	}

	// Ctrl+C / SIGTERM cancels the run: running tools are stopped (their
	// whole process group, so no headless browser is left behind), the
	// current stage returns without being recorded as done, and the run can
	// be continued with -resume. A second signal exits at once.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println()
		warn("Interrupted -- stopping the current stage (press Ctrl+C again to exit immediately)")
		cancel()
		<-sigCh
		logW.Flush()
		os.Exit(130)
	}()

	// stageLive gates only the raw output of each sub-tool being mirrored to
	// the terminal; oneClick's own stage banners and summaries always show,
	// and the raw output always goes to the log file.
	stageLive := cfg.Live && !cfg.QuietStages
	maxStage, _ := parseStageTime(cfg.MaxStageTime)

	p := &pipeline{
		cfg:        cfg,
		st:         st,
		stats:      loadStageStats(filepath.Join(out, "stats")),
		out:        out,
		repoRoot:   repoRoot,
		logPath:    logPath,
		log:        logW,
		redact:     redact,
		ctx:        ctx,
		roots:      roots,
		stageLive:  stageLive,
		notifyURL:  notifyURL,
		started:    time.Now(),
		stageTotal: pipelineStages,
		resolver:   newDNSResolver(cfg.Resolvers),
	}
	p.tools = newToolRunner(ctx, repoRoot, logW, stageLive, maxStage)
	p.tools.stageCtx = p.sctx
	fmt.Fprintf(logW, "DNS servers: %s (from %s)\n", strings.Join(p.resolver.servers, " "), p.resolver.source)
	p.webPorts, _ = parseWebPorts(cfg.WebPorts)

	cacheDir := filepath.Join(repoRoot, "oneClick", "wordlists")
	p.prepareWordlists(cacheDir)
	if n, err := loadTakeoverFingerprints(cacheDir); err != nil {
		fmt.Fprintf(logW, "takeover fingerprints: using the built-in list (%v)\n", err)
	} else {
		fmt.Fprintf(logW, "takeover fingerprints: %d service(s) loaded from can-i-take-over-xyz\n", n)
	}

	p.printBanner()
	p.watchSkipRequests()
	code := p.run()
	logW.Flush()
	if code == 130 {
		fmt.Println()
		warn("Interrupted -- progress so far is saved. Resume with:")
		fmt.Printf("  oneclick -resume \"%s\"\n", out)
	}
	return code
}

// prepareWordlists downloads (once) or picks the wordlists the enabled
// fuzzing stages need.
func (p *pipeline) prepareWordlists(cacheDir string) {
	c := p.cfg
	if !c.FuzzSubs && !c.FuzzUrls && !c.Vhost {
		return
	}
	step("Preparing fuzzing wordlists")
	if c.FuzzSubs || c.Vhost {
		if c.SubsWordlistOverride != "" {
			p.subsWordlist = c.SubsWordlistOverride
			ok("Using subdomain wordlist -> %s", p.subsWordlist)
		} else if path, err := ensureWordlist(cacheDir, "subdomains.txt", defaultSubdomainWordlistURL); err != nil {
			warn("Could not prepare subdomain wordlist, subdomain fuzzing/vhost discovery disabled: %v", err)
		} else {
			p.subsWordlist = path
			ok("Subdomain wordlist ready -> %s", path)
		}
	}
	if c.FuzzUrls {
		if c.UrlsWordlistOverride != "" {
			p.urlsWordlist = c.UrlsWordlistOverride
			ok("Using URL wordlist -> %s", p.urlsWordlist)
		} else if path, err := ensureWordlist(cacheDir, "paths.txt", defaultPathWordlistURL); err != nil {
			warn("Could not prepare URL wordlist, URL fuzzing disabled: %v", err)
		} else {
			p.urlsWordlist = path
			ok("URL wordlist ready -> %s", path)
		}
	}
}

func (p *pipeline) printBanner() {
	c := p.cfg
	mode := "passive (fast)"
	if c.Active {
		mode = "active (deep, slower)"
	}
	row := func(label, value string) {
		if label != "" {
			label += ":"
		}
		fmt.Printf("  %-14s %s\n", label, value)
	}
	fmt.Printf("%soneClick recon pipeline%s\n", bold, reset)
	row("targets", fmt.Sprintf("%d domain(s): %s", len(p.roots), truncateStr(strings.Join(p.roots, ", "), 100)))
	row("mode", mode)
	row("full", onOff(c.Full))
	row("recursion", onOff(c.Recursive))
	row("mutations", onOff(c.Mutations))
	row("fuzz subs", wordlistStatus(c.FuzzSubs, p.subsWordlist))
	row("fuzz urls", wordlistStatus(c.FuzzUrls, p.urlsWordlist))
	row("vhost/origin", wordlistStatus(c.Vhost, p.subsWordlist))
	row("port scan", portScanStatus(c.PortScan, c.AllPorts, c.PortsSpec))
	if c.ASN != "" || c.CIDR != "" {
		row("ranges", strings.TrimSpace(c.ASN+" "+c.CIDR))
	}
	var extras []string
	for _, e := range []struct {
		name string
		on   bool
	}{{"related domains", c.Related}, {"GitHub leaks", c.GithubOrg != ""}, {"nuclei", c.Nuclei}, {"verify secrets", c.VerifySecrets}, {"screenshots", c.Screenshots}, {"diff", c.DiffDir != ""}, {"notify", p.notifyURL != ""}} {
		if e.on {
			extras = append(extras, e.name)
		}
	}
	if len(extras) > 0 {
		row("extras", strings.Join(extras, ", "))
	}
	set := netx.Settings()
	var policy []string
	if set.Rate > 0 {
		policy = append(policy, fmt.Sprintf("%g req/s per host", set.Rate))
	}
	if len(set.Headers) > 0 {
		policy = append(policy, fmt.Sprintf("%d extra header(s)", len(set.Headers)))
	}
	if set.UserAgent != "" {
		policy = append(policy, "custom User-Agent")
	}
	if set.Proxy != nil {
		policy = append(policy, "proxy "+set.Proxy.Host)
	}
	if n := len(set.ExcludeHosts) + len(set.ExcludeNets); n > 0 {
		policy = append(policy, fmt.Sprintf("%d exclusion(s)", n))
	}
	if len(policy) == 0 {
		policy = []string{"no rate limit, no extra headers, nothing excluded (see -rate, -H, -exclude)"}
	}
	row("target policy", strings.Join(policy, ", "))
	row("always on", "DNS + CNAME chains, web-port sweep, HTTP probe, takeover check, robots/sitemap,")
	row("", "JS analysis + source maps, follow-up rounds, bucket/npm checks, URL intel, report")
	row("live logs", liveLogsStatus(c.Live, c.QuietStages))
	row("concurrency", strconv.Itoa(c.Concurrency))
	row("timeouts", fmt.Sprintf("%ds per request, %ds for URL enumeration, %s per stage", c.Timeout, c.URLTimeout, stageTimeLabel(c.MaxStageTime)))
	row("output", p.out)
	row("controls", "type s + Enter to skip the stage that is running (it keeps what it found), h + Enter for help;")
	row("", "Ctrl+C stops the run, and -resume continues it")
}

func stageTimeLabel(s string) string {
	if d, _ := parseStageTime(s); d > 0 {
		return d.String()
	}
	return "no limit"
}

func usage() {
	fmt.Fprintf(os.Stderr, `%soneClick%s - one command recon pipeline
  subdomains -> address ranges -> DNS -> ports -> HTTP probe -> takeover check -> vhosts/origins
  -> API discovery -> URLs -> JS -> follow-up rounds -> bucket/npm checks -> URL intel -> report

For the "don't miss anything" run, use -full (every discovery technique on):
  oneclick -d example.com -full

Install once (from the AutoHunting repo root), then run from any folder:
  go install ./oneClick/cmd/oneclick
  Results are saved in a <target>_<timestamp> folder inside the folder you run it from.
  (If you move the clone, re-run the install or set AUTOHUNTING_HOME to its path.)

Usage:
  oneclick -d <domain>       Run against a domain (or comma separated domains)
  oneclick -f <file>         Run against a file of domains (one per line, # comments allowed)
  oneclick -resume <dir>     Continue a previous (interrupted or failed) run from its directory

Targets and output:
  -d, -domain <domain>       Target domain(s). They are also the scope: nothing outside them
                             (or their subdomains) is ever resolved, probed or crawled.
  -f, -file <path>           File with target domains
  -o, -output <dir>          Output directory (default: ./<target>_<timestamp>)
  -r, -resume <dir>          Continue a run. Its settings are restored, finished stages are
                             skipped, and DNS/port/probe/JS work continues with what is not
                             covered yet. Only -notify may be combined with it.

Discovery depth:
  -full, -all                -active -mutations -recursive -fuzz-subs -fuzz-urls -vhost
                             -port-scan. Slowest, most complete.
  -a, -active                Active enumeration: zone transfer, crawling, headless browser,
                             API-document discovery (OpenAPI/Swagger/GraphQL/actuators).
  -mu, -mutations            Permutation-based subdomain guessing (dev-api, api2, ...).
  -rc, -recursive            Enumerate again below the subdomains that were found
                             (passive sources and brute-force on a.b.example.com, ...).
  -fs, -fuzz-subs            DNS brute-force with a wordlist (downloaded once, or -sw).
  -fu, -fuzz-urls            Path fuzzing with a wordlist (downloaded once, or -uw).
  -sw, -subs-wordlist <path> Wordlist for subdomain fuzzing and vhost discovery (implies -fs)
  -uw, -urls-wordlist <path> Wordlist for URL fuzzing (implies -fu)
  -vh, -vhost                Virtual-host and origin discovery: asks the target's own web
                             servers (never a CDN's addresses) for names by Host header and
                             SNI -- wordlist names, stale names, and the names that sit behind
                             a CDN. Finds hosts with no DNS record and origin servers that
                             answer directly (CDN/WAF bypass). Names found this way are made
                             reachable for every later stage.
  -vhost-max-targets <n>     How many addresses vhost discovery asks (default 25)
  -ps, -port-scan            TCP port scan of the target's own addresses (top 100 ports; CDN
                             addresses are skipped). Without it, a sweep of the common web
                             ports still runs, so web servers on :8080, :8443, ... are found.
  -ap, -all-ports            Scan all 65535 ports (implies -port-scan)
  -ports <spec>              Scan these ports, e.g. 80,443,8000-8100 (implies -port-scan)
  -web-ports <spec>          Ports of the always-on web-port sweep (default: 29 common ones)
  -asn <AS1234[,..]>         The target's own ASN(s): their prefixes are swept for web servers,
                             whose certificate and PTR names are collected.
  -cidr <cidr[,..]>          Address ranges that belong to the target (same treatment)
  -max-range-ips <n>         Upper limit of addresses looked at from -asn/-cidr (default 4096)
  -rounds <n>                Follow-up rounds: hosts found late (in URLs, JS, certificates)
                             are resolved, probed, crawled and analyzed too (default 2)

Target etiquette (applies to every request sent to the target, by every tool):
  -rate <n>                  At most n requests per second per host
  -H, -header "Name: value"  Extra request header, repeatable (e.g. the bug bounty header a
                             program requires). Stored in the run directory for -resume.
  -ua, -user-agent <ua>      User-Agent (default: a current browser's)
  -proxy <url>               Send target traffic through a proxy (http://, socks5://), e.g.
                             Burp. Port scanning is skipped: it cannot go through a proxy.
  -exclude <file>            Out-of-scope hosts, wildcards, IPs or CIDRs, one per line.
                             Nothing is sent to them.

Optional integrations:
  -related                   Look for other domains of the same owner with DomEnum. They are
                             listed as leads, never tested.
  -github-org <org>          Scan the organisation's public repositories (every commit) for
                             secrets. Needs GITHUB_TOKEN in the environment.
  -verify-secrets            Check found keys against their own API (read-only calls) and
                             mark them valid/invalid. This uses the keys: do it only where
                             the program allows it.
  -nuclei                    Run nuclei on the live services (must be installed)
  -nuclei-args "<args>"      Extra nuclei arguments, e.g. "-severity high,critical"
  -screenshots               Screenshot every live service (needs Chrome/Chromium)
  -diff <previous run dir>   Report what is new since an earlier run (diff.txt, report.html)
  -notify <webhook url>      Post a digest when the run ends (Slack, Discord, Mattermost,
                             Google Chat). Or set ONECLICK_NOTIFY_URL. Never stored or logged.

Performance and output:
  -c, -concurrency <n>       Concurrency used across stages (default 10)
  -t, -timeout <seconds>     Per-request timeout (default 60, 300 with deep flags)
  -ut, -url-timeout <sec>    Timeout of URL enumeration requests (default 60, 300 with
                             -active or -fuzz-urls)
  -max-stage-time <dur>      Stop a tool that runs longer than this and continue with what
                             it found (default 6h; 0 = no limit)
  -max-js <n>                Analyze at most n JS files per run (default: every file). The
                             rest is listed in js_not_analyzed.txt and analyzed next run.
  -js-versions <n>           Analyze at most n versions of each file: the same path with
                             another build hash, cache buster, store id or query (default:
                             every version)
  -js-all                    Ignore -max-js and -js-versions
                             By default every JS file is analyzed, in this order: scripts on
                             live pages, files on live hosts, files known only from archives;
                             every file's first version before any file's second. To stop
                             early, skip the stage (s + Enter): the rest is analyzed in the
                             next round or on -resume.
  -resolvers <ip[,ip..]>     DNS servers to use instead of the system's
  -lv, -live                 Stream the tools' output to the terminal as well as the log
  -qs, -quiet-stages         With -live: only stage banners and summaries
  -h, -help                  Show this help

Always on (no flag needed): DNS with full CNAME chains and CDN detection, zone records and
registration data, the web-port sweep, HTTP probing of every open web port (status, title,
technologies, certificate names, favicon hash), the takeover check (CNAME targets, unclaimed
service pages, dangling names, NS/MX delegations), robots.txt/sitemap.xml, JS analysis with
source maps and archived copies, follow-up rounds, bucket and npm-package checks, URL
intelligence, categories, per-source statistics, the HTML report and the JSON inventory.

While it runs:
  s + Enter                  Skip the stage that is running: it stops, keeps what it found,
                             and the run continues with the next stage (a skipped stage is
                             not run again on -resume). Creating a file named SKIP in the
                             output folder does the same (for runs without a terminal).
                             A tool gets up to 90s to save; s + Enter again stops it at once.
  Ctrl+C                     Stop the run; continue it later with -resume.

What to open first:
  report.html                Everything on one page: findings by priority, hosts, secrets
  SUMMARY.txt                The numbers, with the file behind each
  iis_nemesiis.txt, vuln_findings.txt, vuln_unverified.txt (CVE checks),
  takeovers.txt, origin_ips.txt, secrets.json, cloud_buckets_checked.txt, npm_unclaimed.txt,
  api_docs.txt, 403.txt, admin.txt, dev.txt, api.txt, sensitive_files.txt, gf/
  inventory.json / .jsonl    One record per host (IPs, CNAMEs, ports, services, tags)
  source_stats.txt           What every source and method returned; RETEST marks the ones
                             that returned nothing or failed

API keys go in SubEnum/cmd/subenum/config.yaml (template: config.example.yaml; the file is
not tracked by git). URLEnum reads the same file. Key values are removed from logs and
reports.

Examples:
  oneclick -d example.com
  oneclick -d example.com -full -rate 10 -H "X-Bug-Bounty: yourhandle" -exclude oos.txt
  oneclick -f domains.txt -o results/acme -active -c 20
  oneclick -d example.com -vhost -asn AS64500
  oneclick -d example.com -port-scan -ports 1-1000,8080,8443
  oneclick -d example.com -full -screenshots -nuclei -diff ./example.com_20260901_090000
  oneclick -d example.com -proxy http://127.0.0.1:8080
  oneclick -resume ./example.com_20260909_030405
`, bold, reset)
}
