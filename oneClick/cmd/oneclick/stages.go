package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
	"github.com/noureldinSAF/AutoHunting/oneClick/internal/apidisc"
	"github.com/noureldinSAF/AutoHunting/oneClick/internal/cloudcheck"
	"github.com/noureldinSAF/AutoHunting/oneClick/internal/netrange"
	"github.com/noureldinSAF/AutoHunting/oneClick/internal/registration"
)

// run executes the whole pipeline and returns the process exit code.
func (p *pipeline) run() int {
	p.loadState()
	// Whatever an earlier run found but could not merge reaches the
	// results before any stage uses them.
	p.reconcileOutputs(false)
	steps := []func(){
		p.stageSubdomains,
		p.stageRanges,
		func() { p.hostRound(true); p.reportHostRound() },
		p.stageTakeover,
		p.stageIISCheck,
		p.stageVulnChecks,
		p.stageVhost,
		p.stageAPIDiscovery,
		p.stageURLs,
		func() { p.stageJS() },
		p.stageFollowups,
		p.stageChecks,
		p.stageIntel,
		p.stageCategorize,
		p.stageExtras,
	}
	for _, s := range steps {
		if p.interrupted() {
			return 130
		}
		p.retryMerges()
		s()
		if !p.interrupted() {
			p.refreshCategories()
		}
	}
	p.endStages()
	if p.interrupted() {
		return 130
	}
	return p.stageReport()
}

// pipelineStages is the number of stage banners a run prints.
const pipelineStages = 17

// ---------------------------------------------------------------------
// 1. Subdomain enumeration (SubEnum)
// ---------------------------------------------------------------------

func (p *pipeline) stageSubdomains() {
	subsPath, inputPath := p.path("subdomains.txt"), p.path("input_domains.txt")
	statsFile := filepath.Join(p.out, "stats", "subenum.json")
	bruteforce := p.cfg.FuzzSubs && p.subsWordlist != ""
	p.stage("subdomains", "Subdomain enumeration (passive sources%s)", subEnumExtras(p.cfg.Active, bruteforce, p.cfg.Mutations, p.cfg.Recursive))
	rc := 0
	if p.st.Completed.Subdomains {
		ok("Already completed (resumed), skipping")
	} else {
		// DNS brute-force queries are cheap and parallelize far better than
		// HTTP work, so a wordlist of thousands of candidates needs more
		// concurrency than the default to finish in reasonable time.
		conc := p.cfg.Concurrency
		if bruteforce && conc < 50 {
			conc = 50
		}
		// SubEnum writes to its own file, which is then merged: a re-run
		// after a failure must never wipe hosts later stages added.
		outFile := p.outputFile("subenum_out.txt")
		_ = os.Remove(outFile)   // merged already (see outputFile)
		_ = os.Remove(statsFile) // never report an earlier run's counts as this one's
		args := []string{"-i", inputPath, "-o", outFile, "-c", strconv.Itoa(conc), "-timeout", strconv.Itoa(p.cfg.Timeout), "-stats", statsFile}
		if p.cfg.Active {
			args = append(args, "-active")
		}
		// The wordlist is also prepared for -vhost alone, which must not
		// imply SubEnum's own DNS brute-force.
		if bruteforce {
			args = append(args, "-w", p.subsWordlist)
		}
		if p.cfg.Mutations {
			args = append(args, "-mutations")
		}
		if p.cfg.Recursive {
			args = append(args, "-recursive")
		}
		rc = p.tools.run("subenum", args)
		p.toolRC["SubEnum"] = rc
		touchFile(outFile)
		if added, err := p.mergeOutput(toolOutput{mergeHosts, outFile, subsPath}); err == nil {
			logf("SubEnum returned %d host(s), %d of them new -> %s", countNonEmptyLines(outFile), added, subsPath)
		}
		// Always seed the list with the targets themselves, so later stages
		// have something to work on even if enumeration found nothing.
		_, _ = p.mergeOutput(toolOutput{mergeHosts, inputPath, subsPath})
		if okRC(rc) {
			p.done(func(c *completedPhases) { c.Subdomains = true })
		}
	}
	n := countNonEmptyLines(subsPath)
	if rc == exitSkipped {
		ok("Skipped: continuing with the %d subdomain(s) found so far -> %s", n, subsPath)
	} else if rc != 0 {
		warn("SubEnum did not finish cleanly (exit code %d, see %s): continuing with the %d host(s) it found; -resume will run it again", rc, p.logPath, n)
	} else {
		ok("Found %d unique subdomain(s) -> %s", n, subsPath)
	}
	printToolStats(statsFile)
}

// ---------------------------------------------------------------------
// 2. Address ranges (-asn / -cidr)
// ---------------------------------------------------------------------

// stageRanges looks at the target's own address space: every address in
// the given ASNs/CIDRs gets the web-port sweep, and the names on the TLS
// certificates and in reverse DNS of whatever answers are collected. Names
// in scope join the subdomain list; the addresses themselves become
// candidates for vhost and origin discovery. This finds servers no DNS
// record points at any more.
func (p *pipeline) stageRanges() {
	if p.cfg.ASN == "" && p.cfg.CIDR == "" {
		p.stage("ranges", "Address ranges -- off (give the target's -asn AS1234 or -cidr 198.51.100.0/24)")
		p.stats.skip("ranges", "address-ranges", "disabled (needs -asn or -cidr)")
		return
	}
	p.stage("ranges", "Address ranges (ASN -> prefixes -> live web servers -> certificate and PTR names)")
	if p.st.Completed.Ranges {
		ok("Already completed (resumed), skipping")
		return
	}
	start := time.Now()
	var prefixes []string
	var lookupErr error
	for _, asn := range strings.FieldsFunc(p.cfg.ASN, func(c rune) bool { return c == ',' || c == ' ' }) {
		pf, err := netrange.ASNPrefixes(p.sctx(), asn)
		if err != nil {
			lookupErr = fmt.Errorf("%s: %v", asn, err)
			warn("Could not get the prefixes of %s: %v", asn, err)
			continue
		}
		logf("%s announces %d prefix(es)", asn, len(pf))
		prefixes = append(prefixes, pf...)
	}
	prefixes = append(prefixes, strings.FieldsFunc(p.cfg.CIDR, func(c rune) bool { return c == ',' || c == ' ' })...)
	_ = writeLines(p.path("range_prefixes.txt"), uniqueSorted(prefixes))
	p.stats.set("ranges", "prefixes", len(prefixes), time.Since(start), lookupErr)

	ips, truncated := netrange.Expand(prefixes, p.cfg.MaxRangeIPs)
	if truncated {
		warn("The ranges hold more than %d addresses: only the first %d are looked at (raise -max-range-ips to cover more)", p.cfg.MaxRangeIPs, len(ips))
	}
	var allowed []string
	for _, ip := range ips {
		if !netx.Excluded(ip) {
			allowed = append(allowed, ip)
		}
	}
	if p.checkFakeConnects(); p.fakeConn {
		warn("Finding web servers in the ranges needs port discovery, which this network fakes: skipped")
		allowed = nil
	}
	covered, open := p.ports.sweep(p.sctx(), allowed, p.webPorts, max(p.cfg.Concurrency, 50))
	_ = saveJSON(p.statePath("open_ports.json"), p.ports)
	logf("swept %d address(es): %d open web port(s)", covered, open)
	p.reportTarpits()

	type found struct {
		ip    string
		names []string
	}
	var liveIPs []string
	for _, ip := range allowed {
		if ports, _ := p.ports.httpPortsFor([]string{ip}); len(ports) > 0 {
			liveIPs = append(liveIPs, ip)
		}
	}
	results := make([]found, len(liveIPs))
	sem := make(chan struct{}, max(p.cfg.Concurrency, 20))
	done := make(chan struct{}, len(liveIPs))
	for i, ip := range liveIPs {
		sem <- struct{}{}
		go func(i int, ip string) {
			defer func() { <-sem; done <- struct{}{} }()
			names := netrange.PTR(p.sctx(), ip)
			ports, _ := p.ports.httpPortsFor([]string{ip})
			for _, port := range ports {
				if port == 80 || port == 8080 || port == 8000 {
					continue
				}
				if n, err := netrange.TLSNames(p.sctx(), net.JoinHostPort(ip, strconv.Itoa(port)), 6*time.Second); err == nil {
					names = append(names, n...)
				}
			}
			results[i] = found{ip, uniqueSorted(names)}
		}(i, ip)
	}
	for range liveIPs {
		<-done
	}
	var lines, inScopeNames []string
	for _, f := range results {
		lines = append(lines, f.ip+"  "+strings.Join(f.names, " "))
		for _, n := range f.names {
			if inScope(n, p.roots) {
				inScopeNames = append(inScopeNames, n)
			} else if _, ok := p.related[n]; !ok && hostnameRe.MatchString(n) {
				p.related[n] = f.ip
			}
		}
	}
	_ = writeLines(p.path("range_hosts.txt"), lines)
	p.addExtraIPs(liveIPs)
	added := p.addHosts(inScopeNames)
	p.sum.rangeIPs, p.sum.rangeNames = len(liveIPs), added
	p.stats.set("ranges", "live-web-servers", len(liveIPs), time.Since(start), nil)
	p.stats.found("ranges", "new-hostnames", added, time.Since(start), nil)
	ok("%d address(es) with a web server -> %s; %d new in-scope hostname(s) from their certificates/PTR records", len(liveIPs), p.path("range_hosts.txt"), added)
	if lookupErr == nil && !p.interrupted() {
		p.done(func(c *completedPhases) { c.Ranges = true })
	}
}

// registrationLookup is replaceable so tests stay off the network.
var registrationLookup = registration.Lookup

// registrationData records who registered each root domain (RDAP, then
// whois): registrar, organisation, dates, name servers, contact addresses.
func (p *pipeline) registrationData() {
	start := time.Now()
	var lines []string
	var lastErr error
	got := 0
	for _, root := range p.roots {
		info, err := registrationLookup(p.sctx(), root)
		lines = append(lines, "# "+root)
		if err != nil {
			lastErr = err
			lines = append(lines, "lookup failed: "+err.Error())
			continue
		}
		got++
		lines = append(lines, info.Lines()...)
	}
	_ = writeLines(p.path("whois.txt"), lines)
	p.stats.set("dns", "registration", got, time.Since(start), lastErr)
	if got > 0 {
		ok("registration data for %d root domain(s) -> %s", got, p.path("whois.txt"))
	}
}

// ---------------------------------------------------------------------
// Takeover check
// ---------------------------------------------------------------------

func (p *pipeline) stageTakeover() {
	p.stage("takeover", "Takeover check (CNAME chains, unclaimed-service pages, dangling names, NS/MX)")
	p.takeoverCheck(true)
}

func (p *pipeline) takeoverCheck(verbose bool) {
	start := time.Now()
	candidates, dangling := checkTakeovers(p.sctx(), takeoverInput{DNS: p.sortedDNS(), Probes: p.sortedProbes(), Zones: p.zones, Resolver: p.resolver}, p.cfg.Concurrency)
	_ = writeLines(p.path("takeovers.txt"), candidates)
	_ = writeLines(p.path("dangling_cnames.txt"), dangling)
	p.sum.takeovers, p.sum.dangling = len(candidates), len(dangling)
	p.stats.found("takeover", "takeover-leads", len(candidates), time.Since(start), nil)
	p.stats.found("takeover", "dangling-cname", len(dangling), time.Since(start), nil)

	// Hosts that resolve to an address where nothing listens: when that
	// address is in a cloud provider's pool, the record may point at an
	// instance that was released (and that someone else can be assigned).
	var quiet []string
	checked := 0
	for _, d := range p.sortedDNS() {
		if len(d.IPs) == 0 || d.CDN != "" || d.Override {
			continue
		}
		if ports, known := p.ports.httpPortsFor(d.IPs); !known || len(ports) > 0 {
			continue
		}
		line := d.Host + "  " + strings.Join(d.IPs, ",")
		if checked < 200 {
			checked++
			if names := netrange.PTR(p.sctx(), d.IPs[0]); len(names) > 0 {
				line += "  [ptr:" + names[0] + "]"
				if isCloudPTR(names[0]) {
					line += "  [cloud address: check for a dangling A record]"
				}
			}
		}
		quiet = append(quiet, line)
	}
	_ = writeLines(p.path("no_web_service.txt"), quiet)

	if !verbose {
		return
	}
	if len(candidates) > 0 {
		fmt.Printf("%s[!!]%s %d takeover lead(s) -> %s\n", red, reset, len(candidates), p.path("takeovers.txt"))
		for _, c := range candidates[:min(len(candidates), 10)] {
			fmt.Printf("     %s\n", c)
		}
	} else {
		ok("No takeover leads")
	}
	if len(dangling) > 0 {
		ok("%d dangling CNAME(s) (target NXDOMAIN) -> %s", len(dangling), p.path("dangling_cnames.txt"))
	}
	if len(quiet) > 0 {
		logf("%d host(s) resolve but have no web port open -> %s", len(quiet), p.path("no_web_service.txt"))
	}
}

func isCloudPTR(name string) bool {
	for _, s := range []string{"amazonaws.com", "googleusercontent.com", "cloudapp.azure.com", "cloudapp.net", "linodeusercontent.com", "members.linode.com", "vultrusercontent.com", "vultr.com", "digitalocean.com", "your-server.de", "ovh.net", "scw.cloud", "oraclecloud.com", "contaboserver.net"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------
// NemesIIS check (CVE-2026-142748)
// ---------------------------------------------------------------------

func (p *pipeline) stageIISCheck() {
	p.stage("iischeck", "NemesIIS check (CVE-2026-142748: pre-auth RCE in ASP.NET on IIS)")
	p.iisCheck(true)
}

// iisCheck runs the NemesIIS check on every IIS / ASP.NET service it has
// not checked yet. The stage runs it and so do the later host rounds, so a
// service found late is checked too. A service counts as checked only once
// every request was answered (state/iischeck_done.txt): -resume does not
// send the requests again, and a service that did not answer is retried.
func (p *pipeline) iisCheck(verbose bool) {
	if p.st.wasSkipped("iischeck") {
		if verbose {
			ok("The NemesIIS check was skipped earlier in this run: not running it again")
		}
		return
	}
	start := time.Now()
	donePath, outPath := p.statePath("iischeck_done.txt"), p.path("iis_nemesiis.txt")
	done := readSet(donePath)
	var todo []probeResult
	for _, pr := range p.sortedProbes() {
		if _, seen := done[pr.URL]; !seen && nemIsIIS(pr) {
			todo = append(todo, pr)
		}
	}
	if len(todo) == 0 {
		if verbose {
			ok("No IIS / ASP.NET service left to check (%d confirmed vulnerable) -> %s", countNonEmptyLines(outPath), outPath)
		}
		return
	}
	if verbose {
		logf("checking %d service(s) that show IIS / ASP.NET or hide their Server header", len(todo))
	}
	results := checkNemesIIS(p.sctx(), todo, p.cfg.Concurrency, 15*time.Second)
	var hits, checked []string
	retry := 0
	for _, r := range results {
		switch {
		case r.Vuln:
			hits = append(hits, r.line())
			checked = append(checked, r.URL)
		case r.Complete:
			checked = append(checked, r.URL)
		default:
			retry++
		}
	}
	total, err := mergeServiceLines(outPath, checked, hits)
	if err != nil {
		warn("Could not write %s: %v", outPath, err)
	} else {
		p.markChecked(donePath, checked)
	}
	p.stats.found("iischeck", "cve-2026-142748", total, time.Since(start), err)
	switch {
	case len(hits) > 0:
		fmt.Printf("%s[!!]%s %d service(s) vulnerable to NemesIIS (CVE-2026-142748) -> %s\n", red, reset, len(hits), outPath)
		for _, l := range hits[:min(len(hits), 10)] {
			fmt.Printf("     %s\n", l)
		}
	case verbose:
		ok("No service vulnerable to NemesIIS (%d checked)", len(checked))
	case len(checked) > 0:
		logf("NemesIIS check on %d new service(s): none vulnerable", len(checked))
	}
	p.reportUnchecked("NemesIIS", "iischeck", retry)
}

// reportUnchecked says what happens to services a check could not finish.
func (p *pipeline) reportUnchecked(check, key string, n int) {
	switch {
	case n == 0:
	case p.st.wasSkipped(key):
		logf("%s: %d service(s) not checked (skipped)", check, n)
	default:
		warn("%s: %d service(s) did not answer every request: a later host round or -resume checks them again", check, n)
	}
}

// markChecked adds keys to a check's done-set state file.
func (p *pipeline) markChecked(path string, keys []string) {
	if len(keys) == 0 {
		return
	}
	prev, _ := readLines(path)
	if err := writeLines(path, uniqueSorted(append(prev, keys...))); err != nil {
		warn("Could not save resume state: %v", err)
	}
}

// mergeServiceLines rewrites a result file whose lines start with a URL:
// the lines of the services in replace (their URL is the service URL or a
// page under it) give way to lines, every other line stays. A service not
// in replace only gains lines. It returns the number of lines.
func mergeServiceLines(path string, replace, lines []string) (int, error) {
	have, err := readLines(path)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	gone := make(map[string]struct{}, len(replace))
	for _, s := range replace {
		gone[strings.TrimRight(s, "/")] = struct{}{}
	}
	ofService := func(l string) bool {
		f := strings.Fields(l)
		if len(f) == 0 {
			return false
		}
		u, err := url.Parse(f[0])
		if err != nil || u.Host == "" {
			return false
		}
		_, ok := gone[u.Scheme+"://"+u.Host]
		return ok
	}
	var keep []string
	for _, l := range have {
		if strings.TrimSpace(l) != "" && !ofService(l) {
			keep = append(keep, l)
		}
	}
	out := uniqueSorted(append(keep, lines...))
	return len(out), writeLines(path, out)
}

// ---------------------------------------------------------------------
// CVE checks (Drupal, GeoServer, WordPress, Roundcube, SharePoint, HFS)
// ---------------------------------------------------------------------

func (p *pipeline) stageVulnChecks() {
	p.stage("vulnchecks", "CVE checks: Drupal, GeoServer, WordPress, Roundcube, SharePoint, Rejetto HFS")
	p.vulnCheck(true)
}

// vulnCheck runs the product CVE checks on every live service it has not
// checked yet; like iisCheck it runs again after the later host rounds and
// remembers finished services (state/vulncheck_done.txt).
func (p *pipeline) vulnCheck(verbose bool) {
	if p.st.wasSkipped("vulnchecks") {
		if verbose {
			ok("The CVE checks were skipped earlier in this run: not running them again")
		}
		return
	}
	start := time.Now()
	donePath := p.statePath("vulncheck_done.txt")
	vulnPath, unvPath := p.path("vuln_findings.txt"), p.path("vuln_unverified.txt")
	done := readSet(donePath)
	var todo []probeResult
	for _, pr := range p.sortedProbes() {
		if _, seen := done[pr.URL]; !seen {
			todo = append(todo, pr)
		}
	}
	if len(todo) == 0 {
		if verbose {
			ok("No service left to check (%d vulnerable, %d unverified) -> %s", countNonEmptyLines(vulnPath), countNonEmptyLines(unvPath), vulnPath)
		}
		return
	}
	if verbose {
		logf("checking %d service(s); a verdict needs the version the server itself discloses", len(todo))
	}
	results := checkProducts(p.sctx(), todo, p.cfg.Concurrency, 15*time.Second)
	var vuln, unverified, checked []string
	fixed, retry := 0, 0
	for _, r := range results {
		for _, f := range r.Findings {
			switch f.Verdict {
			case vcVulnerable:
				vuln = append(vuln, f.line())
			case vcUnverified:
				unverified = append(unverified, f.line())
			default:
				fixed++
			}
		}
		if r.Complete {
			checked = append(checked, r.URL)
		} else {
			retry++
		}
	}
	nVuln, err := mergeServiceLines(vulnPath, checked, vuln)
	nUnv, err2 := mergeServiceLines(unvPath, checked, unverified)
	err = errors.Join(err, err2)
	if err != nil {
		warn("Could not write the CVE check results: %v", err)
	} else {
		p.markChecked(donePath, checked)
	}
	p.stats.found("vulnchecks", "cve-vulnerable", nVuln, time.Since(start), err)
	p.stats.found("vulnchecks", "cve-unverified", nUnv, time.Since(start), err)
	if len(vuln) > 0 {
		fmt.Printf("%s[!!]%s %d vulnerable product version(s) -> %s\n", red, reset, len(vuln), vulnPath)
		for _, l := range vuln[:min(len(vuln), 10)] {
			fmt.Printf("     %s\n", l)
		}
	}
	if len(unverified) > 0 {
		warn("%d product(s) found whose version could not be confirmed: check them by hand -> %s", len(unverified), unvPath)
	}
	switch {
	case verbose && len(vuln) == 0:
		ok("No vulnerable product version (%d service(s) checked, %d product(s) found already fixed)", len(checked), fixed)
	case verbose:
		logf("%d product(s) found already fixed", fixed)
	case len(vuln)+len(unverified) == 0 && len(checked) > 0:
		logf("CVE checks on %d new service(s): nothing vulnerable", len(checked))
	}
	p.reportUnchecked("CVE checks", "vulnchecks", retry)
}

// ---------------------------------------------------------------------
// Virtual hosts and origin servers (-vhost)
// ---------------------------------------------------------------------

func (p *pipeline) stageVhost() {
	vhostSubsPath, vhost403Path, originsPath := p.path("vhost_subdomains.txt"), p.path("vhost_403.txt"), p.path("origin_ips.txt")
	defer func() {
		// Always leave these in place (empty if nothing was found), so
		// they're reliable paths to reference rather than sometimes missing.
		touchFile(vhostSubsPath)
		touchFile(vhost403Path)
		touchFile(originsPath)
		p.sum.vhosts, p.sum.vhost403, p.sum.origins = countNonEmptyLines(vhostSubsPath), countNonEmptyLines(vhost403Path), countNonEmptyLines(originsPath)
	}()
	if !p.cfg.Vhost {
		p.stage("vhost", "Virtual hosts and origin servers -- off (enable with -vhost or -full)")
		p.stats.skip("vhost", "vhost-fuzz", "disabled (needs -vhost or -full)")
		return
	}
	p.stage("vhost", "Virtual hosts and origin servers (Host/SNI fuzzing of the target's own addresses)")
	if p.st.Completed.Vhost {
		ok("Already completed (resumed), skipping")
		return
	}
	if p.subsWordlist == "" {
		warn("No subdomain wordlist available, skipping vhost discovery")
		p.stats.skip("vhost", "vhost-fuzz", "no wordlist available")
		return
	}
	words, err := readLines(p.subsWordlist)
	if err != nil {
		warn("Could not read wordlist for vhost discovery: %v", err)
		return
	}
	start := time.Now()
	targets, targetIPs := vhostTargets(p.dns, p.ports, p.extraIPs, p.roots, p.cfg.VhostMaxTargets)
	if len(targets) == 0 {
		reason := "none of the target's addresses is its own web server (all behind a CDN, or no web port open)"
		if p.cfg.Proxy != "" {
			reason = "a proxy is set, so there is no port information to pick targets from"
		}
		warn("Skipping vhost discovery: %s. Give the target's address space with -asn/-cidr to look for origins.", reason)
		p.stats.skip("vhost", "vhost-fuzz", reason)
		return
	}
	candidates := vhostCandidates(words, p.roots, p.dns)
	hostsPath, targetsPath, outBase := p.statePath("vhost_candidates.txt"), p.statePath("vhost_targets.txt"), p.statePath("vhost_results")
	if err := writeLines(hostsPath, candidates); err != nil {
		warn("Could not write vhost candidate file: %v", err)
		return
	}
	if err := writeLines(targetsPath, targets); err != nil {
		warn("Could not write vhost target file: %v", err)
		return
	}
	logf("asking %d address(es) about %d name(s) (wordlist, stale names, CDN-fronted names)", len(targetIPs), len(candidates))
	rc := p.tools.run("vhoster", []string{
		"-hosts", hostsPath,
		"-targets", targetsPath,
		"-output", outBase,
		"-timeout", strconv.Itoa(min(p.cfg.Timeout, vhostRequestTimeoutSeconds)),
		"-concurrency", strconv.Itoa(min(p.cfg.Concurrency, vhostConcurrencyCap)),
		"-silent",
	})
	p.toolRC["vhoster"] = rc
	var vhErr error
	if !okRC(rc) {
		vhErr = fmt.Errorf("vhoster exited with code %d (see oneclick.log)", rc)
		warn("vhost discovery did not finish cleanly (see %s)", p.logPath)
	}
	details, err := readVhostDetails(outBase + "_details.json")
	if err != nil {
		warn("Could not read vhost discovery results: %v", err)
	}
	f := classifyVhostDetails(details, p.dns, p.sortedProbes())

	// DNS-less vhosts: record how to reach them, so every later stage (the
	// probe, crawling, JS analysis) can -- their names resolve nowhere.
	var names, forbidden, detailLines, overrides []string
	seen := map[string]struct{}{}
	for _, d := range f.Vhosts {
		detailLines = append(detailLines, d.line())
		if _, dup := seen[d.Host]; dup {
			continue
		}
		seen[d.Host] = struct{}{}
		names = append(names, d.Host)
		ip := vhostTargetIP(d)
		overrides = append(overrides, d.Host+" "+ip)
		p.dns[d.Host] = &hostDNS{Host: d.Host, IPs: []string{ip}, Override: true}
	}
	for _, d := range f.Forbidden {
		forbidden = append(forbidden, vhostURL(d))
	}
	names = sanitizeHostLinesInScope(names, p.roots)
	_ = writeLines(vhostSubsPath, names)
	_ = writeLines(vhost403Path, uniqueSorted(forbidden))
	_ = writeLines(p.path("vhost_details.txt"), detailLines)
	if len(overrides) > 0 {
		p.addOverrides(overrides)
		_ = saveJSON(p.statePath("dns.json"), p.sortedDNS())
	}
	p.addHosts(names)

	var originLines []string
	confirmed := 0
	for _, d := range f.Origins {
		ip := vhostTargetIP(d)
		state := "candidate"
		if f.Confirmed[d.Host+" "+ip] {
			state = "confirmed: same page as through the CDN"
			confirmed++
		}
		line := fmt.Sprintf("%s -> %s  (%s) [%d]", d.Host, ip, d.Base, d.Status)
		if d.Title != "" {
			line += " [" + d.Title + "]"
		}
		originLines = append(originLines, line+"  "+state)
	}
	sort.Strings(originLines)
	_ = writeLines(originsPath, originLines)

	p.stats.found("vhost", "vhost-fuzz", len(names), time.Since(start), vhErr)
	p.stats.found("vhost", "vhost-403", len(forbidden), time.Since(start), vhErr)
	p.stats.found("vhost", "origin-ips", len(originLines), time.Since(start), vhErr)
	if len(names) > 0 {
		ok("Discovered %d vhost(s) with no DNS record -> %s (details: %s)", len(names), vhostSubsPath, p.path("vhost_details.txt"))
	} else {
		ok("No DNS-less vhosts discovered")
	}
	if len(originLines) > 0 {
		fmt.Printf("%s[!!]%s %d CDN-fronted host(s) answered by one of the target's own addresses (%d confirmed) -> %s\n", red, reset, len(originLines), confirmed, originsPath)
	}
	if len(names) > 0 {
		newHosts, newLive := p.hostRound(false)
		logf("probed the new vhosts: %d host(s), %d live service(s)", newHosts, newLive)
		p.recheckNewServices()
	}
	if okRC(rc) && !p.interrupted() {
		p.done(func(c *completedPhases) { c.Vhost = true })
	}
}

// addOverrides appends "host ip" lines to the run's resolve-override file
// and activates it for this process and every tool started from now on.
func (p *pipeline) addOverrides(lines []string) {
	path := p.path("resolve_overrides.txt")
	existing, _ := readLines(path)
	_ = writeLines(path, uniqueSorted(append(existing, lines...)))
	os.Setenv("AUTOHUNTING_RESOLVE", path)
	netx.Reload()
}

// ---------------------------------------------------------------------
// API discovery (-active)
// ---------------------------------------------------------------------

func (p *pipeline) stageAPIDiscovery() {
	specsPath, endpointsPath := p.path("api_docs.txt"), p.path("api_endpoints.txt")
	defer func() {
		touchFile(specsPath)
		touchFile(endpointsPath)
		p.sum.apiSpecs, p.sum.apiEndpoints = countNonEmptyLines(specsPath), countNonEmptyLines(endpointsPath)
	}()
	if !p.cfg.Active {
		p.stage("api", "API discovery -- off (enable with -active or -full)")
		p.stats.skip("api", "api-docs", "disabled (needs -active or -full)")
		return
	}
	p.stage("api", "API discovery (OpenAPI/Swagger documents, GraphQL endpoints and introspection)")
	if p.st.Completed.APIDisc {
		ok("Already completed (resumed), skipping")
		return
	}
	start := time.Now()
	bases := p.liveURLs()
	findings := apidisc.Discover(p.sctx(), bases, apidisc.Options{Concurrency: p.cfg.Concurrency, Timeout: 10 * time.Second})
	_ = saveJSON(p.path("api_docs.json"), findings)
	var docs, endpoints, methods, foreign, params, graphql []string
	for _, f := range findings {
		line := fmt.Sprintf("[%s] %s [%d]", f.Kind, f.URL, f.Status)
		if f.Title != "" {
			line += " [" + f.Title + "]"
		}
		if len(f.Endpoints) > 0 {
			line += fmt.Sprintf(" [%d endpoint(s)]", len(f.Endpoints))
		}
		docs = append(docs, line)
		params = append(params, f.Params...)
		if strings.HasPrefix(f.Kind, "graphql") {
			graphql = append(graphql, line)
		}
		for _, m := range f.Methods {
			methods = append(methods, m+"  ("+f.URL+")")
		}
		// A document's "servers" may name any host: only endpoints on
		// in-scope hosts are kept as targets.
		for _, e := range f.Endpoints {
			if u, err := url.Parse(e); err == nil && inScope(strings.ToLower(u.Hostname()), p.roots) {
				endpoints = append(endpoints, e)
			} else {
				foreign = append(foreign, e)
			}
		}
	}
	_ = writeLines(specsPath, docs)
	_ = writeLines(endpointsPath, uniqueSorted(endpoints))
	_ = writeLines(p.path("api_methods.txt"), methods)
	_ = writeLines(p.path("api_endpoints_out_of_scope.txt"), uniqueSorted(foreign))
	_ = writeLines(p.path("api_params.txt"), uniqueSorted(params))
	_ = writeLines(p.path("graphql.txt"), graphql)
	p.stats.found("api", "api-docs", len(docs), time.Since(start), nil)
	p.stats.found("api", "api-endpoints", len(uniqueSorted(endpoints)), time.Since(start), nil)
	ok("%d API document(s)/endpoint(s) on %d live service(s) -> %s; %d documented endpoint(s) -> %s", len(docs), len(bases), specsPath, len(uniqueSorted(endpoints)), endpointsPath)
	if len(graphql) > 0 {
		logf("%d GraphQL endpoint(s) -> %s", len(graphql), p.path("graphql.txt"))
	}
	if !p.interrupted() {
		p.done(func(c *completedPhases) { c.APIDisc = true })
	}
}

// ---------------------------------------------------------------------
// URL enumeration (URLEnum)
// ---------------------------------------------------------------------

func (p *pipeline) stageURLs() {
	urlsPath := p.path("urls.txt")
	statsFile := filepath.Join(p.out, "stats", "urlenum.json")
	p.stage("urls", "URL enumeration (wayback, commoncrawl, urlscan, OTX, VirusTotal, robots.txt, sitemap.xml%s)", urlEnumExtras(p.cfg.Active, p.urlsWordlist != ""))
	rc := 0
	if p.st.Completed.URLEnum {
		ok("Already completed (resumed), skipping")
	} else {
		seeds := p.liveURLs()
		rc = p.runURLEnum(seeds, p.path("subdomains.txt"), statsFile, "urlenum_out.txt", true)
		if okRC(rc) {
			p.done(func(c *completedPhases) { c.URLEnum = true })
		}
	}
	touchFile(urlsPath)
	p.mergeIntoURLs()
	p.sum.urls = countNonEmptyLines(urlsPath)
	if rc == exitSkipped {
		ok("Skipped: continuing with the %d URL(s) found so far -> %s", p.sum.urls, urlsPath)
	} else if rc != 0 {
		warn("URLEnum did not finish cleanly (exit code %d, see %s): continuing with %d known URL(s); -resume will run it again", rc, p.logPath, p.sum.urls)
	} else {
		ok("Found %d unique URL(s) -> %s", p.sum.urls, urlsPath)
	}
	printToolStats(statsFile)
}

// runURLEnum runs URLEnum with the given live seeds. The passive sources
// (which work per root domain) only run when passive is set; a follow-up
// round for newly found hosts runs the active methods alone. URLEnum
// writes to state/<outName>, which is merged into urls.txt, never written
// over it (see merge.go).
func (p *pipeline) runURLEnum(seeds []string, hostsFile, statsFile, outName string, passive bool) int {
	seedsFile := p.statePath("urlenum_seeds.txt")
	outFile := p.outputFile(outName)
	_ = writeLines(seedsFile, seeds)
	_ = os.Remove(outFile) // merged already (see outputFile)
	args := []string{
		"-i", hostsFile, "-subs",
		"-o", outFile,
		"-pc", strconv.Itoa(p.cfg.Concurrency),
		"-ac", strconv.Itoa(p.cfg.Concurrency * 2),
		"-timeout", strconv.Itoa(p.cfg.URLTimeout),
		"-seeds", seedsFile,
		"-scope", p.path("input_domains.txt"),
	}
	if statsFile != "" {
		// Never report an earlier run's counts as this one's.
		_ = os.Remove(statsFile)
		args = append(args, "-stats", statsFile)
	}
	if passive {
		args = append(args, "-meta", p.path("urls_meta.jsonl"))
	} else {
		args = append(args, "-no-passive")
	}
	if p.cfg.Active {
		args = append(args, "-active")
	}
	if p.urlsWordlist != "" {
		args = append(args, "-w", p.urlsWordlist)
	}
	rc := p.tools.run("urlenum", args)
	p.toolRC["URLEnum"] = max(p.toolRC["URLEnum"], rc)
	touchFile(outFile)
	if added, err := p.mergeOutput(toolOutput{mergeURLs, outFile, p.path("urls.txt")}); err == nil {
		logf("URLEnum returned %d URL(s), %d of them new -> %s", countNonEmptyLines(outFile), added, p.path("urls.txt"))
	}
	// Remember which seeds have been enumerated (a skip counts: the user
	// chose not to wait for them).
	donePath := p.statePath("urlenum_seeds_done.txt")
	if okRC(rc) {
		prev, _ := readLines(donePath)
		_ = writeLines(donePath, uniqueSorted(append(prev, seeds...)))
	}
	return rc
}

// mergeIntoURLs adds what other stages know to urls.txt (script tags seen
// by the probe, endpoints from API documents) and feeds hosts that only
// appear in URLs back into the subdomain list.
func (p *pipeline) mergeIntoURLs() {
	urlsPath := p.path("urls.txt")
	touchFile(p.path("probe_scripts.txt"))
	if added, err := p.mergeOutput(toolOutput{mergeURLs, p.path("probe_scripts.txt"), urlsPath}); err == nil && added > 0 {
		logf("added %d <script src> URL(s) from the HTTP probe to %s", added, urlsPath)
	}
	// Documented API endpoints without path templates are real URLs too.
	if lines, err := readLines(p.path("api_endpoints.txt")); err == nil {
		var concrete []string
		for _, l := range lines {
			if strings.HasPrefix(l, "http") && !strings.ContainsAny(l, "{} ") {
				concrete = append(concrete, l)
			}
		}
		if len(concrete) > 0 {
			tmp := p.statePath("api_urls.txt")
			_ = writeLines(tmp, concrete)
			_, _ = p.mergeOutput(toolOutput{mergeURLs, tmp, urlsPath})
		}
	}
	hostSet := map[string]struct{}{}
	_ = forEachLine(urlsPath, func(raw string) {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
			hostSet[strings.ToLower(u.Hostname())] = struct{}{}
		}
	})
	if added := p.addHosts(keys(hostSet)); added > 0 {
		logf("%d host(s) seen only in URLs added to %s", added, p.path("subdomains.txt"))
	}
}

// ---------------------------------------------------------------------
// JS analysis (jsAnalyzer)
// ---------------------------------------------------------------------

// stageJS analyzes every JS file not analyzed yet and returns how many it
// handed to jsAnalyzer.
func (p *pipeline) stageJS() int {
	p.stage("js", "JS analysis (secrets, endpoints, parameters, cloud buckets, subdomains, npm packages, source maps)")
	n := p.runJS()
	p.reportJS()
	return n
}

func (p *pipeline) runJS() int {
	jsPath, analysisPath := p.path("js_urls.txt"), p.path("js_analysis.json")
	if err := filterJSURLs(p.path("urls.txt"), jsPath); err != nil {
		fail("Could not filter JS URLs: %v", err)
		return 0
	}
	if _, err := os.Stat(analysisPath); err != nil {
		_ = writeFileAtomic(analysisPath, []byte("[]\n"))
	}
	all, _ := readLines(jsPath)
	// js_done: never handed to jsAnalyzer again (analyzed, failed for
	// good, or set aside by a skip). js_ok: analyzed. js_retry: failed
	// once in a way that may work later.
	donePath, okPath, retryPath := p.statePath("js_done.txt"), p.statePath("js_ok.txt"), p.statePath("js_retry.txt")
	doneSet := readSet(donePath)
	okSet := readSet(okPath)
	if _, err := os.Stat(okPath); err != nil {
		okSet = readSet(donePath) // a run from before js_ok.txt: js_done held the analyzed files
	}
	retrySet := readSet(retryPath)
	var todo []string
	for _, u := range all {
		if _, ok := doneSet[u]; !ok {
			todo = append(todo, u)
		}
	}
	p.sum.jsFiles = len(all)
	if len(todo) == 0 {
		if len(all) == 0 {
			warn("No JS files found, nothing to analyze")
			p.stats.skip("js", "js-files", "no JavaScript URLs found")
		}
		return 0
	}

	perTemplate, maxFiles := jsLimits(p.cfg)
	sel := selectJS(todo, templateCounts(sortedKeys(okSet)), p.jsRank(), perTemplate, maxFiles)
	defer p.writeJSLeftovers(all, okSet)
	if len(sel.Duplicates)+len(sel.OverCap) > 0 {
		logf("%d JS URL(s) not analyzed yet: analyzing %d -- %d are versions over -js-versions %d, %d are over -max-js %d; they are listed in %s",
			len(todo), len(sel.Analyze), len(sel.Duplicates), perTemplate, len(sel.OverCap), maxFiles, p.path("js_not_analyzed.txt"))
	}
	if len(sel.Analyze) == 0 {
		return 0
	}
	start := time.Now()
	logf("Analyzing %d JS file(s)", len(sel.Analyze))
	todoPath, partPath, failedPath := p.statePath("js_todo.txt"), p.statePath("js_part.json"), p.statePath("js_failed_part.txt")
	_ = writeLines(todoPath, sel.Analyze)
	_ = os.Remove(partPath)
	_ = os.Remove(failedPath)
	args := []string{
		"-i", todoPath,
		"-o", partPath,
		"-failed", failedPath,
		"-only", "secrets,endpoints,params,cloud,subdomains,npm",
		"-c", strconv.Itoa(p.cfg.Concurrency),
		// A per-request timeout: the pipeline's "deep" timeout is a budget
		// for whole stages, far too long to wait on one script.
		"-timeout", strconv.Itoa(min(p.cfg.Timeout, 30)),
		// Every file that is gone from the live site gets its archive
		// lookup: no budget (one used to drop the files over it for good
		// after two runs).
		"-archive", "-sourcemaps",
	}
	if p.cfg.VerifySecrets {
		args = append(args, "-verify")
	}
	rc := p.tools.run("jsanalyzer", args)
	p.toolRC["jsAnalyzer"] = max(p.toolRC["jsAnalyzer"], rc)
	switch {
	case rc == exitSkipped:
		ok("JS analysis skipped: keeping what was analyzed so far")
	case rc != 0:
		warn("jsAnalyzer did not finish cleanly (exit code %d, see %s)", rc, p.logPath)
	}
	analyzed, err := mergeJSONArrays(analysisPath, partPath)
	switch {
	case err == nil:
		delete(p.problems, "js:"+partPath)
	case errors.Is(err, fs.ErrNotExist):
		// jsAnalyzer was stopped before it saved anything.
		if rc == 0 {
			warn("jsAnalyzer wrote no results (%s is missing)", partPath)
		}
	default:
		// Nothing is marked analyzed: the files are analyzed again.
		p.problem("js:"+partPath, "Could not add jsAnalyzer's results (%s) to %s: %v. Those files are analyzed again in the next round or run", p.rel(partPath), p.rel(analysisPath), err)
	}
	finished := map[string]struct{}{}
	for _, u := range analyzed {
		okSet[u] = struct{}{}
		doneSet[u] = struct{}{}
		finished[u] = struct{}{}
	}
	// Failures: a permanent one (404, not a script, never archived) is
	// final; a transient one (timeout, 5xx, archive unavailable) gets one
	// more try in the next run.
	failed := readJSFailures(failedPath)
	permanent, retried := 0, 0
	for _, f := range failed {
		finished[f.url] = struct{}{}
		_, again := retrySet[f.url]
		if f.kind == jsFailPermanent || again {
			doneSet[f.url] = struct{}{}
			delete(retrySet, f.url)
			permanent++
		} else {
			retrySet[f.url] = struct{}{}
			retried++
		}
	}
	p.recordJSFailures(failed)
	// Files the run did not get to: after a clean run there are none (but
	// whatever jsAnalyzer dropped as invalid is done too); after a skip
	// they are set aside; after a timeout or an interrupt they are tried
	// again.
	if rc == 0 || rc == exitSkipped {
		for _, u := range sel.Analyze {
			if _, ok := finished[u]; !ok {
				doneSet[u] = struct{}{}
			}
		}
	}
	_ = writeLines(donePath, sortedKeys(doneSet))
	_ = writeLines(okPath, sortedKeys(okSet))
	_ = writeLines(retryPath, sortedKeys(retrySet))
	if len(failed) > 0 {
		logf("%d of %d file(s) could not be analyzed: %d for good (gone, not a script, never archived), %d will be tried once more in the next run -> %s",
			len(failed), len(sel.Analyze), permanent, retried, p.path("js_failed.txt"))
	}
	var jsErr error
	if !okRC(rc) {
		jsErr = fmt.Errorf("jsAnalyzer exited with code %d (see oneclick.log)", rc)
	}
	p.stats.set("js", "js-files", len(okSet), time.Since(start), jsErr)
	if okRC(rc) && !p.interrupted() {
		p.done(func(c *completedPhases) { c.Secrets = true })
	}
	return len(sel.Analyze)
}

// jsRank orders JS URLs for selectJS: a script the HTTP probe saw on a
// live page first, then any file on a live host, then the rest (known only
// from archives, often long gone).
func (p *pipeline) jsRank() func(string) int {
	scripts := readSet(p.path("probe_scripts.txt"))
	live := map[string]bool{}
	for _, r := range p.probes {
		live[r.hostname()] = true
	}
	return func(raw string) int {
		if _, ok := scripts[raw]; ok {
			return 0
		}
		if u, err := url.Parse(raw); err == nil && live[strings.ToLower(u.Hostname())] {
			return 1
		}
		return 2
	}
}

// writeJSLeftovers lists the JS URLs that were not analyzed (yet): more
// versions of analyzed files, files over the cap, files a skip set aside,
// and files that failed.
func (p *pipeline) writeJSLeftovers(all []string, okSet map[string]struct{}) {
	var left []string
	for _, u := range all {
		if _, ok := okSet[u]; !ok {
			left = append(left, u)
		}
	}
	_ = writeLines(p.path("js_not_analyzed.txt"), left)
}

const (
	jsFailPermanent = "permanent"
	jsFailTransient = "transient"
)

type jsFailure struct{ kind, url, err string }

// readJSFailures reads jsAnalyzer's -failed file.
func readJSFailures(path string) []jsFailure {
	lines, _ := readLines(path)
	var out []jsFailure
	for _, l := range lines {
		f := strings.SplitN(l, "\t", 3)
		if len(f) < 2 || f[1] == "" {
			continue
		}
		e := jsFailure{kind: f[0], url: f[1]}
		if len(f) == 3 {
			e.err = f[2]
		}
		out = append(out, e)
	}
	return out
}

// recordJSFailures merges failures into js_failed.txt (one line per URL,
// the latest outcome).
func (p *pipeline) recordJSFailures(failed []jsFailure) {
	if len(failed) == 0 {
		return
	}
	path := p.path("js_failed.txt")
	byURL := map[string]string{}
	if lines, err := readLines(path); err == nil {
		for _, l := range lines {
			if f := strings.SplitN(l, "\t", 3); len(f) >= 2 {
				byURL[f[1]] = l
			}
		}
	}
	for _, f := range failed {
		byURL[f.url] = f.kind + "\t" + f.url + "\t" + f.err
	}
	lines := make([]string, 0, len(byURL))
	for _, u := range sortedKeys(byURL) {
		lines = append(lines, byURL[u])
	}
	_ = writeLines(path, lines)
}

// readSet reads a file of lines into a set (empty when it does not exist).
func readSet(path string) map[string]struct{} {
	set := map[string]struct{}{}
	if lines, err := readLines(path); err == nil {
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" {
				set[l] = struct{}{}
			}
		}
	}
	return set
}

// mergeJSONArrays appends the elements of the JSON array in src to the one
// in dst and returns the "url" of each appended element. A dst that exists
// but cannot be parsed is an error, never silently replaced: it holds every
// earlier analysis.
func mergeJSONArrays(dst, src string) ([]string, error) {
	var have, add []json.RawMessage
	if data, err := os.ReadFile(dst); err == nil {
		if len(strings.TrimSpace(string(data))) > 0 {
			if err := json.Unmarshal(data, &have); err != nil {
				return nil, fmt.Errorf("%s cannot be parsed (%v): not overwriting it", filepath.Base(dst), err)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &add); err != nil {
		return nil, err
	}
	var urls []string
	for _, raw := range add {
		var e struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(raw, &e) == nil && e.URL != "" {
			urls = append(urls, e.URL)
		}
	}
	out, err := json.MarshalIndent(append(have, add...), "", " ")
	if err != nil {
		return nil, err
	}
	return urls, writeFileAtomic(dst, append(out, '\n'))
}

// reportJS turns js_analysis.json into the JS deliverables.
func (p *pipeline) reportJS() {
	jsf, err := parseJSAnalysis(p.path("js_analysis.json"), p.roots)
	if err != nil {
		warn("Could not read %s: %v", p.path("js_analysis.json"), err)
	}
	p.sum.js = jsf
	secrets := jsf.Secrets
	if secrets == nil {
		secrets = []secretGroup{}
	}
	data, _ := json.MarshalIndent(secrets, "", "  ")
	if err := writeFileAtomic(p.path("secrets.json"), append(data, '\n')); err != nil {
		fail("Could not write %s: %v", p.path("secrets.json"), err)
	}
	_ = writeLines(p.path("js_endpoints.txt"), jsf.Endpoints)
	_ = writeLines(p.path("js_params.txt"), jsf.Params)
	_ = writeLines(p.path("cloud_buckets.txt"), jsf.Buckets)
	_ = writeLines(p.path("npm_packages.txt"), jsf.NpmPkgs)
	_ = writeLines(p.path("js_source_files.txt"), jsf.SourceFiles)

	// Subdomains seen only inside JS go back into the subdomain list: the
	// next discovery round resolves, probes and crawls them.
	known := map[string]struct{}{}
	if lines, err := readLines(p.path("subdomains.txt")); err == nil {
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
	if len(newSubs) > 0 {
		prev, _ := readLines(p.path("js_subdomains.txt"))
		_ = writeLines(p.path("js_subdomains.txt"), uniqueSorted(append(prev, newSubs...)))
		p.addHosts(newSubs)
	}
	touchFile(p.path("js_subdomains.txt"))
	p.sum.jsNewSubs = countNonEmptyLines(p.path("js_subdomains.txt"))

	if p.sum.jsFiles > 0 {
		verified := 0
		for _, s := range jsf.Secrets {
			if s.Verified == "valid" {
				verified++
			}
		}
		p.stats.found("js", "secrets", len(jsf.Secrets), 0, nil)
		p.stats.set("js", "endpoints", len(jsf.Endpoints), 0, nil)
		p.stats.found("js", "parameters", len(jsf.Params), 0, nil)
		p.stats.found("js", "cloud-buckets", len(jsf.Buckets), 0, nil)
		p.stats.found("js", "subdomains", len(jsf.Subdomains), 0, nil)
		p.stats.found("js", "npm-packages", len(jsf.NpmPkgs), 0, nil)
		p.stats.found("js", "source-map-files", len(jsf.SourceFiles), 0, nil)
		if p.cfg.VerifySecrets {
			p.stats.found("js", "verified-secrets", verified, 0, nil)
		}
	}
	ok("%d distinct secret(s) -> %s", len(jsf.Secrets), p.path("secrets.json"))
	ok("%d endpoint(s) -> %s, %d parameter(s) -> %s", len(jsf.Endpoints), p.path("js_endpoints.txt"), len(jsf.Params), p.path("js_params.txt"))
	ok("%d cloud bucket(s) -> %s, %d npm package(s) -> %s", len(jsf.Buckets), p.path("cloud_buckets.txt"), len(jsf.NpmPkgs), p.path("npm_packages.txt"))
	if len(newSubs) > 0 {
		logf("%d subdomain(s) found only in JS added to %s", len(newSubs), p.path("subdomains.txt"))
	}
}

// ---------------------------------------------------------------------
// Follow-up rounds: everything found late goes through the pipeline too
// ---------------------------------------------------------------------

// stageFollowups closes the loop. URL enumeration and JS analysis find
// hosts that subdomain enumeration never saw; without this they would only
// be listed. Each round resolves, sweeps and probes the new hosts, runs the
// active URL methods on the new live services and analyzes the new JS
// files -- until a round finds nothing new, or the round limit is reached.
func (p *pipeline) stageFollowups() {
	p.stage("followups", "Follow-up rounds for hosts found by later stages (up to %d)", p.cfg.Rounds)
	start := time.Now()
	rounds := 0
	for round := p.st.Completed.Followups; round < p.cfg.Rounds && !p.stopping(); round++ {
		p.retryMerges()
		newHosts, newLive := p.hostRound(false)
		doneSeeds := map[string]struct{}{}
		if lines, err := readLines(p.statePath("urlenum_seeds_done.txt")); err == nil {
			for _, l := range lines {
				doneSeeds[l] = struct{}{}
			}
		}
		var seeds []string
		for _, u := range p.liveURLs() {
			if _, ok := doneSeeds[u]; !ok {
				seeds = append(seeds, u)
			}
		}
		if newHosts == 0 && len(seeds) == 0 {
			break
		}
		rounds++
		logf("round %d: %d new host(s), %d new live service(s), %d service(s) not yet enumerated", round+1, newHosts, newLive, len(seeds))
		rc := 0
		if len(seeds) > 0 {
			hostsFile := p.statePath("followup_hosts.txt")
			var hosts []string
			for _, s := range seeds {
				if u, err := url.Parse(s); err == nil {
					hosts = append(hosts, u.Hostname())
				}
			}
			_ = writeLines(hostsFile, uniqueSorted(hosts))
			roundStats := filepath.Join(p.out, "stats", fmt.Sprintf("urlenum_round%d.json", round+1))
			rc = p.runURLEnum(seeds, hostsFile, roundStats, fmt.Sprintf("urlenum_round%d_out.txt", round+1), false)
			p.mergeIntoURLs()
			printToolStats(roundStats)
		}
		p.refreshCategories()
		if p.stopping() {
			break
		}
		p.runJS()
		p.reportJS()
		p.refreshCategories()
		if okRC(rc) && !p.interrupted() {
			p.done(func(c *completedPhases) { c.Followups = round + 1 })
		}
	}
	if p.skipped() {
		ok("Follow-up rounds skipped: keeping what they found so far")
		p.done(func(c *completedPhases) { c.Followups = p.cfg.Rounds })
	}
	p.sum.followups = rounds
	p.sum.urls = countNonEmptyLines(p.path("urls.txt"))

	// What is still unprocessed when the rounds run out is listed, not lost.
	var left []string
	if hosts, err := readLines(p.path("subdomains.txt")); err == nil {
		for _, h := range hosts {
			if _, ok := p.dns[stripPort(h)]; !ok {
				left = append(left, h)
			}
		}
	}
	_ = writeLines(p.path("unprocessed_hosts.txt"), left)
	p.sum.unprocessed = len(left)
	p.stats.found("urls", "follow-up-rounds", rounds, time.Since(start), nil)
	switch {
	case len(left) > 0:
		warn("%d host(s) were found in the last round and not processed -> %s (raise -rounds, or run again)", len(left), p.path("unprocessed_hosts.txt"))
	case rounds == 0:
		ok("Nothing new to follow up")
	default:
		ok("%d follow-up round(s): the host list is stable (%d URL(s) now)", rounds, p.sum.urls)
	}
	// Later rounds may have added hosts: refresh the takeover check and
	// run the CVE checks on the new services.
	if rounds > 0 {
		p.takeoverCheck(false)
		p.recheckNewServices()
	}
}

// recheckNewServices runs the NemesIIS and product CVE checks on services
// found after their stages ran (vhosts, follow-up rounds).
func (p *pipeline) recheckNewServices() {
	if p.stopping() {
		return // the stage was skipped: -resume checks them in their own stages
	}
	p.iisCheck(false)
	p.vulnCheck(false)
}

// ---------------------------------------------------------------------
// Cloud storage and package checks
// ---------------------------------------------------------------------

func (p *pipeline) stageChecks() {
	p.stage("checks", "Cloud storage and package checks (bucket listing/ownership, unclaimed npm packages)")
	start := time.Now()
	refs := append([]string(nil), p.sum.js.Buckets...)
	for _, d := range p.dns {
		for _, hop := range d.Chain {
			if _, _, ok := cloudcheck.ParseBucket(hop); ok {
				refs = append(refs, hop)
			}
		}
	}
	refs = uniqueSorted(refs)
	var bucketLines []string
	open := 0
	if len(refs) > 0 {
		for _, b := range cloudcheck.CheckBuckets(p.sctx(), refs, cloudcheck.Options{Concurrency: p.cfg.Concurrency, Timeout: 15 * time.Second}) {
			line := fmt.Sprintf("[%s] %s %s  %s", b.Status, b.Provider, b.Name, b.URL)
			if b.Detail != "" {
				line += "  (" + b.Detail + ")"
			}
			// Azure answers 404 for a private container as well as for a
			// missing one: only a missing storage account is claimable.
			if b.Status == "not-found" && strings.Contains(b.Detail, "the account exists") {
				line = strings.Replace(line, "[not-found]", "[exists-or-private]", 1)
				bucketLines = append(bucketLines, line)
				continue
			}
			bucketLines = append(bucketLines, line)
			if b.Status == "public-listing" || b.Status == "public-acl" || b.Status == "not-found" {
				open++
			}
		}
		sort.Strings(bucketLines)
	}
	_ = writeLines(p.path("cloud_buckets_checked.txt"), bucketLines)
	p.sum.bucketsOpen = open
	if len(refs) == 0 {
		p.stats.skip("checks", "cloud-buckets", "no bucket references found")
	} else {
		p.stats.found("checks", "cloud-buckets", open, time.Since(start), nil)
	}

	npmStart := time.Now()
	var npmLines []string
	if len(p.sum.js.NpmPkgs) > 0 {
		for _, pkg := range cloudcheck.CheckNpm(p.sctx(), p.sum.js.NpmPkgs, cloudcheck.Options{Concurrency: 5, Timeout: 15 * time.Second}) {
			if pkg.Status == "unclaimed" || pkg.Status == "scope-unclaimed" {
				line := fmt.Sprintf("[%s] %s", pkg.Status, pkg.Name)
				if pkg.Detail != "" {
					line += "  (" + pkg.Detail + ")"
				}
				npmLines = append(npmLines, line)
			}
		}
		sort.Strings(npmLines)
		p.stats.found("checks", "npm-unclaimed", len(npmLines), time.Since(npmStart), nil)
	} else {
		p.stats.skip("checks", "npm-unclaimed", "no npm package names found in JS")
	}
	_ = writeLines(p.path("npm_unclaimed.txt"), npmLines)
	p.sum.npmUnclaimed = len(npmLines)

	if open > 0 {
		fmt.Printf("%s[!!]%s %d bucket(s) listable, world-readable or unclaimed -> %s\n", red, reset, open, p.path("cloud_buckets_checked.txt"))
	} else {
		ok("%d bucket reference(s) checked, none open or unclaimed -> %s", len(refs), p.path("cloud_buckets_checked.txt"))
	}
	if len(npmLines) > 0 {
		fmt.Printf("%s[!!]%s %d npm package name(s) referenced in JS are not on the public registry (dependency confusion) -> %s\n", red, reset, len(npmLines), p.path("npm_unclaimed.txt"))
	} else {
		ok("%d npm package name(s) checked, none unclaimed", len(p.sum.js.NpmPkgs))
	}
}

// ---------------------------------------------------------------------
// URL intelligence and categories
// ---------------------------------------------------------------------

func (p *pipeline) stageIntel() {
	p.stage("intel", "URL intelligence (parameters, xss/ssrf/sqli/lfi/redirect/rce/idor candidates, sensitive files)")
	start := time.Now()
	urls, _ := readLines(p.path("urls.txt"))
	intel := analyzeURLs(urls)
	counts := writeURLIntel(p.out, intel)
	p.sum.intel = counts
	dur := time.Since(start)
	p.stats.found("intel", "parameters", counts["params.txt"], dur, nil)
	p.stats.found("intel", "urls-with-params", counts["urls_with_params.txt"], dur, nil)
	p.stats.found("intel", "sensitive-files", counts["sensitive_files.txt"], dur, nil)
	p.stats.found("intel", "documents", counts["documents.txt"], dur, nil)
	ok("%d parameter name(s) -> params.txt, %d URL(s) with parameters -> urls_with_params.txt", counts["params.txt"], counts["urls_with_params.txt"])
	ok("%d sensitive file(s) -> sensitive_files.txt, %d document(s) -> documents.txt", counts["sensitive_files.txt"], counts["documents.txt"])
	ok("vulnerability-class candidates -> gf/: %s", gfSummary(counts))
}

func (p *pipeline) stageCategorize() {
	// Always regenerated from the final subdomain and URL lists (cheap, and
	// keeps the files in sync with whatever a resumed run added).
	p.stage("categorize", "Categorizing admin, dev/test and API targets")
	adminPath, devPath, apiPath := p.path("admin.txt"), p.path("dev.txt"), p.path("api.txt")
	p.catSig = ""
	p.refreshCategories()
	ok("%d admin-looking host(s)/URL(s) -> %s", p.sum.admin, adminPath)
	ok("%d dev/test/staging-looking host(s)/URL(s) -> %s", p.sum.dev, devPath)
	ok("%d API host(s)/URL(s) -> %s", p.sum.api, apiPath)
}

// refreshCategories rewrites admin.txt, dev.txt and api.txt from the
// current subdomain and URL lists, when either changed since the last
// time. It runs after every stage that can add to them (and after each
// follow-up round), so the files exist and are useful from the first
// stage on -- not only once a run of many hours reaches the end.
func (p *pipeline) refreshCategories() {
	subsPath, urlsPath := p.path("subdomains.txt"), p.path("urls.txt")
	sig := fileSignature(subsPath) + "|" + fileSignature(urlsPath)
	if sig == p.catSig {
		return
	}
	p.catSig = sig
	before := [3]int{p.sum.admin, p.sum.dev, p.sum.api}
	p.sum.admin, p.sum.dev, p.sum.api = writeCategoryFiles(p.roots, subsPath, urlsPath, p.path("admin.txt"), p.path("dev.txt"), p.path("api.txt"))
	if now := [3]int{p.sum.admin, p.sum.dev, p.sum.api}; now != before && p.stageNo < p.stageTotal-1 {
		logf("so far: %d admin, %d dev/test, %d API host(s)/URL(s) -> admin.txt, dev.txt, api.txt (kept up to date as the run goes)", now[0], now[1], now[2])
	}
}

// fileSignature identifies a version of a file by its size and time.
func fileSignature(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "-"
	}
	return fmt.Sprintf("%d/%d", info.Size(), info.ModTime().UnixNano())
}
