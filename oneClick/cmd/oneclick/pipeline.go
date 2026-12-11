package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
	"github.com/noureldinSAF/AutoHunting/portScanner/scan"
)

// pipeline is one oneClick run: its settings, where its results go, and
// what it has learned so far.
//
// Results live in two places. The text files in the output directory are
// the deliverables. The in-memory model below (mirrored to state/*.json) is
// what lets every stage build on the previous ones instead of starting
// over: DNS answers, open ports per address and probed services are kept
// per host, so a later discovery round -- or a resumed run -- only works on
// what is new.
type pipeline struct {
	cfg       runConfig
	st        *runState
	stats     *stageStats
	out       string
	repoRoot  string
	logPath   string
	log       io.Writer
	tools     *toolRunner
	redact    *redactor
	ctx       context.Context
	roots     []string
	stageLive bool
	notifyURL string
	started   time.Time

	subsWordlist string
	urlsWordlist string
	webPorts     []int

	resolver *dnsResolver
	dns      map[string]*hostDNS
	zones    map[string]zoneInfo
	ports    *portState
	probes   map[string]probeResult
	probed   map[string]bool
	extraIPs []string
	related  map[string]string // out-of-scope certificate name -> where it was seen
	shots    map[string]string // live service URL -> screenshot file

	ctl        stageControl
	stageNo    int
	stageTotal int
	toolRC     map[string]int
	durDNS     time.Duration
	durPorts   time.Duration
	durProbe   time.Duration
	tarpits    map[string]bool // addresses already reported as tarpits
	netChecked bool            // the fake-connect self-test ran
	fakeConn   bool            // the network answers connects for every address
	learned    int             // in-scope names learned from certificates, CSP and redirects
	catSig     string          // subdomains.txt and urls.txt as of the last category refresh
	sum        summary

	pending  map[string]toolOutput // tool outputs whose merge failed, by file (see merge.go)
	problems map[string]string     // what makes the results incomplete, listed at the end
}

// summary collects the numbers for SUMMARY.txt and the report.
type summary struct {
	vhosts, vhost403, origins        int
	takeovers, dangling              int
	iisVuln                          int
	vulnFindings                     int
	forbidden, forbiddenGeneric      int
	jsFiles, jsNewSubs               int
	urls                             int
	apiSpecs, apiEndpoints           int
	bucketsOpen, npmUnclaimed        int
	admin, dev, api                  int
	nuclei, github, relatedDomains   int
	rangeIPs, rangeNames, followups  int
	unprocessed                      int
	intel                            map[string]int
	js                               jsFindings
	srcOK, srcEmpty, srcFail, srcSkp int
}

func (p *pipeline) path(name string) string { return filepath.Join(p.out, name) }

// statePath is a file of the run's internal state (not a deliverable).
func (p *pipeline) statePath(name string) string { return filepath.Join(p.out, "state", name) }

// stage starts the stage key: it prints the banner and gives the stage a
// context of its own, so the user can skip it (see skip.go).
func (p *pipeline) stage(key, format string, a ...any) {
	p.stageNo++
	title := fmt.Sprintf(format, a...)
	p.beginStage(key, title)
	step("[%d/%d] %s", p.stageNo, p.stageTotal, title)
}

// done records a finished phase in the resume checkpoint.
func (p *pipeline) done(update func(*completedPhases)) {
	if err := p.st.markDone(update); err != nil {
		warn("Could not save resume state: %v", err)
	}
}

// interrupted reports whether the run is being cancelled; stages return
// early instead of recording half-finished work as complete.
func (p *pipeline) interrupted() bool { return p.ctx.Err() != nil }

// loadState restores what earlier stages (of this run, when resuming)
// already learned.
func (p *pipeline) loadState() {
	_ = os.MkdirAll(filepath.Join(p.out, "state"), 0o755)
	p.dns = map[string]*hostDNS{}
	var dnsList []hostDNS
	if loadJSON(p.statePath("dns.json"), &dnsList) == nil {
		for i := range dnsList {
			d := dnsList[i]
			p.dns[d.Host] = &d
		}
	}
	p.ports = newPortState()
	_ = loadJSON(p.statePath("open_ports.json"), p.ports)
	p.ports.init()
	p.probes = map[string]probeResult{}
	var pr []probeResult
	if loadJSON(p.path("http_probe.json"), &pr) == nil {
		for _, r := range pr {
			p.probes[r.URL] = r
		}
	}
	p.probed = map[string]bool{}
	if lines, err := readLines(p.statePath("probe_done.txt")); err == nil {
		for _, l := range lines {
			p.probed[l] = true
		}
	}
	p.zones = map[string]zoneInfo{}
	_ = loadJSON(p.statePath("zones.json"), &p.zones)
	if lines, err := readLines(p.statePath("extra_ips.txt")); err == nil {
		p.extraIPs = lines
	}
	p.related = map[string]string{}
	p.tarpits = map[string]bool{}
	p.toolRC = map[string]int{}
}

func (p *pipeline) sortedDNS() []hostDNS {
	out := make([]hostDNS, 0, len(p.dns))
	for _, d := range p.dns {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func (p *pipeline) sortedProbes() []probeResult {
	out := make([]probeResult, 0, len(p.probes))
	for _, r := range p.probes {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// allIPs is every address known for the target: what its hosts resolve to
// plus the ones that came from address ranges and SPF records.
func (p *pipeline) allIPs() []string {
	set := map[string]struct{}{}
	for _, d := range p.dns {
		for _, ip := range d.IPs {
			set[ip] = struct{}{}
		}
	}
	for _, ip := range p.extraIPs {
		set[ip] = struct{}{}
	}
	return keys(set)
}

func (p *pipeline) hostsByIP() map[string][]string {
	out := map[string][]string{}
	for _, d := range p.dns {
		for _, ip := range d.IPs {
			out[ip] = append(out[ip], d.Host)
		}
	}
	return out
}

func (p *pipeline) chainOf(host string) []string {
	if d, ok := p.dns[host]; ok {
		return d.Chain
	}
	return nil
}

// addHosts merges new in-scope hostnames into subdomains.txt and returns
// how many were not known before.
func (p *pipeline) addHosts(hosts []string) int {
	subsPath := p.path("subdomains.txt")
	known := map[string]struct{}{}
	if lines, err := readLines(subsPath); err == nil {
		for _, l := range lines {
			known[stripPort(strings.TrimSpace(l))] = struct{}{}
		}
	}
	var fresh []string
	for _, h := range sanitizeHostLinesInScope(hosts, p.roots) {
		h = stripPort(h)
		if _, ok := known[h]; !ok {
			known[h] = struct{}{}
			fresh = append(fresh, h)
		}
	}
	if len(fresh) == 0 {
		return 0
	}
	all := make([]string, 0, len(known))
	for h := range known {
		if h != "" {
			all = append(all, h)
		}
	}
	sort.Strings(all)
	if err := writeLines(subsPath, all); err != nil {
		warn("Could not update %s: %v", subsPath, err)
		return 0
	}
	return len(fresh)
}

// addExtraIPs records addresses that belong to the target without being
// the address of a known hostname.
func (p *pipeline) addExtraIPs(ips []string) {
	p.extraIPs = uniqueSorted(append(p.extraIPs, ips...))
	_ = writeLines(p.statePath("extra_ips.txt"), p.extraIPs)
}

// hostRound brings every known host through DNS resolution, port discovery
// and the HTTP probe. Hosts, addresses and services covered by an earlier
// round are not touched again, so calling it after any stage that found new
// names costs only the new names. It repeats while the probe itself reveals
// more in-scope names (certificate names, CSP hosts, redirect targets), up
// to the configured number of rounds, and returns how many hosts and live
// services were new.
func (p *pipeline) hostRound(verbose bool) (newHosts, newLive int) {
	for i := 0; i <= p.cfg.Rounds; i++ {
		h, l, learned := p.hostPass(verbose && i == 0)
		newHosts += h
		newLive += l
		if learned == 0 || p.stopping() {
			break
		}
		logf("the HTTP probe revealed %d more in-scope host(s) (certificates, CSP, redirects): resolving and probing them", learned)
	}
	p.writeHostOutputs()
	return newHosts, newLive
}

func (p *pipeline) hostPass(banners bool) (newHosts, newLive, learned int) {
	// --- DNS ---------------------------------------------------------------
	if banners {
		p.stage("dns", "DNS resolution (A/AAAA, full CNAME chains, CDN detection) and zone records")
	}
	start := time.Now()
	hosts, _ := readLines(p.path("subdomains.txt"))
	var todo []string
	for _, h := range hosts {
		h = stripPort(strings.ToLower(strings.TrimSpace(h)))
		if h == "" {
			continue
		}
		if _, ok := p.dns[h]; !ok {
			todo = append(todo, h)
		}
	}
	resolvedNow := p.resolver.resolveAllCtx(p.sctx(), todo, p.cfg.Concurrency)
	for _, d := range resolvedNow {
		d := d
		p.dns[d.Host] = &d
	}
	newHosts = len(resolvedNow)
	_ = saveJSON(p.statePath("dns.json"), p.sortedDNS())
	p.durDNS += time.Since(start)
	if banners {
		p.zoneRecords()
	}

	// --- Ports -------------------------------------------------------------
	if banners {
		p.stage("ports", "Port discovery (web-port sweep per address%s)", map[bool]string{true: " + " + portScanStatus(true, p.cfg.AllPorts, p.cfg.PortsSpec)[4:], false: ""}[p.cfg.PortScan])
	}
	start = time.Now()
	ips := p.allIPs()
	if p.cfg.Proxy != "" {
		if banners {
			warn("A proxy is set: skipping the direct port sweep and port scan (they cannot go through an HTTP proxy); the default web ports are probed instead")
		}
	} else if p.checkFakeConnects(); p.fakeConn {
		if banners {
			logf("port discovery is off on this network (see the warning above): ports 80 and 443 are probed")
		}
	} else {
		covered, open := p.ports.sweep(p.sctx(), ips, p.webPorts, p.cfg.Concurrency)
		if covered > 0 {
			logf("web-port sweep: %d address(es), %d open web port(s)", covered, open)
		}
		if p.cfg.PortScan && p.st.wasSkipped("ports") {
			if banners {
				logf("the port scan was skipped earlier in this run: not starting it again")
			}
		} else if p.cfg.PortScan {
			portList, err := portScanPorts(p.cfg.AllPorts, p.cfg.PortsSpec)
			if err != nil {
				warn("Invalid -ports value, using the top 100 ports: %v", err)
				portList = scan.Top100Ports
			}
			raw, _ := os.OpenFile(p.statePath("ports_live.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			scanned, open, _ := p.ports.fullScan(p.sctx(), ips, portList, p.cfg.Concurrency, func(ip string, port int) {
				if raw != nil {
					fmt.Fprintf(raw, "%s:%d\n", ip, port)
				}
			})
			if raw != nil {
				raw.Close()
			}
			if scanned > 0 {
				logf("port scan: %d address(es) (CDN addresses skipped), %d open port(s)", scanned, open)
			}
		}
		p.reportTarpits()
	}
	_ = saveJSON(p.statePath("open_ports.json"), p.ports)
	p.durPorts += time.Since(start)

	// --- HTTP probe --------------------------------------------------------
	if banners {
		p.stage("probe", "HTTP probing (every open web port: status, title, tech, TLS names, favicon hash)")
	}
	start = time.Now()
	var targets []probeTarget
	for _, d := range p.sortedDNS() {
		if len(d.IPs) == 0 || netx.Excluded(d.Host) {
			continue
		}
		httpPorts, known := p.ports.httpPortsFor(d.IPs)
		if !known {
			httpPorts = []int{0}
		}
		for _, port := range httpPorts {
			key := d.Host + ":" + strconv.Itoa(port)
			if !p.probed[key] {
				targets = append(targets, probeTarget{d.Host, port})
			}
		}
	}
	if len(targets) > 0 {
		// Only the targets the probe got through are recorded: after a
		// skip or an interrupt the rest are probed in the next round.
		var doneMu sync.Mutex
		var finished []probeTarget
		results := probeTargets(targets, probeOptions{
			Ctx:            p.sctx(),
			Concurrency:    max(p.cfg.Concurrency, 20),
			TimeoutSeconds: p.cfg.Timeout,
			Inspect:        takeoverInspector(p.chainOf),
			Favicons:       true,
			OnDone: func(t probeTarget) {
				doneMu.Lock()
				finished = append(finished, t)
				doneMu.Unlock()
			},
		})
		for _, t := range finished {
			p.probed[t.Host+":"+strconv.Itoa(t.Port)] = true
		}
		var names []string
		for _, r := range results {
			if _, dup := p.probes[r.URL]; !dup {
				newLive++
			}
			p.probes[r.URL] = r
			for _, n := range r.TLSNames {
				if inScope(n, p.roots) {
					names = append(names, n)
				} else if _, ok := p.related[n]; !ok {
					p.related[n] = r.URL
				}
			}
			for _, n := range r.CSPHosts {
				if inScope(n, p.roots) {
					names = append(names, n)
				}
			}
			if r.Location != "" {
				if u, err := url.Parse(r.Location); err == nil && u.Hostname() != "" && inScope(strings.ToLower(u.Hostname()), p.roots) {
					names = append(names, strings.ToLower(u.Hostname()))
				}
			}
		}
		learned = p.addHosts(names)
		p.learned += learned
		_ = saveJSON(p.path("http_probe.json"), p.sortedProbes())
		_ = writeLines(p.statePath("probe_done.txt"), sortedKeys(p.probed))
	}
	p.durProbe += time.Since(start)
	return newHosts, newLive, learned
}

// zoneRecords collects the root domains' own records and registration data
// (once per run).
func (p *pipeline) zoneRecords() {
	recStart := time.Now()
	records, info, recErr := p.resolver.rootDNSRecords(p.roots)
	_ = writeLines(p.path("dns_records.txt"), records)
	recCount := len(records) - len(p.roots) // minus the "# root" headers
	p.stats.set("dns", "zone-records", recCount, time.Since(recStart), recErr)
	if recErr != nil {
		warn("DNS record lookups failed: %v", recErr)
	}
	ok("%d NS/SOA/MX/TXT/CAA/DMARC record(s) for the root domain(s) -> %s", recCount, p.path("dns_records.txt"))
	p.zones = info
	_ = saveJSON(p.statePath("zones.json"), p.zones)
	// Addresses the SPF records authorise are the target's own servers:
	// worth a look as web servers and as origins hidden behind a CDN.
	var spf []string
	for _, zi := range info {
		spf = append(spf, zi.SPFIPs...)
	}
	if len(spf) > 0 {
		p.addExtraIPs(spf)
		logf("%d address(es) from SPF records added as the target's own servers", len(uniqueSorted(spf)))
	}
	p.registrationData()
}

// writeHostOutputs renders everything known about hosts into the text
// deliverables and the stats report.
func (p *pipeline) writeHostOutputs() {
	dnsRes := p.sortedDNS()
	resolved, ips, cnames, unresolved := dnsOutputs(dnsRes)
	_ = writeLines(p.path("resolved.txt"), resolved)
	_ = writeLines(p.path("ips.txt"), ips)
	_ = writeLines(p.path("cnames.txt"), cnames)
	_ = writeLines(p.path("unresolved.txt"), unresolved)
	var dnsErr error
	if len(dnsRes) > 0 && len(resolved) == 0 {
		dnsErr = fmt.Errorf("none of %d host(s) resolved -- check DNS connectivity", len(dnsRes))
	}
	p.stats.set("dns", "resolve", len(resolved), p.durDNS, dnsErr)
	p.stats.found("dns", "cname", len(cnames), p.durDNS, nil)
	cdnHosts := 0
	for _, d := range dnsRes {
		if d.CDN != "" {
			cdnHosts++
		}
	}
	p.stats.found("dns", "behind-cdn", cdnHosts, p.durDNS, nil)

	byHost, byIP, totalPorts := p.ports.portReport(p.hostsByIP())
	_ = writeLines(p.path("ports.txt"), byHost)
	_ = writeLines(p.path("ports_by_ip.txt"), byIP)
	if p.cfg.Proxy != "" {
		p.stats.skip("ports", "web-port-sweep", "a proxy is set (direct connections are not possible)")
	} else {
		p.stats.set("ports", "web-port-sweep", totalPorts, p.durPorts, nil)
	}
	if p.cfg.PortScan && p.cfg.Proxy == "" {
		p.stats.found("ports", "notable-ports", len(byIP), p.durPorts, nil)
	} else if !p.cfg.PortScan {
		p.stats.skip("ports", "full-port-scan", "disabled (needs -port-scan or -full)")
	}

	probes := p.sortedProbes()
	live, detail, _, _ := probeOutputs(probes)
	_ = writeLines(p.path("live_hosts.txt"), live)
	_ = writeLines(p.path("http_probe.txt"), detail)
	scriptSet := map[string]struct{}{}
	for _, r := range probes {
		for _, sc := range r.Scripts {
			if u, err := url.Parse(sc); err == nil && inScope(strings.ToLower(u.Hostname()), p.roots) {
				scriptSet[sc] = struct{}{}
			}
		}
	}
	_ = writeLines(p.path("probe_scripts.txt"), keys(scriptSet))
	_ = writeLines(p.path("favicons.txt"), faviconGroups(probes))
	_ = writeLines(p.path("page_clusters.txt"), pageClusters(probes))
	var relatedLines []string
	for n, where := range p.related {
		relatedLines = append(relatedLines, n+"  [certificate of "+where+"]")
	}
	sort.Strings(relatedLines)
	_ = writeLines(p.path("tls_related_names.txt"), relatedLines)

	var prErr error
	if len(resolved) > 0 && len(live) == 0 {
		prErr = fmt.Errorf("none of %d resolving host(s) answered HTTP(S)", len(resolved))
	}
	p.stats.set("http", "http-probe", len(live), p.durProbe, prErr)
	p.stats.found("http", "script-tags", len(scriptSet), p.durProbe, nil)
	p.stats.found("http", "names-from-tls-csp", p.learned, p.durProbe, nil)

	distinct, generic := forbiddenFromProbe(probes)
	if vh, err := readLines(p.path("vhost_403.txt")); err == nil {
		distinct = uniqueSorted(append(distinct, vh...))
	}
	_ = writeLines(p.path("403.txt"), distinct)
	_ = writeLines(p.path("403_generic.txt"), generic)
	p.sum.forbidden, p.sum.forbiddenGeneric = len(distinct), len(generic)
	p.stats.found("403", "403-distinct", len(distinct), p.durProbe, nil)
	p.stats.found("403", "403-generic", len(generic), p.durProbe, nil)
}

// reportHostRound prints the per-stage result lines after the first round.
func (p *pipeline) reportHostRound() {
	dnsRes := p.sortedDNS()
	resolved, ips, cnames, unresolved := dnsOutputs(dnsRes)
	cdn := map[string]int{}
	for _, d := range dnsRes {
		if d.CDN != "" {
			cdn[d.CDN]++
		}
	}
	ok("%d/%d host(s) resolve (%d unique IP(s), %d with a CNAME); %d stale -> %s, %s, %s, %s",
		len(resolved), len(dnsRes), len(ips), len(cnames), len(unresolved), p.path("resolved.txt"), p.path("ips.txt"), p.path("cnames.txt"), p.path("unresolved.txt"))
	if len(cdn) > 0 {
		var parts []string
		for _, name := range sortedKeys(cdn) {
			parts = append(parts, fmt.Sprintf("%s=%d", name, cdn[name]))
		}
		logf("behind a CDN / shared edge: %s", strings.Join(parts, " "))
	}
	_, byIP, total := p.ports.portReport(p.hostsByIP())
	ok("%d open port(s) on %d address(es); %d notable (not 80/443/8080/8443) -> %s, %s", total, len(p.ports.Open), len(byIP), p.path("ports.txt"), p.path("ports_by_ip.txt"))
	probes := p.sortedProbes()
	_, _, statusCounts, _ := probeOutputs(probes)
	ok("%d live web service(s) -> %s (details: %s, %s)", len(probes), p.path("live_hosts.txt"), p.path("http_probe.txt"), p.path("http_probe.json"))
	if len(probes) > 0 {
		logf("status codes: %s", formatStatusCounts(statusCounts))
	}
	if p.sum.forbidden+p.sum.forbiddenGeneric > 0 {
		ok("%d distinct 403 -> %s; %d identical block pages -> %s", p.sum.forbidden, p.path("403.txt"), p.sum.forbiddenGeneric, p.path("403_generic.txt"))
	}
	if len(p.related) > 0 {
		logf("%d out-of-scope name(s) on the target's certificates (possible sibling domains) -> %s", len(p.related), p.path("tls_related_names.txt"))
	}
}

// liveURLs returns the base URL of every live web service.
func (p *pipeline) liveURLs() []string {
	out := make([]string, 0, len(p.probes))
	for u := range p.probes {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// checkFakeConnects runs the fake-connect self-test once per run (see
// networkFakesConnects).
func (p *pipeline) checkFakeConnects() {
	if p.netChecked {
		return
	}
	p.netChecked = true
	if fake, addr := networkFakesConnects(p.sctx(), 4*time.Second); fake {
		p.fakeConn = true
		warn("This network accepts TCP connections to addresses that cannot exist (%s answered): a firewall, VPN, proxy or antivirus completes every handshake itself, so every port of every address would look open. The web-port sweep and the port scan are skipped; the HTTP probe tries ports 80 and 443. Run from another network (a VPS) for port discovery.", addr)
		fmt.Fprintf(p.log, "network self-test: a connect to %s succeeded; port discovery skipped\n", addr)
	}
}

// reportTarpits lists the addresses whose port results are ignored (in
// tarpits.txt) and says so once, instead of one warning per address.
func (p *pipeline) reportTarpits() {
	all := p.ports.tarpitIPs()
	fresh := 0
	for _, ip := range all {
		if !p.tarpits[ip] {
			p.tarpits[ip] = true
			fresh++
		}
	}
	if fresh == 0 {
		return
	}
	_ = writeLines(p.path("tarpits.txt"), all)
	warn("%d address(es) accept a connection on nearly every port (%d+ in a scan, or most of the web ports): a firewall or tarpit answering for everything, not real services. Their port results are ignored -> %s", fresh, tarpitOpenPortThreshold, p.path("tarpits.txt"))
	if ips := p.allIPs(); len(ips) >= 5 && len(all)*2 >= len(ips) {
		warn("That is %d of %d address(es): the cause is more likely your own network (VPN, proxy, antivirus) than the target", len(all), len(ips))
	}
}
