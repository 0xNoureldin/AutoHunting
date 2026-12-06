package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"
)

// Virtual host and origin discovery.
//
// Two questions, one technique (ask a server for a name it was not found
// under, and compare with what it says for a name that cannot exist):
//
//   - Which names does one of the target's own servers answer for that have
//     no DNS record at all? (internal apps on a shared front end, staging
//     sites, names that were removed from DNS but not from the web server)
//   - Which of the target's servers is the origin of a site that DNS only
//     shows behind a CDN/WAF? Reaching the origin directly bypasses the WAF.
//
// It runs after DNS resolution and the port sweep, because that is what
// tells it where to ask: the target's own addresses (a CDN's shared edge
// never knows the target's internal names), once per address rather than
// once per hostname, and only for the zones that address serves.

// vhostRequestTimeoutSeconds caps vhoster's per-request timeout: it is a
// per-request timeout, not a budget.
const vhostRequestTimeoutSeconds = 15

// vhostConcurrencyCap keeps vhost fuzzing from hammering the one server all
// its requests go to.
const vhostConcurrencyCap = 10

// vhostDetail is one entry of vhoster's <base>_details.json.
type vhostDetail struct {
	Target    string `json:"target"`
	Base      string `json:"base"`
	Host      string `json:"host"`
	Status    int    `json:"status"`
	Length    int    `json:"length"`
	Title     string `json:"title"`
	Forbidden bool   `json:"forbidden"`
}

// vhostTargets picks the addresses to ask and renders vhoster's target
// lines ("ip zone,zone"). An address qualifies when it is not a CDN's and
// has a web port open; addresses hosting the most known names come first.
// With more than a handful of roots each address is only asked about the
// zones it is known to serve, so the work doesn't grow with roots x roots.
func vhostTargets(dnsRes map[string]*hostDNS, ports *portState, extraIPs, roots []string, maxTargets int) (lines, ips []string) {
	hostsOn := map[string][]string{}
	for _, d := range dnsRes {
		if d.Override {
			continue
		}
		for _, ip := range d.IPs {
			hostsOn[ip] = append(hostsOn[ip], d.Host)
		}
	}
	for _, ip := range extraIPs {
		if _, ok := hostsOn[ip]; !ok {
			hostsOn[ip] = nil
		}
	}
	type cand struct {
		ip    string
		hosts int
		port  int
	}
	var cands []cand
	for ip, hosts := range hostsOn {
		if cdnOfIP(ip) != "" || net.ParseIP(ip) == nil {
			continue
		}
		httpPorts, _ := ports.httpPortsFor([]string{ip})
		if len(httpPorts) == 0 {
			continue
		}
		c := cand{ip: ip, hosts: len(hosts)}
		if !containsInt(httpPorts, 443) && !containsInt(httpPorts, 80) {
			c.port = httpPorts[0]
		}
		cands = append(cands, c)
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].hosts != cands[j].hosts {
			return cands[i].hosts > cands[j].hosts
		}
		return cands[i].ip < cands[j].ip
	})
	if maxTargets > 0 && len(cands) > maxTargets {
		cands = cands[:maxTargets]
	}
	for _, c := range cands {
		zones := roots
		if len(roots) > 5 && len(hostsOn[c.ip]) > 0 {
			set := map[string]struct{}{}
			for _, h := range hostsOn[c.ip] {
				if r := rootOf(h, roots); r != "" {
					set[r] = struct{}{}
				}
			}
			zones = keys(set)
		}
		target := c.ip
		if c.port != 0 {
			target = net.JoinHostPort(c.ip, fmt.Sprint(c.port))
		}
		lines = append(lines, target+" "+strings.Join(zones, ","))
		ips = append(ips, c.ip)
	}
	return lines, ips
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// rootOf returns the scope root a host belongs to (the longest match).
func rootOf(host string, roots []string) string {
	best := ""
	for _, r := range roots {
		if (host == r || strings.HasSuffix(host, "."+r)) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

// vhostCandidates builds the names to ask about:
//   - word.root for every wordlist word (names nobody has seen);
//   - known names that don't resolve (stale passive results: exactly the
//     names that were removed from DNS but may still be configured);
//   - known names that resolve only to a CDN (looking for their origin).
//
// Names that already resolve to the target's own addresses are left out:
// every other stage reaches them through DNS.
func vhostCandidates(words, roots []string, dnsRes map[string]*hostDNS) []string {
	set := map[string]struct{}{}
	ownResolved := func(h string) bool {
		d, ok := dnsRes[h]
		return ok && len(d.IPs) > 0 && d.CDN == "" && !d.Override
	}
	for _, r := range roots {
		for _, w := range words {
			w = strings.ToLower(strings.TrimSpace(w))
			if w == "" || strings.HasPrefix(w, "#") {
				continue
			}
			c := w + "." + r
			if !hostnameRe.MatchString(c) || ownResolved(c) {
				continue
			}
			set[c] = struct{}{}
		}
	}
	for h, d := range dnsRes {
		if d.Override {
			continue
		}
		if len(d.IPs) == 0 || d.CDN != "" {
			set[h] = struct{}{}
		}
	}
	return keys(set)
}

// vhostFindings is the outcome of vhost discovery, classified.
type vhostFindings struct {
	// Vhosts are names with no DNS record that a server answers for.
	Vhosts []vhostDetail
	// Origins are CDN-fronted names answered by one of the target's own
	// addresses. Confirmed is set when the page matches the one the CDN
	// serves.
	Origins   []vhostDetail
	Confirmed map[string]bool // host + " " + target
	Forbidden []vhostDetail
}

// classifyVhostDetails turns vhoster's raw hits into findings using what
// DNS and the HTTP probe already know about each name.
func classifyVhostDetails(details []vhostDetail, dnsRes map[string]*hostDNS, probes []probeResult) vhostFindings {
	f := vhostFindings{Confirmed: map[string]bool{}}
	titleOf := map[string]string{}
	lenOf := map[string]int{}
	for _, p := range probes {
		if p.Status >= 200 && p.Status < 400 {
			h := p.hostname()
			if _, ok := titleOf[h]; !ok || p.Port == 443 {
				titleOf[h], lenOf[h] = p.Title, p.ContentLength
			}
		}
	}
	seen := map[string]struct{}{}
	for _, d := range details {
		d.Host = strings.ToLower(strings.TrimSpace(d.Host))
		ip := vhostTargetIP(d)
		key := d.Host + " " + ip
		if _, dup := seen[key]; dup || d.Host == "" {
			continue
		}
		seen[key] = struct{}{}
		known := dnsRes[d.Host]
		switch {
		case known != nil && containsStr(known.IPs, ip):
			// Already reachable there through DNS: nothing new.
			continue
		case known != nil && len(known.IPs) > 0 && !known.Override:
			if known.CDN == "" {
				continue // resolves to another own address: not a hidden origin
			}
			f.Origins = append(f.Origins, d)
			sameTitle := d.Title != "" && d.Title == titleOf[d.Host]
			sameLen := lenOf[d.Host] > 0 && d.Length > 0 && absInt(lenOf[d.Host]-d.Length) <= max(64, lenOf[d.Host]/20)
			if d.Status < 400 && (sameTitle || sameLen) {
				f.Confirmed[key] = true
			}
		default:
			if d.Forbidden {
				f.Forbidden = append(f.Forbidden, d)
			}
			f.Vhosts = append(f.Vhosts, d)
		}
	}
	return f
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// vhostTargetIP returns the address a hit was found on.
func vhostTargetIP(d vhostDetail) string {
	if u, err := url.Parse(d.Base); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	t := strings.Fields(d.Target + " ")
	if len(t) == 0 {
		return ""
	}
	if i := strings.Index(t[0], "://"); i >= 0 {
		t[0] = t[0][i+3:]
	}
	if h, _, err := net.SplitHostPort(t[0]); err == nil {
		return h
	}
	return t[0]
}

// vhostURL is the URL a vhost answers on: its name, on the port of the
// base it was found at.
func vhostURL(d vhostDetail) string {
	u, err := url.Parse(d.Base)
	if err != nil || u.Scheme == "" {
		return "https://" + d.Host
	}
	port := u.Port()
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return u.Scheme + "://" + d.Host
	}
	return u.Scheme + "://" + net.JoinHostPort(d.Host, port)
}

func (d vhostDetail) line() string {
	s := fmt.Sprintf("%s  %s  [%d] [len:%d]", d.Host, d.Base, d.Status, d.Length)
	if d.Title != "" {
		s += " [" + d.Title + "]"
	}
	return s
}

// readVhostDetails reads vhoster's <base>_details.json. A missing file is
// not an error: it means nothing was found (or the tool did not get far).
func readVhostDetails(path string) ([]vhostDetail, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []vhostDetail
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// readVhosterResults reads vhoster's {"target": ["vhost1", "vhost2", ...]}
// output and flattens it into a deduplicated list of vhost names. A
// missing file (nothing found, or the stage failed before writing one) is
// not an error -- it just means no vhosts to merge.
func readVhosterResults(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var byTarget map[string][]string
	if err := json.Unmarshal(data, &byTarget); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var out []string
	for _, hosts := range byTarget {
		for _, h := range hosts {
			h = strings.TrimSpace(h)
			if h == "" {
				continue
			}
			if _, ok := seen[h]; ok {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out, nil
}
