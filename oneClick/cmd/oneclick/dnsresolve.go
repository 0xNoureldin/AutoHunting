package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// dnsLookupTimeout bounds every single DNS lookup made by the resolution
// and takeover stages.
const dnsLookupTimeout = 5 * time.Second

// dnsConcurrencyFloor: DNS lookups are cheap, so resolving thousands of
// hosts one pipeline-concurrency slot at a time would be needlessly slow.
const dnsConcurrencyFloor = 50

// hostDNS is what DNS says about one host.
type hostDNS struct {
	Host string `json:"host"`
	// CNAME is the end of the host's CNAME chain ("" when it has none).
	CNAME string `json:"cname,omitempty"`
	// Chain is every CNAME target on the way, in order. A takeover can sit
	// on any hop, not only on the last one.
	Chain []string `json:"chain,omitempty"`
	IPs   []string `json:"ips,omitempty"`
	// NXDOMAIN: the name itself doesn't exist.
	NXDOMAIN bool `json:"nxdomain,omitempty"`
	// Dangling: the name exists and is a CNAME, but the end of its chain
	// doesn't -- the classic takeover precondition.
	Dangling bool `json:"dangling,omitempty"`
	// ServFail: resolvers could not get an answer for the name (often a
	// delegation to name servers that no longer host the zone).
	ServFail bool `json:"servfail,omitempty"`
	// CDN names the CDN / shared edge in front of the host, if any.
	CDN string `json:"cdn,omitempty"`
	// Override: reached through a host -> IP override (a virtual host with
	// no DNS record, found by vhost discovery).
	Override bool `json:"override,omitempty"`
}

// dnsResolver talks to the system's recursive resolvers directly (rather
// than through net.Resolver) because the standard library hides what the
// pipeline needs: the whole CNAME chain, and the difference between "does
// not exist", "exists but points at something that doesn't" and "the
// resolver could not answer".
type dnsResolver struct {
	servers []string
	source  string // where the servers came from, for the log
	udp     *dns.Client
	tcp     *dns.Client
}

// fallbackDNSServers are used when the system's servers cannot be found.
var fallbackDNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// newDNSResolver uses the given servers ("ip" or "ip:port", comma or
// space separated) or, when empty, the system's (/etc/resolv.conf, or the
// network adapters' on Windows), or failing that public resolvers.
func newDNSResolver(custom string) *dnsResolver {
	r := &dnsResolver{
		udp: &dns.Client{Timeout: dnsLookupTimeout},
		tcp: &dns.Client{Net: "tcp", Timeout: dnsLookupTimeout},
	}
	for _, s := range strings.FieldsFunc(custom, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\t' }) {
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		r.servers = append(r.servers, s)
	}
	r.source = "-resolvers"
	if len(r.servers) == 0 {
		r.servers, r.source = systemDNSServers()
	}
	if len(r.servers) == 0 {
		r.source += ": none found, using public resolvers"
		r.servers = append([]string(nil), fallbackDNSServers...)
	}
	return r
}

// exchange asks each server in turn until one gives a definitive answer.
// A SERVFAIL/REFUSED reply is returned only when no server did better.
func (r *dnsResolver) exchange(name string, qtype uint16) (*dns.Msg, error) {
	if r == nil || len(r.servers) == 0 {
		return nil, errors.New("no DNS server configured")
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	var lastErr error
	var lastMsg *dns.Msg
	for attempt := 0; attempt < 2; attempt++ {
		for _, s := range r.servers {
			resp, _, err := r.udp.Exchange(m, s)
			if err == nil && resp.Truncated {
				resp, _, err = r.tcp.Exchange(m, s)
			}
			if err != nil {
				lastErr = err
				continue
			}
			if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
				lastMsg = resp
				continue
			}
			return resp, nil
		}
	}
	if lastMsg != nil {
		return lastMsg, nil
	}
	return nil, lastErr
}

// walkAnswer follows the CNAME chain of host through an answer section and
// collects every address in it.
func walkAnswer(host string, m *dns.Msg) (chain, ips []string) {
	next := map[string]string{}
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.CNAME:
			next[strings.ToLower(v.Hdr.Name)] = strings.ToLower(v.Target)
		case *dns.A:
			ips = append(ips, v.A.String())
		case *dns.AAAA:
			ips = append(ips, v.AAAA.String())
		}
	}
	cur := strings.ToLower(dns.Fqdn(host))
	for i := 0; i < 16; i++ {
		t, ok := next[cur]
		if !ok {
			break
		}
		chain = append(chain, strings.TrimSuffix(t, "."))
		cur = t
	}
	return chain, ips
}

func (r *dnsResolver) resolve(h string) hostDNS {
	out := hostDNS{Host: h}
	if ip, ok := netx.Override(h); ok {
		out.IPs, out.Override = []string{ip}, true
		return out
	}
	msg, err := r.exchange(h, dns.TypeA)
	if err != nil {
		return finishDNS(resolveHostStd(h))
	}
	var ips []string
	out.Chain, ips = walkAnswer(h, msg)
	switch msg.Rcode {
	case dns.RcodeNameError:
		if len(out.Chain) == 0 {
			out.NXDOMAIN = true
		} else {
			out.Dangling = true
		}
	case dns.RcodeServerFailure, dns.RcodeRefused:
		out.ServFail = true
	case dns.RcodeSuccess:
		if m6, err := r.exchange(h, dns.TypeAAAA); err == nil && m6.Rcode == dns.RcodeSuccess {
			chain6, ips6 := walkAnswer(h, m6)
			ips = append(ips, ips6...)
			if len(out.Chain) == 0 {
				out.Chain = chain6
			}
		}
	}
	out.IPs = uniqueSorted(ips)
	// A chain whose last name has no address: ask about that name itself,
	// since some resolvers answer NOERROR for the alias and only say
	// NXDOMAIN for the target.
	if len(out.Chain) > 0 && len(out.IPs) == 0 && !out.Dangling && msg.Rcode == dns.RcodeSuccess {
		if t, err := r.exchange(out.Chain[len(out.Chain)-1], dns.TypeA); err == nil && t.Rcode == dns.RcodeNameError {
			out.Dangling = true
		}
	}
	return finishDNS(out)
}

func finishDNS(d hostDNS) hostDNS {
	if len(d.Chain) > 0 {
		d.CNAME = d.Chain[len(d.Chain)-1]
	} else if d.CNAME != "" {
		d.Chain = []string{d.CNAME}
	}
	d.CDN = cdnOf(d.IPs, d.Chain)
	return d
}

// nameExists reports whether a name resolves to anything at all (false
// only on a definite NXDOMAIN).
func (r *dnsResolver) nameExists(name string) bool {
	if msg, err := r.exchange(name, dns.TypeA); err == nil {
		return msg.Rcode != dns.RcodeNameError
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, name)
	return !(err != nil && isNotFound(err))
}

// records returns the textual record data of one type for a name.
func (r *dnsResolver) records(name string, qtype uint16) (out []string, rcode int, err error) {
	msg, err := r.exchange(name, qtype)
	if err != nil {
		return nil, -1, err
	}
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *dns.NS:
			out = append(out, strings.TrimSuffix(strings.ToLower(v.Ns), "."))
		case *dns.MX:
			out = append(out, fmt.Sprintf("%d %s", v.Preference, strings.TrimSuffix(strings.ToLower(v.Mx), ".")))
		case *dns.TXT:
			out = append(out, strings.Join(v.Txt, ""))
		case *dns.SOA:
			out = append(out, fmt.Sprintf("%s %s", strings.TrimSuffix(v.Ns, "."), strings.TrimSuffix(v.Mbox, ".")))
		case *dns.CAA:
			out = append(out, fmt.Sprintf("%d %s %q", v.Flag, v.Tag, v.Value))
		}
	}
	return out, msg.Rcode, nil
}

// resolveAll resolves every host (a "host:port" entry is resolved by its
// host part; duplicates collapse).
func resolveAll(hosts []string, concurrency int) []hostDNS {
	return newDNSResolver("").resolveAll(hosts, concurrency)
}

func (r *dnsResolver) resolveAll(hosts []string, concurrency int) []hostDNS {
	return r.resolveAllCtx(context.Background(), hosts, concurrency)
}

// resolveAllCtx resolves hosts until ctx is done and returns the hosts it
// got through (all of them unless ctx ended it early).
func (r *dnsResolver) resolveAllCtx(ctx context.Context, hosts []string, concurrency int) []hostDNS {
	seen := map[string]struct{}{}
	var uniq []string
	for _, h := range hosts {
		h = stripPort(strings.ToLower(strings.TrimSpace(h)))
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		uniq = append(uniq, h)
	}
	if concurrency < dnsConcurrencyFloor {
		concurrency = dnsConcurrencyFloor
	}

	res := make([]hostDNS, len(uniq))
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
dispatch:
	for i, h := range uniq {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break dispatch
		}
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func(i int, h string) {
			defer func() { <-sem; wg.Done() }()
			res[i] = r.resolve(h)
		}(i, h)
	}
	wg.Wait()
	out := res[:0]
	for _, d := range res {
		if d.Host != "" {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// resolveHostStd is the net.Resolver fallback: one CNAME hop only.
func resolveHostStd(h string) hostDNS {
	r := hostDNS{Host: h}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	if cname, err := net.DefaultResolver.LookupCNAME(ctx, h); err == nil {
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		if cname != "" && cname != h {
			r.CNAME = cname
		}
	} else if isNotFound(err) {
		r.NXDOMAIN = true
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel2()
	if ips, err := net.DefaultResolver.LookupHost(ctx2, h); err == nil {
		sort.Strings(ips)
		r.IPs = ips
		r.NXDOMAIN = false
	} else if isNotFound(err) {
		if r.CNAME == "" {
			r.NXDOMAIN = true
		} else {
			r.NXDOMAIN, r.Dangling = false, true
		}
	}
	return r
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func uniqueSorted(in []string) []string {
	set := map[string]struct{}{}
	for _, v := range in {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// dnsOutputs renders the resolution results into the lines of
// resolved.txt, ips.txt, cnames.txt and unresolved.txt.
func dnsOutputs(res []hostDNS) (resolved, ips, cnames, unresolved []string) {
	ipSet := map[string]struct{}{}
	for _, r := range res {
		chain := r.Chain
		if len(chain) == 0 && r.CNAME != "" {
			chain = []string{r.CNAME}
		}
		if len(r.IPs) == 0 {
			reason := "no A/AAAA record"
			switch {
			case r.NXDOMAIN:
				reason = "NXDOMAIN"
			case r.Dangling:
				reason = "dangling CNAME"
			case r.ServFail:
				reason = "SERVFAIL"
			}
			if len(chain) > 0 {
				reason += ", CNAME -> " + strings.Join(chain, " -> ")
			}
			unresolved = append(unresolved, fmt.Sprintf("%s  [%s]", r.Host, reason))
		} else {
			line := r.Host + "  " + strings.Join(r.IPs, ",")
			if len(chain) > 0 {
				line += "  [CNAME " + strings.Join(chain, " -> ") + "]"
			}
			if r.CDN != "" {
				line += "  [cdn:" + r.CDN + "]"
			}
			if r.Override {
				line += "  [vhost: no DNS record, reached by IP]"
			}
			resolved = append(resolved, line)
			for _, ip := range r.IPs {
				ipSet[ip] = struct{}{}
			}
		}
		if len(chain) > 0 {
			cnames = append(cnames, r.Host+" -> "+strings.Join(chain, " -> "))
		}
	}
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return
}

// zoneInfo is what a root domain's own records say that later stages use.
type zoneInfo struct {
	NS []string `json:"ns,omitempty"`
	MX []string `json:"mx,omitempty"`
	// SPFIPs are the single addresses (and the first address of small
	// blocks) the SPF record authorises: the target's own mail/app servers,
	// i.e. candidates for an origin hidden behind a CDN.
	SPFIPs []string `json:"spf_ips,omitempty"`
}

// rootDNSRecords collects the zone-level records of each root domain:
// NS, SOA, MX, TXT (SPF, site-verification tokens -- which often name SaaS
// vendors in use), CAA and the DMARC policy. Mail/SaaS records regularly
// reveal third-party services and related domains worth adding to the hunt.
func (r *dnsResolver) rootDNSRecords(roots []string) (out []string, info map[string]zoneInfo, lookupErr error) {
	info = map[string]zoneInfo{}
	failed, total := 0, 0
	for _, root := range roots {
		out = append(out, "# "+root)
		zi := zoneInfo{}
		for _, q := range []struct {
			label string
			name  string
			qtype uint16
		}{
			{"NS", root, dns.TypeNS}, {"SOA", root, dns.TypeSOA}, {"MX", root, dns.TypeMX},
			{"TXT", root, dns.TypeTXT}, {"CAA", root, dns.TypeCAA}, {"TXT", "_dmarc." + root, dns.TypeTXT},
		} {
			total++
			recs, rcode, err := r.records(q.name, q.qtype)
			if err != nil && q.qtype != dns.TypeSOA && q.qtype != dns.TypeCAA {
				// No usable resolver: net.Resolver knows NS/MX/TXT.
				recs, err = stdRecords(q.name, q.qtype)
			}
			if q.qtype == dns.TypeNS && err == nil && len(recs) == 0 {
				// Every registered domain has NS records: "none" means the
				// resolver can't answer these record types, not that there
				// are no records to find.
				err = fmt.Errorf("no NS records returned for %s -- the resolver may not answer NS/MX/TXT queries", root)
			}
			if err != nil || rcode == dns.RcodeServerFailure {
				failed++
				if err == nil {
					err = fmt.Errorf("SERVFAIL for %s %s", q.name, q.label)
				}
				lookupErr = err
				continue
			}
			for _, rec := range recs {
				switch q.qtype {
				case dns.TypeNS:
					zi.NS = append(zi.NS, rec)
					out = append(out, fmt.Sprintf("%s NS %s", q.name, rec))
				case dns.TypeMX:
					if f := strings.Fields(rec); len(f) == 2 {
						zi.MX = append(zi.MX, f[1])
					}
					out = append(out, fmt.Sprintf("%s MX %s", q.name, rec))
				case dns.TypeTXT:
					zi.SPFIPs = append(zi.SPFIPs, spfAddresses(rec)...)
					out = append(out, fmt.Sprintf("%s TXT %q", q.name, rec))
				default:
					out = append(out, fmt.Sprintf("%s %s %s", q.name, q.label, rec))
				}
			}
		}
		zi.SPFIPs = uniqueSorted(zi.SPFIPs)
		info[root] = zi
	}
	if failed > 0 {
		lookupErr = fmt.Errorf("%d/%d record lookup(s) failed: %v", failed, total, lookupErr)
	} else {
		lookupErr = nil
	}
	return out, info, lookupErr
}

func stdRecords(name string, qtype uint16) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	var out []string
	var err error
	switch qtype {
	case dns.TypeNS:
		var ns []*net.NS
		ns, err = net.DefaultResolver.LookupNS(ctx, name)
		for _, n := range ns {
			out = append(out, strings.TrimSuffix(strings.ToLower(n.Host), "."))
		}
	case dns.TypeMX:
		var mx []*net.MX
		mx, err = net.DefaultResolver.LookupMX(ctx, name)
		for _, m := range mx {
			out = append(out, fmt.Sprintf("%d %s", m.Pref, strings.TrimSuffix(strings.ToLower(m.Host), ".")))
		}
	case dns.TypeTXT:
		out, err = net.DefaultResolver.LookupTXT(ctx, name)
	default:
		return nil, nil
	}
	if err != nil && isNotFound(err) {
		return nil, nil
	}
	return out, err
}

// spfAddresses extracts the ip4:/ip6: mechanisms of an SPF record: single
// addresses as they are, and the first address of blocks up to /24.
func spfAddresses(txt string) []string {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=spf1") {
		return nil
	}
	var out []string
	for _, f := range strings.Fields(txt) {
		f = strings.TrimLeft(strings.ToLower(f), "+")
		if !strings.HasPrefix(f, "ip4:") {
			continue
		}
		v := strings.TrimPrefix(f, "ip4:")
		if ip := net.ParseIP(v); ip != nil {
			out = append(out, ip.String())
			continue
		}
		if ip, n, err := net.ParseCIDR(v); err == nil {
			if ones, _ := n.Mask.Size(); ones >= 24 {
				out = append(out, ip.String())
			}
		}
	}
	return out
}

// saveJSON / loadJSON persist a stage's in-memory results so a resumed run
// (and the next discovery round) can pick up where the last one stopped.
func saveJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

func loadJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}
