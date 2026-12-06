package dnsprobe

import (
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"subenum/pkg/client"
)

// useResolvers points the package at fake resolvers for the test's duration.
func useResolvers(t *testing.T, addrs ...string) {
	t.Helper()
	orig := client.DefaultResolvers
	resolvers := make([]string, 0, len(addrs))
	for _, a := range addrs {
		resolvers = append(resolvers, "udp:"+a)
	}
	client.DefaultResolvers = resolvers
	t.Cleanup(func() { client.DefaultResolvers = orig })
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("bad test record %q: %v", s, err)
	}
	return r
}

// fakeZone answers from a fixed table. A name maps to the records returned
// for it (filtered by query type; CNAMEs are returned for every type) and
// to the rcode; names not in the table answer NXDOMAIN with no records.
type fakeZone struct {
	mu      sync.Mutex
	records map[string][]dns.RR // lowercase FQDN -> records
	rcode   map[string]int      // lowercase FQDN -> rcode (default NOERROR when the name is in records)
	// wildcard, when set, answers any name with exactly one label in front
	// of the zone that is not in records.
	wildcard func(q dns.Question) (answer []dns.RR, rcode int)
	wildZone string
	queries  []dns.Question
}

func (z *fakeZone) handle(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	if len(r.Question) != 1 {
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	name := strings.ToLower(q.Name)
	z.mu.Lock()
	z.queries = append(z.queries, q)
	z.mu.Unlock()

	if recs, ok := z.records[name]; ok {
		for _, rec := range recs {
			if t := rec.Header().Rrtype; t == q.Qtype || t == dns.TypeCNAME {
				m.Answer = append(m.Answer, rec)
			}
		}
		m.Rcode = z.rcode[name]
	} else if z.wildcard != nil && matchesWildcard(name, z.wildZone) {
		m.Answer, m.Rcode = z.wildcard(q)
	} else {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

func (z *fakeZone) count(name string, qtype uint16) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	n := 0
	for _, q := range z.queries {
		if strings.EqualFold(q.Name, name) && q.Qtype == qtype {
			n++
		}
	}
	return n
}

// A response with rcode NXDOMAIN that still carries a CNAME is a dangling
// CNAME: the name exists and points at a target that was deleted. Treating
// every NXDOMAIN as "dead" threw away exactly the names worth reporting for
// a subdomain takeover.
func TestProbeKeepsDanglingCNAME(t *testing.T) {
	z := &fakeZone{
		records: map[string][]dns.RR{
			"old.test.local.":  {rr(t, "old.test.local. 60 IN CNAME gone-app.azurewebsites.example.")},
			"live.test.local.": {rr(t, "live.test.local. 60 IN A 192.0.2.10")},
		},
		rcode: map[string]int{"old.test.local.": dns.RcodeNameError},
	}
	useResolvers(t, startFakeDNSServer(t, z.handle))

	rep := Probe([]string{"nope.test.local", "old.test.local", "live.test.local"}, 2, 2)

	if want := []string{"old.test.local", "live.test.local"}; !reflect.DeepEqual(rep.Alive, want) {
		t.Fatalf("Alive = %v, want %v (input order, dangling CNAME included)", rep.Alive, want)
	}
	if got := rep.Dangling["old.test.local"]; got != "gone-app.azurewebsites.example." {
		t.Fatalf("Dangling = %v, want old.test.local -> gone-app.azurewebsites.example.", rep.Dangling)
	}
	if len(rep.Dangling) != 1 {
		t.Fatalf("only old.test.local is dangling, got %v", rep.Dangling)
	}
	// The backwards-compatible entry point reports them as alive too.
	if alive := ProbeSubdomains([]string{"old.test.local", "nope.test.local"}, 2, 1); !reflect.DeepEqual(alive, []string{"old.test.local"}) {
		t.Fatalf("ProbeSubdomains = %v, want [old.test.local]", alive)
	}
}

// In a zone with an ordinary (address) wildcard, a dangling CNAME is not the
// wildcard's answer and must still be reported.
func TestProbeKeepsDanglingCNAMEInWildcardZone(t *testing.T) {
	z := &fakeZone{
		records: map[string][]dns.RR{
			"old.test.local.": {rr(t, "old.test.local. 60 IN CNAME deleted.s3.example.")},
		},
		rcode:    map[string]int{"old.test.local.": dns.RcodeNameError},
		wildZone: "test.local.",
		wildcard: func(q dns.Question) ([]dns.RR, int) {
			if q.Qtype != dns.TypeA {
				return nil, dns.RcodeSuccess
			}
			return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.51.100.7")}}, dns.RcodeSuccess
		},
	}
	useResolvers(t, startFakeDNSServer(t, z.handle))

	rep := Probe([]string{"a.test.local", "old.test.local", "b.test.local"}, 2, 3)

	if !reflect.DeepEqual(rep.Alive, []string{"old.test.local"}) {
		t.Fatalf("Alive = %v, want only the dangling CNAME", rep.Alive)
	}
	if _, ok := rep.Dangling["old.test.local"]; !ok {
		t.Fatalf("old.test.local not reported as dangling: %v", rep.Dangling)
	}
	if got := rep.Wildcard["test.local"]; !reflect.DeepEqual(got, []string{"a.test.local", "b.test.local"}) {
		t.Fatalf("Wildcard[test.local] = %v, want the two wildcard-only candidates in input order", got)
	}
	if rep.WildcardTotal != 2 {
		t.Fatalf("WildcardTotal = %d, want 2", rep.WildcardTotal)
	}
}

// "*.zone CNAME deleted-target" makes every name under the zone answer
// NXDOMAIN with a CNAME. That is the zone's wildcard, not thousands of
// separate takeover candidates: wildcard detection has to recognise it.
func TestProbeUnderstandsDanglingWildcard(t *testing.T) {
	z := &fakeZone{
		records: map[string][]dns.RR{
			"real.dz.test.local.":  {rr(t, "real.dz.test.local. 60 IN A 192.0.2.20")},
			"other.dz.test.local.": {rr(t, "other.dz.test.local. 60 IN CNAME removed.herokudns.example.")},
		},
		rcode:    map[string]int{"other.dz.test.local.": dns.RcodeNameError},
		wildZone: "dz.test.local.",
		wildcard: func(q dns.Question) ([]dns.RR, int) {
			return []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "gone.cdn.example."}}, dns.RcodeNameError
		},
	}
	useResolvers(t, startFakeDNSServer(t, z.handle))

	rep := Probe([]string{"x.dz.test.local", "real.dz.test.local", "y.dz.test.local", "other.dz.test.local"}, 2, 2)

	if want := []string{"real.dz.test.local", "other.dz.test.local"}; !reflect.DeepEqual(rep.Alive, want) {
		t.Fatalf("Alive = %v, want %v (names that only match the dangling wildcard are not alive)", rep.Alive, want)
	}
	if len(rep.Dangling) != 1 || rep.Dangling["other.dz.test.local"] != "removed.herokudns.example." {
		t.Fatalf("Dangling = %v, want only other.dz.test.local (its own, different, deleted target)", rep.Dangling)
	}
	if got := rep.DanglingWildcards["dz.test.local"]; got != "gone.cdn.example." {
		t.Fatalf("DanglingWildcards = %v, want dz.test.local -> gone.cdn.example.", rep.DanglingWildcards)
	}
	if rep.WildcardTotal != 2 {
		t.Fatalf("WildcardTotal = %d, want 2", rep.WildcardTotal)
	}
	// Nothing resolves behind a dangling wildcard: there is no host an HTTP
	// check could talk to, so these are not queued for it.
	if len(rep.Wildcard) != 0 {
		t.Fatalf("Wildcard = %v, want none for a dangling wildcard", rep.Wildcard)
	}
}

// Only A used to be queried, so an IPv6-only host looked dead.
func TestProbeFallsBackToAAAA(t *testing.T) {
	z := &fakeZone{
		records: map[string][]dns.RR{
			"v6.test.local.":    {rr(t, "v6.test.local. 60 IN AAAA 2001:db8::1")},
			"empty.test.local.": {rr(t, "empty.test.local. 60 IN TXT \"exists, but no address\"")},
			"v4.test.local.":    {rr(t, "v4.test.local. 60 IN A 192.0.2.30")},
		},
	}
	useResolvers(t, startFakeDNSServer(t, z.handle))

	rep := Probe([]string{"v6.test.local", "empty.test.local", "v4.test.local", "nope.test.local"}, 2, 1)

	if want := []string{"v6.test.local", "v4.test.local"}; !reflect.DeepEqual(rep.Alive, want) {
		t.Fatalf("Alive = %v, want %v", rep.Alive, want)
	}
	// AAAA is only asked when A came back NOERROR without records.
	for name, want := range map[string]int{"v6.test.local.": 1, "empty.test.local.": 1, "v4.test.local.": 0, "nope.test.local.": 0} {
		if got := z.count(name, dns.TypeAAAA); got != want {
			t.Errorf("AAAA queries for %s = %d, want %d", name, got, want)
		}
	}
}

// The AAAA follow-up goes to the resolver that answered the A query.
func TestProbeAsksAAAAOnTheSameResolver(t *testing.T) {
	newZone := func() *fakeZone {
		return &fakeZone{records: map[string][]dns.RR{}}
	}
	a, b := newZone(), newZone()
	hosts := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("v6-%d.test.local", i)
		hosts = append(hosts, name)
		rec := rr(t, name+". 60 IN AAAA 2001:db8::2")
		a.records[name+"."] = []dns.RR{rec}
		b.records[name+"."] = []dns.RR{rec}
	}
	useResolvers(t, startFakeDNSServer(t, a.handle), startFakeDNSServer(t, b.handle))

	rep := Probe(hosts, 2, 1)
	if len(rep.Alive) != len(hosts) {
		t.Fatalf("Alive = %v, want all %d IPv6-only hosts", rep.Alive, len(hosts))
	}
	for _, h := range hosts {
		for _, z := range []*fakeZone{a, b} {
			if z.count(h+".", dns.TypeA) != z.count(h+".", dns.TypeAAAA) {
				t.Errorf("%s: A and AAAA went to different resolvers", h)
			}
		}
	}
}

// A zone whose wildcard only has an AAAA record must be detected too, or
// the AAAA fallback would report every candidate under it as alive.
func TestProbeFiltersIPv6OnlyWildcard(t *testing.T) {
	z := &fakeZone{
		records: map[string][]dns.RR{
			"real.test.local.": {rr(t, "real.test.local. 60 IN AAAA 2001:db8::99")},
		},
		wildZone: "test.local.",
		wildcard: func(q dns.Question) ([]dns.RR, int) {
			if q.Qtype != dns.TypeAAAA {
				return nil, dns.RcodeSuccess
			}
			return []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")}}, dns.RcodeSuccess
		},
	}
	useResolvers(t, startFakeDNSServer(t, z.handle))

	rep := Probe([]string{"a.test.local", "real.test.local", "b.test.local"}, 2, 2)
	if !reflect.DeepEqual(rep.Alive, []string{"real.test.local"}) {
		t.Fatalf("Alive = %v, want only real.test.local", rep.Alive)
	}
	if got := rep.Wildcard["test.local"]; !reflect.DeepEqual(got, []string{"a.test.local", "b.test.local"}) {
		t.Fatalf("Wildcard[test.local] = %v, want [a.test.local b.test.local]", got)
	}
}

// Every lookup used to start at the first resolver, so one provider took
// the whole load. The starting resolver now rotates per host.
func TestProbeRotatesResolvers(t *testing.T) {
	const resolvers, hosts = 4, 40
	var mu sync.Mutex
	counts := make([]int, resolvers)
	addrs := make([]string, resolvers)
	for i := 0; i < resolvers; i++ {
		i := i
		addrs[i] = startFakeDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
			mu.Lock()
			counts[i]++
			mu.Unlock()
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(m)
		})
	}
	useResolvers(t, addrs...)

	candidates := make([]string, hosts)
	for i := range candidates {
		candidates[i] = fmt.Sprintf("w%d.test.local", i)
	}
	if rep := Probe(candidates, 2, 8); len(rep.Alive) != 0 {
		t.Fatalf("Alive = %v, want none", rep.Alive)
	}

	mu.Lock()
	defer mu.Unlock()
	for i, n := range counts {
		if n != hosts/resolvers {
			t.Fatalf("queries per resolver = %v, want %d each (resolver %d got %d)", counts, hosts/resolvers, i, n)
		}
	}
}

// With lookups spread over several resolvers, a wildcard that answers
// differently depending on the resolver (GeoDNS, CDN pools) must still be
// recognised whichever resolver a candidate happened to be asked on.
func TestProbeFiltersWildcardThatDiffersPerResolver(t *testing.T) {
	newResolver := func(wildcardIP string) *fakeZone {
		return &fakeZone{
			records:  map[string][]dns.RR{"real.test.local.": {rr(t, "real.test.local. 60 IN A 192.0.2.50")}},
			wildZone: "test.local.",
			wildcard: func(q dns.Question) ([]dns.RR, int) {
				if q.Qtype != dns.TypeA {
					return nil, dns.RcodeSuccess
				}
				return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(wildcardIP)}}, dns.RcodeSuccess
			},
		}
	}
	var addrs []string
	for i := 1; i <= 6; i++ {
		addrs = append(addrs, startFakeDNSServer(t, newResolver(fmt.Sprintf("203.0.113.%d", i)).handle))
	}
	useResolvers(t, addrs...)

	candidates := []string{"real.test.local"}
	for i := 0; i < 60; i++ {
		candidates = append(candidates, fmt.Sprintf("fake%d.test.local", i))
	}
	rep := Probe(candidates, 2, 4)

	if !reflect.DeepEqual(rep.Alive, []string{"real.test.local"}) {
		sort.Strings(rep.Alive)
		t.Fatalf("Alive = %v, want only real.test.local (every fake only matches the wildcard of the resolver it was asked on)", rep.Alive)
	}
	if rep.WildcardTotal != 60 {
		t.Fatalf("WildcardTotal = %d, want 60", rep.WildcardTotal)
	}
}

// Wildcard-only candidates are kept per zone for the HTTP check, in input
// order, without duplicates, and capped.
func TestProbeCollectsWildcardCandidatesPerZone(t *testing.T) {
	answer := func(q dns.Question) ([]dns.RR, int) {
		if q.Qtype != dns.TypeA {
			return nil, dns.RcodeSuccess
		}
		return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.51.100.1")}}, dns.RcodeSuccess
	}
	// Every name with at least one label in front of test.local resolves.
	addr := startFakeDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if strings.HasSuffix(strings.ToLower(q.Name), ".test.local.") {
			m.Answer, m.Rcode = answer(q)
		} else {
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	useResolvers(t, addr)

	var candidates []string
	for i := 0; i < MaxWildcardCandidates+25; i++ {
		candidates = append(candidates, fmt.Sprintf("w%d.test.local", i))
	}
	candidates = append(candidates, "w0.test.local", "x.dev.test.local", "y.dev.test.local")

	rep := Probe(candidates, 2, 64)

	if len(rep.Alive) != 0 {
		t.Fatalf("Alive has %d entries, want 0 in a zone where everything matches the wildcard", len(rep.Alive))
	}
	if rep.WildcardTotal != len(candidates) {
		t.Fatalf("WildcardTotal = %d, want %d", rep.WildcardTotal, len(candidates))
	}
	got := rep.Wildcard["test.local"]
	if len(got) != MaxWildcardCandidates {
		t.Fatalf("Wildcard[test.local] has %d candidates, want the cap of %d", len(got), MaxWildcardCandidates)
	}
	if !reflect.DeepEqual(got, candidates[:MaxWildcardCandidates]) {
		t.Fatalf("Wildcard[test.local] is not the first %d candidates in input order", MaxWildcardCandidates)
	}
	if got := rep.Wildcard["dev.test.local"]; !reflect.DeepEqual(got, []string{"x.dev.test.local", "y.dev.test.local"}) {
		t.Fatalf("Wildcard[dev.test.local] = %v, want [x.dev.test.local y.dev.test.local]", got)
	}
	if zones := rep.WildcardZones(); !reflect.DeepEqual(zones, []string{"dev.test.local", "test.local"}) {
		t.Fatalf("WildcardZones = %v", zones)
	}
}
