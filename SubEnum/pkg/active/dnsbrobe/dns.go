package dnsprobe

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cyinnove/logify"
	"github.com/miekg/dns"

	"subenum/pkg/client"
)

// ProbeResult is the outcome of resolving one candidate.
type ProbeResult struct {
	Host string
	// Results is non-empty when the candidate is alive: it has an answer
	// that is not just its parent zone's wildcard.
	Results []*client.Result
	// Dangling is set (together with Results) when the answer was NXDOMAIN
	// but still carried a CNAME: the name exists and points at a target
	// that no longer does -- a subdomain-takeover candidate.
	Dangling bool
	// Wildcard is set (and Results left empty) when the candidate does
	// resolve, but only to what the wildcard of Zone hands out for any
	// name, so DNS alone can't tell whether it is a real host.
	Wildcard bool
	// WildcardDangling narrows Wildcard: the wildcard answer itself is a
	// dangling CNAME, so there is no address an HTTP check could talk to.
	WildcardDangling bool
	// Unanswered is set when no resolver answered at all (every one timed
	// out or failed at the network level); Err is the last such error. The
	// candidate's fate is unknown, not "dead".
	Unanswered bool
	Err        error
	// Zone is the candidate's parent zone (set when Wildcard is).
	Zone string
}

// Report is what one Probe run found.
type Report struct {
	// Alive lists, in input order, every candidate with a DNS answer of its
	// own: an A or AAAA record, a CNAME chain, or a dangling CNAME.
	Alive []string
	// Dangling maps the subset of Alive that are dangling CNAMEs (NXDOMAIN
	// rcode with a CNAME in the answer) to their CNAME target(s).
	Dangling map[string]string
	// Wildcard maps a wildcard zone to the candidates under it whose answer
	// equals the wildcard's (input order, deduplicated, at most
	// MaxWildcardCandidates per zone). DNS can't tell these apart from
	// names that don't exist; ValidateWildcardHTTP can.
	Wildcard map[string][]string
	// WildcardTotal counts every wildcard-only candidate, including the ones
	// dropped by the per-zone cap and the ones under a dangling wildcard.
	WildcardTotal int
	// DanglingWildcards maps zones whose wildcard record is itself a
	// dangling CNAME to its target(s).
	DanglingWildcards map[string]string
}

// MaxWildcardCandidates caps how many wildcard-only candidates per zone are
// kept for HTTP validation.
const MaxWildcardCandidates = 2000

// wildcardSamples is how many random, guaranteed-absent names are resolved
// per zone to learn what its wildcard record answers with. A CDN-backed
// wildcard often rotates through a pool of IPs, so a single sample would
// miss part of that pool and let candidates landing on the rest of it
// through as false positives.
const wildcardSamples = 3

// wildcardCache remembers, per parent zone, the set of answers that zone's
// wildcard record (if any) hands out. Detection used to run once per
// *candidate* -- an extra lookup for every one of thousands of brute-force
// words, all asking the same question about the same zone -- and only ever
// checked the registrable domain (random.example.com), missing wildcards
// configured deeper (*.dev.example.com).
type wildcardCache struct {
	mu    sync.Mutex
	zones map[string]*wildcardEntry
}

type wildcardEntry struct {
	once sync.Once
	mu   sync.RWMutex
	// values is nil when the zone has no wildcard.
	values map[string]struct{}
	// dangling: the wildcard is a CNAME to a target that doesn't exist
	// (random names answer NXDOMAIN, yet with a CNAME record).
	dangling bool
	target   string
}

func newWildcardCache() *wildcardCache {
	return &wildcardCache{zones: make(map[string]*wildcardEntry)}
}

func (c *wildcardCache) get(zone string, timeout int) *wildcardEntry {
	c.mu.Lock()
	e, ok := c.zones[zone]
	if !ok {
		e = &wildcardEntry{}
		c.zones[zone] = e
	}
	c.mu.Unlock()

	e.once.Do(func() {
		values, dangling, target := detectWildcardValues(zone, timeout)
		e.mu.Lock()
		e.values, e.dangling, e.target = values, dangling, target
		e.mu.Unlock()
		switch {
		case values == nil:
		case dangling:
			logify.Infof("Dangling wildcard CNAME detected: *.%s -> %s does not exist (takeover candidate for every name under it) -- filtering candidates that only match it", zone, target)
		default:
			logify.Infof("Wildcard DNS detected for *.%s -- candidates that only resolve to it are checked over HTTP instead", zone)
		}
	})
	return e
}

// exists reports whether the zone has a wildcard record.
func (e *wildcardEntry) exists() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.values != nil
}

// matches reports whether result is just the zone's wildcard answer.
func (e *wildcardEntry) matches(result *client.Result) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return isWildcardAnswer(result, e.values)
}

// add records more values the zone's wildcard was seen answering with.
func (e *wildcardEntry) add(values []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.values == nil {
		return
	}
	for _, v := range values {
		e.values[strings.ToLower(v)] = struct{}{}
	}
}

// danglingZones returns the zones whose wildcard is a dangling CNAME.
func (c *wildcardCache) danglingZones() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out map[string]string
	for zone, e := range c.zones {
		e.mu.RLock()
		if e.values != nil && e.dangling {
			if out == nil {
				out = make(map[string]string)
			}
			out[zone] = e.target
		}
		e.mu.RUnlock()
	}
	return out
}

// resolverCursor rotates the resolver each lookup starts with. Every lookup
// used to start at the first resolver, so one provider took the whole load
// of a brute-force run (and its rate limiting decided the run's accuracy).
var resolverCursor atomic.Uint32

func nextResolverStart() int {
	return int((resolverCursor.Add(1) - 1) % (1 << 30))
}

// queryResolver asks one resolver about host. It returns nil when the
// resolver gave no definitive answer (SERVFAIL, REFUSED, ...), and an
// error only on a genuine network/transport failure (timeout, connection
// refused, ...).
//
// When the A query comes back NOERROR without any record (the name exists,
// it just has no A record), AAAA is asked on the same resolver and that
// answer is returned instead if it has one: an IPv6-only host is alive too.
func queryResolver(resolver, host string, timeout int) (*client.Result, error) {
	result, err := client.Query(host, timeout, dns.TypeA, resolver)
	if err != nil || result == nil {
		return nil, err
	}
	switch result.DNStatus {
	case "NXDOMAIN":
		return result, nil
	case "NOERROR":
		if len(result.Values) == 0 {
			v6, err := client.Query(host, timeout, dns.TypeAAAA, resolver)
			if err == nil && v6 != nil && v6.DNStatus == "NOERROR" && len(v6.Values) > 0 {
				return v6, nil
			}
		}
		return result, nil
	}
	return nil, nil
}

// lookup resolves host, trying the resolvers in turn from index start (mod
// the number of resolvers) until one gives a definitive answer. It returns
// that answer and the resolver it came from, or nil when none answered,
// with the last transport error if there was one.
//
// Resolvers are only tried in turn while they fail to answer (network
// error, SERVFAIL, REFUSED). NXDOMAIN or NOERROR is the answer: asking the
// remaining resolvers the same question used to cost up to 8 round trips
// for every non-existent candidate -- i.e. for nearly every word in a
// brute-force wordlist.
func lookup(host string, timeout int, start int) (*client.Result, string, error) {
	resolvers := client.DefaultResolvers
	n := len(resolvers)
	if n == 0 {
		return nil, "", nil
	}
	start = ((start % n) + n) % n

	// Track the error per host rather than per resolver attempt: one flaky
	// resolver among several shouldn't be reported as if the whole probe
	// failed.
	var lastErr error
	for i := 0; i < n; i++ {
		r := resolvers[(start+i)%n]
		result, err := queryResolver(r, host, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		if result != nil {
			return result, r, nil
		}
	}
	return nil, "", lastErr
}

// isDangling reports whether result is a dangling CNAME: rcode NXDOMAIN,
// yet a CNAME record in the answer section. The queried name exists and
// points at a target that doesn't.
func isDangling(result *client.Result) bool {
	return result != nil && result.DNStatus == "NXDOMAIN" && len(result.CNAMEs) > 0
}

// hasAnswer reports whether result says the queried name exists with data:
// an address record, a CNAME chain, or a dangling CNAME.
func hasAnswer(result *client.Result) bool {
	if result == nil {
		return false
	}
	switch result.DNStatus {
	case "NOERROR":
		return len(result.Values) > 0
	case "NXDOMAIN":
		return len(result.CNAMEs) > 0
	}
	return false
}

// runDnsProbe resolves host and reports it alive only when it has an answer
// (A, AAAA, or a CNAME -- dangling or not) that isn't just its parent
// zone's wildcard.
func runDnsProbe(timeout int, host string, wc *wildcardCache) *ProbeResult {
	pr := &ProbeResult{Host: host}

	result, resolver, err := lookup(host, timeout, nextResolverStart())
	if result == nil {
		pr.Unanswered, pr.Err = err != nil, err
		return pr
	}
	if !hasAnswer(result) {
		return pr
	}

	zone := parentZone(host)
	wild := wc.get(zone, timeout)
	if wild.exists() && !wild.matches(result) {
		// Lookups rotate over the resolvers, and a wildcard backed by a CDN
		// or GeoDNS pool answers differently depending on who asks: the
		// zone's samples may all have come from other resolvers. Before
		// trusting the mismatch, ask the resolver that answered for this
		// candidate what a random name under the zone gets from it.
		if label, err := randomLabel(); err == nil {
			if sample, _ := queryResolver(resolver, label+"."+zone, timeout); hasAnswer(sample) {
				wild.add(sample.Values)
			}
		}
	}
	if wild.matches(result) {
		pr.Wildcard = true
		pr.WildcardDangling = isDangling(result)
		pr.Zone = zone
		return pr
	}

	pr.Results = append(pr.Results, result)
	pr.Dangling = isDangling(result)
	return pr
}

// Candidate states kept per input index by Probe.
const (
	stateDead uint8 = iota
	stateAlive
	stateWildcard
)

// Probe concurrently resolves candidates and reports the alive ones, the
// dangling CNAMEs among them, and the candidates DNS can't decide on
// because their zone has a wildcard record.
func Probe(candidates []string, timeout int, concurrency int) *Report {
	return ProbeStream(candidates, timeout, concurrency, nil)
}

// ProbeStream is Probe that also reports every alive candidate through
// onAlive the moment it resolves (from the probing goroutines, so onAlive
// must be safe for concurrent use). A caller that stores names as they
// arrive keeps them when a long probe is interrupted; the returned Report
// is the same as Probe's.
func ProbeStream(candidates []string, timeout int, concurrency int, onAlive func(host string)) *Report {
	rep := &Report{Alive: []string{}}
	if len(candidates) == 0 {
		return rep
	}
	if concurrency <= 0 {
		concurrency = 1
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	states := make([]uint8, len(candidates))
	wc := newWildcardCache()

	// Probe is shared by the alterx permutation feature, wordlist DNS
	// brute-force and recursive enumeration, so "candidate(s)" is used here
	// rather than "mutation(s)" -- only the first caller actually mutates
	// anything.
	logify.Infof("Probing %d candidate(s) with concurrency %d", len(candidates), concurrency)

	var unanswered []int
	probe := func(i int, host string, last bool) {
		result := runDnsProbe(timeout, host, wc)
		switch {
		case result.Unanswered && !last:
			mu.Lock()
			unanswered = append(unanswered, i)
			mu.Unlock()
			return
		case result.Unanswered:
			logify.Errorf("DNS probe for %s: no resolver answered (asked twice), last error: %v", host, result.Err)
			return
		}
		switch {
		case len(result.Results) > 0 && result.Dangling:
			target := strings.Join(result.Results[0].CNAMEs, " -> ")
			logify.Infof("Discovered dangling CNAME (subdomain takeover candidate): %s -> %s (target does not exist)", host, target)
			mu.Lock()
			states[i] = stateAlive
			if rep.Dangling == nil {
				rep.Dangling = make(map[string]string)
			}
			rep.Dangling[host] = target
			mu.Unlock()
			if onAlive != nil {
				onAlive(host)
			}
		case len(result.Results) > 0:
			logify.Infof("Discovered alive subdomain: %s", host)
			mu.Lock()
			states[i] = stateAlive
			mu.Unlock()
			if onAlive != nil {
				onAlive(host)
			}
		case result.Wildcard:
			mu.Lock()
			rep.WildcardTotal++
			if !result.WildcardDangling {
				states[i] = stateWildcard
			}
			mu.Unlock()
		}
	}
	run := func(indexes []int, concurrency int, last bool) {
		sem := make(chan struct{}, concurrency)
		for _, i := range indexes {
			// Acquire before spawning, so a mutation run producing hundreds
			// of thousands of candidates doesn't park that many goroutines.
			sem <- struct{}{}
			wg.Add(1)
			go func(i int) {
				defer func() {
					<-sem
					wg.Done()
				}()
				probe(i, candidates[i], last)
			}(i)
		}
		wg.Wait()
	}
	all := make([]int, len(candidates))
	for i := range all {
		all[i] = i
	}
	run(all, concurrency, false)
	// Candidates no resolver answered (a burst of timeouts when the
	// network or the resolvers are saturated) are not dead, only unknown:
	// they are asked once more, more slowly, instead of being dropped.
	if len(unanswered) > 0 {
		retry := slices.Clone(unanswered)
		sort.Ints(retry)
		logify.Infof("%d candidate(s) got no answer from any resolver (timeouts): asking them again at a quarter of the concurrency", len(retry))
		run(retry, max(concurrency/4, 1), true)
	}

	seen := make(map[string]struct{})
	dropped := 0
	for i, st := range states {
		host := candidates[i]
		switch st {
		case stateAlive:
			rep.Alive = append(rep.Alive, host)
		case stateWildcard:
			if _, dup := seen[host]; dup {
				continue
			}
			zone := parentZone(host)
			if len(rep.Wildcard[zone]) >= MaxWildcardCandidates {
				dropped++
				continue
			}
			seen[host] = struct{}{}
			if rep.Wildcard == nil {
				rep.Wildcard = make(map[string][]string)
			}
			rep.Wildcard[zone] = append(rep.Wildcard[zone], host)
		}
	}
	rep.DanglingWildcards = wc.danglingZones()

	logify.Infof("DNS probing completed: %d/%d alive (%d dangling CNAME, %d matching a wildcard record)", len(rep.Alive), len(candidates), len(rep.Dangling), rep.WildcardTotal)
	if dropped > 0 {
		logify.Errorf("Wildcard candidates: %d dropped by the cap of %d per zone -- they are not checked over HTTP", dropped, MaxWildcardCandidates)
	}

	return rep
}

// WildcardZones returns the report's wildcard zones, sorted.
func (r *Report) WildcardZones() []string {
	zones := make([]string, 0, len(r.Wildcard))
	for z := range r.Wildcard {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	return zones
}

// ProbeSubdomains concurrently probes a list of subdomains and returns only
// the alive ones (see Probe, which also reports dangling CNAMEs and the
// wildcard-only candidates).
func ProbeSubdomains(subdomains []string, timeout int, concurrency int) []string {
	return Probe(subdomains, timeout, concurrency).Alive
}

// parentZone strips host's first label: "a.dev.example.com" ->
// "dev.example.com". A wildcard record that would answer for host lives
// at "*.<parent>" (or, via closest-encloser matching, higher up -- which a
// random name under the parent also hits), so that's the zone to sample.
func parentZone(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if i := strings.Index(host, "."); i >= 0 {
		return host[i+1:]
	}
	return ""
}

// detectWildcard probes a random, practically guaranteed-absent name one
// label below host's parent zone and, if it resolves, returns that result
// as the "wildcard" answer every genuinely nonexistent name there gets.
//
// The probe label MUST be a single, syntactically valid DNS label: a
// wildcard record ("*.domain.tld") only matches a query name with exactly
// one extra label in front of it, so a malformed probe -- one containing
// literal "." characters of its own, like a timestamp string -- turns
// into several extra labels and will never match the wildcard regardless
// of whether one is actually configured.
func detectWildcard(host string) (*client.Result, bool) {
	zone := parentZone(host)
	if zone == "" {
		return nil, false
	}
	label, err := randomLabel()
	if err != nil {
		return nil, false
	}
	res := queryAnyResolver(label+"."+zone, 10)
	if hasAnswer(res) {
		return res, true
	}
	return nil, false
}

// detectWildcardValues samples several random names under zone and returns
// the union of every answer value seen, or nil if none resolved.
//
// A sample counts as a wildcard answer when it carries data: an address
// (A, or AAAA for an IPv6-only wildcard), a CNAME chain, or a dangling
// CNAME -- rcode NXDOMAIN with a CNAME in the answer, which is what
// "*.zone CNAME deleted-target" looks like. dangling is true when every
// answering sample was of that last kind; target is the CNAME target seen.
func detectWildcardValues(zone string, timeout int) (values map[string]struct{}, dangling bool, target string) {
	if zone == "" {
		return nil, false, ""
	}
	answered, danglingAnswers := 0, 0
	for i := 0; i < wildcardSamples; i++ {
		label, err := randomLabel()
		if err != nil {
			continue
		}
		res := queryAnyResolver(label+"."+zone, timeout)
		if !hasAnswer(res) {
			// The first sample coming back empty settles it: there's no
			// wildcard, no need to spend more queries confirming.
			if i == 0 {
				return nil, false, ""
			}
			continue
		}
		answered++
		if isDangling(res) {
			danglingAnswers++
			if target == "" {
				target = strings.Join(res.CNAMEs, " -> ")
			}
		}
		if values == nil {
			values = make(map[string]struct{})
		}
		for _, v := range res.Values {
			values[strings.ToLower(v)] = struct{}{}
		}
	}
	return values, answered > 0 && danglingAnswers == answered, target
}

// isWildcardAnswer reports whether every value in result is one the zone's
// wildcard also hands out -- i.e. the candidate is indistinguishable from a
// name that doesn't exist.
func isWildcardAnswer(result *client.Result, wildcard map[string]struct{}) bool {
	if wildcard == nil || result == nil || len(result.Values) == 0 {
		return false
	}
	for _, v := range result.Values {
		if _, ok := wildcard[strings.ToLower(v)]; !ok {
			return false
		}
	}
	return true
}

// queryAnyResolver resolves name the way a candidate is resolved (see
// lookup), starting from the next resolver in the rotation. A single
// unreachable resolver used to make wildcard detection silently report "no
// wildcard", letting every candidate in a wildcarded zone through as alive.
func queryAnyResolver(name string, timeout int) *client.Result {
	res, _, _ := lookup(name, timeout, nextResolverStart())
	return res
}

// randomLabel returns a random, fixed-length hex string safe to use as a
// single DNS label (letters and digits only -- no dots, spaces, or other
// characters that would split into extra labels or get rejected outright).
func randomLabel() (string, error) {
	b := make([]byte, 8)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
