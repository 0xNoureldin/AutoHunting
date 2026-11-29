package dnsprobe

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"math/rand"
	"strings"
	"sync"

	"github.com/cyinnove/logify"
	"github.com/miekg/dns"

	"subenum/pkg/client"
)

type ProbeResult struct {
	Host    string
	Results []*client.Result
}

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
	once   sync.Once
	values map[string]struct{} // nil: zone has no wildcard
}

func newWildcardCache() *wildcardCache {
	return &wildcardCache{zones: make(map[string]*wildcardEntry)}
}

func (c *wildcardCache) get(zone string, timeout int) map[string]struct{} {
	c.mu.Lock()
	e, ok := c.zones[zone]
	if !ok {
		e = &wildcardEntry{}
		c.zones[zone] = e
	}
	c.mu.Unlock()

	e.once.Do(func() {
		e.values = detectWildcardValues(zone, timeout)
		if e.values != nil {
			logify.Infof("Wildcard DNS detected for *.%s -- filtering candidates that only resolve to it", zone)
		}
	})
	return e.values
}

// runDnsProbe resolves host and reports it alive only when it has an A
// answer that isn't just its parent zone's wildcard.
//
// Resolvers are only tried in turn while they fail to give a definitive
// answer (network error, SERVFAIL, REFUSED). NXDOMAIN or NOERROR is the
// answer: asking the remaining resolvers the same question used to cost up
// to 8 round trips for every non-existent candidate -- i.e. for nearly
// every word in a brute-force wordlist.
func runDnsProbe(timeout int, host string, wc *wildcardCache) *ProbeResult {
	var results []*client.Result

	// client.Query only errors on a genuine network/transport failure
	// (timeout, connection refused, ...). Track it per host rather than per
	// resolver attempt: one flaky resolver among several shouldn't be
	// reported as if the whole probe failed.
	var queryErr error
	answered := false

resolvers:
	for _, r := range client.DefaultResolvers {
		result, err := client.Query(host, timeout, dns.TypeA, r)
		if err != nil {
			queryErr = err
			continue
		}
		if result == nil {
			continue
		}

		switch result.DNStatus {
		case "NXDOMAIN":
			answered = true
			break resolvers
		case "NOERROR":
			answered = true
			if len(result.Values) > 0 && !isWildcardAnswer(result, wc.get(parentZone(host), timeout)) {
				results = append(results, result)
			}
			break resolvers
		default:
			// SERVFAIL / REFUSED / ...: this resolver couldn't answer, try
			// the next one.
			continue
		}
	}

	if !answered && queryErr != nil {
		logify.Errorf("DNS probe for %s: every resolver failed, last error: %v", host, queryErr)
	}

	return &ProbeResult{
		Host:    host,
		Results: results,
	}
}

// ProbeSubdomains concurrently probes a list of subdomains and returns only the alive ones
func ProbeSubdomains(subdomains []string, timeout int, concurrency int) []string {
	if len(subdomains) == 0 {
		return []string{}
	}
	if concurrency <= 0 {
		concurrency = 1
	}

	semaphore := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	aliveSubdomains := []string{}
	wc := newWildcardCache()

	// ProbeSubdomains is shared by both the alterx permutation feature and
	// wordlist DNS brute-force, so "candidate(s)" is used here rather than
	// "mutation(s)" -- only the former caller actually mutates anything.
	logify.Infof("Probing %d candidate(s) with concurrency %d", len(subdomains), concurrency)

	for _, subdomain := range subdomains {
		// Acquire before spawning, so a mutation run producing hundreds of
		// thousands of candidates doesn't park that many goroutines at once.
		semaphore <- struct{}{}
		wg.Add(1)
		go func(host string) {
			defer func() {
				<-semaphore
				wg.Done()
			}()

			result := runDnsProbe(timeout, host, wc)
			if len(result.Results) > 0 {
				logify.Infof("Discovered alive subdomain: %s", host)
				mu.Lock()
				aliveSubdomains = append(aliveSubdomains, host)
				mu.Unlock()
			}
		}(subdomain)
	}

	wg.Wait()

	logify.Infof("DNS probing completed: %d/%d alive", len(aliveSubdomains), len(subdomains))

	return aliveSubdomains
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
	if res != nil && res.DNStatus == "NOERROR" && len(res.Values) > 0 {
		return res, true
	}
	return nil, false
}

// detectWildcardValues samples several random names under zone and returns
// the union of every answer value seen, or nil if none resolved.
func detectWildcardValues(zone string, timeout int) map[string]struct{} {
	if zone == "" {
		return nil
	}
	var values map[string]struct{}
	for i := 0; i < wildcardSamples; i++ {
		label, err := randomLabel()
		if err != nil {
			continue
		}
		res := queryAnyResolver(label+"."+zone, timeout)
		if res == nil || res.DNStatus != "NOERROR" || len(res.Values) == 0 {
			// The first sample coming back NXDOMAIN settles it: there's no
			// wildcard, no need to spend more queries confirming.
			if i == 0 {
				return nil
			}
			continue
		}
		if values == nil {
			values = make(map[string]struct{})
		}
		for _, v := range res.Values {
			values[strings.ToLower(v)] = struct{}{}
		}
	}
	return values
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

// queryAnyResolver tries resolvers (starting from a random one, to spread
// load) until one gives a definitive answer. A single unreachable resolver
// used to make wildcard detection silently report "no wildcard", letting
// every candidate in a wildcarded zone through as alive.
func queryAnyResolver(name string, timeout int) *client.Result {
	n := len(client.DefaultResolvers)
	if n == 0 {
		return nil
	}
	start := rand.Intn(n)
	for i := 0; i < n; i++ {
		r := client.DefaultResolvers[(start+i)%n]
		res, err := client.Query(name, timeout, dns.TypeA, r)
		if err != nil || res == nil {
			continue
		}
		if res.DNStatus == "NOERROR" || res.DNStatus == "NXDOMAIN" {
			return res
		}
	}
	return nil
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
