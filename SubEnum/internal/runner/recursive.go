package runner

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"subenum/pkg/scraper"
	"subenum/pkg/utils"

	"github.com/cyinnove/logify"
)

// Recursive enumeration (-recursive) goes one level deeper below the
// subdomains already known. Passive sources and a wordlist are aimed at the
// root domain, so they find api.example.com but rarely
// v2.internal.api.example.com: names below a subdomain only turn up when
// that subdomain itself is enumerated.
//
// Doing that for every known subdomain would multiply the run by their
// number, so only the most promising parents are picked: the ones that
// already have names below them (where there are some, there are more), and
// the ones named after an environment or a piece of infrastructure
// (dev, staging, internal, corp, k8s, ...), which is where sub-zones are
// usually delegated.

// recursivePassiveParents is how many of the top parents are also looked
// up in the keyless passive sources. Kept small: every parent is one more
// request to each of ~25 third-party services.
const recursivePassiveParents = 10

// recursiveKeywords are leftmost labels that mark a subdomain as likely to
// have a namespace of its own below it.
var recursiveKeywords = func() map[string]struct{} {
	m := make(map[string]struct{})
	for _, k := range strings.Fields(`
		dev devel develop development stg stage staging test testing tst qa uat sit
		int integration internal intranet corp corporate intra private priv
		admin adm manage management mgmt api apis app apps application cloud
		k8s kube kubernetes cluster eks aks gke openshift
		prod production prd preprod pre pp nonprod sandbox sbx demo beta alpha canary preview
		lab labs research rnd
		vpn remote gateway gw proxy edge mail smtp mx cdn static assets
		svc service services tools tool infra infrastructure ops devops sre platform
		net network dmz lan local office hq dc datacenter
		eu us asia ap apac emea na latam uk de fr jp cn au ca sg
		east west north south central
		aws azure gcp oci
	`) {
		m[k] = struct{}{}
	}
	return m
}()

// builtinRecursiveWords is tried under each parent when no -w wordlist was
// given: the labels most often found one level below a subdomain.
var builtinRecursiveWords = strings.Fields(`
	www api dev staging stage stg test qa uat prod production preprod sandbox demo beta
	admin app apps portal web www2 m mobile
	mail smtp imap mx webmail email
	vpn remote gateway gw proxy lb edge origin cdn static assets images media files
	docs help support status
	auth sso login id accounts account
	dashboard console panel manage management cms
	internal intranet corp private secure
	ns1 ns2 dns
	db database sql mysql postgres redis mongo elastic search cache
	kibana grafana prometheus monitor monitoring metrics logs log
	jenkins ci build git gitlab repo registry docker
	jira confluence wiki
	ftp backup old new legacy
	v1 v2 v3 api2 graphql rest ws events
	data analytics reports
	crm payment payments billing shop store checkout
	partners clients
	service services svc tools infra ops devops
	k8s cluster cloud aws azure gcp storage uploads downloads
	public test1 dev1 lab labs preview canary alpha
	eu us asia ap uk de
`)

// recursiveParent is a subdomain worth enumerating below.
type recursiveParent struct {
	Name string
	// Children is how many known subdomains lie below it.
	Children int
	// Keyword is set when its leftmost label is (or contains, as a
	// "-"/"_"-separated part) one of recursiveKeywords.
	Keyword bool
}

// parentOf strips host's leftmost label ("" when there is none left).
func parentOf(host string) string {
	if i := strings.IndexByte(host, '.'); i >= 0 {
		return host[i+1:]
	}
	return ""
}

// hasRecursiveKeyword reports whether host's leftmost label is an
// environment/infrastructure keyword: the whole label ("k8s", "dev"), one
// of its "-"/"_"-separated parts ("api-internal"), or such a part without
// its trailing digits ("dev2", "eu-west-1").
func hasRecursiveKeyword(host string) bool {
	label, _, _ := strings.Cut(host, ".")
	if _, ok := recursiveKeywords[label]; ok {
		return true
	}
	for _, part := range strings.FieldsFunc(label, func(r rune) bool { return r == '-' || r == '_' }) {
		if _, ok := recursiveKeywords[part]; ok {
			return true
		}
		if _, ok := recursiveKeywords[strings.TrimRight(part, "0123456789")]; ok {
			return true
		}
	}
	return false
}

// pickRecursiveParents chooses at most max parents among known, the
// subdomains found so far under roots (the queried domains, which are
// never picked themselves: they are what the main run already enumerated).
//
// A parent qualifies when at least one known subdomain lies below it --
// whether the parent is itself in known or only implied by the names below
// it (a.b.example.com implies b.example.com even if that name has no
// record of its own) -- or when it is a known subdomain whose leftmost
// label is a keyword. They are ranked by number of known subdomains below
// them, then keyword ones first, then shallower names first.
func pickRecursiveParents(known, roots []string, max int) []recursiveParent {
	if max <= 0 {
		return nil
	}
	rootSet := make(map[string]struct{}, len(roots))
	for _, r := range roots {
		rootSet[r] = struct{}{}
	}

	children := make(map[string]int)
	var underRoot []string // known names strictly below a root
	for _, h := range known {
		if _, isRoot := rootSet[h]; isRoot {
			continue
		}
		// Walk up to the nearest root; names outside every root (there
		// shouldn't be any) are ignored rather than walked up to the TLD.
		var ancestors []string
		inScope := false
		for p := parentOf(h); p != ""; p = parentOf(p) {
			if _, isRoot := rootSet[p]; isRoot {
				inScope = true
				break
			}
			ancestors = append(ancestors, p)
		}
		if !inScope {
			continue
		}
		underRoot = append(underRoot, h)
		for _, p := range ancestors {
			children[p]++
		}
	}

	picked := make(map[string]*recursiveParent)
	for p, n := range children {
		picked[p] = &recursiveParent{Name: p, Children: n, Keyword: hasRecursiveKeyword(p)}
	}
	for _, h := range underRoot {
		if _, ok := picked[h]; !ok && hasRecursiveKeyword(h) {
			picked[h] = &recursiveParent{Name: h, Keyword: true}
		}
	}

	out := make([]recursiveParent, 0, len(picked))
	for _, p := range picked {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Children != b.Children {
			return a.Children > b.Children
		}
		if a.Keyword != b.Keyword {
			return a.Keyword
		}
		if da, db := strings.Count(a.Name, "."), strings.Count(b.Name, "."); da != db {
			return da < db
		}
		return a.Name < b.Name
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// runRecursive enumerates below the most interesting known subdomains: the
// keyless passive sources for the top recursivePassiveParents of them, then
// a DNS brute-force under each. It returns how many names were new.
func runRecursive(roots, wordlist []string, srcs []scraper.Source, client *http.Client, opts *Options, set *domainSet, stats *statsCollector, checkpoint func(stage string)) int {
	maxParents := opts.RecursiveMax
	if maxParents <= 0 {
		maxParents = DefaultRecursiveMax
	}
	maxWords := opts.RecursiveWords
	if maxWords <= 0 {
		maxWords = DefaultRecursiveWords
	}

	parents := pickRecursiveParents(set.Slice(), roots, maxParents)
	if len(parents) == 0 {
		const reason = "no subdomain with names below it or an environment/infrastructure name was found"
		stats.skip("recursive-bruteforce", "active", reason)
		stats.skip("recursive-passive", "passive", reason)
		logify.Infof("Recursive enumeration: nothing to do (%s)", reason)
		return 0
	}

	words, origin := wordlist, "the -w wordlist"
	if len(words) == 0 {
		words, origin = builtinRecursiveWords, "the built-in list"
	}
	if len(words) > maxWords {
		words = words[:maxWords]
	}

	names := make([]string, 0, len(parents))
	for _, p := range parents {
		names = append(names, p.Name)
	}
	logify.Infof("Recursive enumeration below %d parent subdomain(s), %d word(s) each from %s: %s", len(parents), len(words), origin, strings.Join(names, ", "))

	total := 0

	// Only the sources that need no API key: a recursive round must not
	// spend the (often tiny) quota of the keyed ones on sub-queries.
	var keyless []scraper.Source
	for _, s := range srcs {
		if !s.RequiresAPIKey() {
			keyless = append(keyless, s)
		}
	}
	if len(keyless) == 0 {
		stats.skip("recursive-passive", "passive", "no keyless passive source available")
	} else {
		for _, p := range parents[:min(len(parents), recursivePassiveParents)] {
			total += runRecursivePassive(p.Name, keyless, client, opts, set, stats)
		}
		if checkpoint != nil {
			checkpoint("recursive passive enumeration")
		}
	}

	for _, p := range parents {
		total += runRecursiveBruteForce(p.Name, words, opts, set, stats)
		if checkpoint != nil {
			checkpoint("recursive DNS brute-force of " + p.Name)
		}
	}
	return total
}

// runRecursivePassive asks the keyless sources about parent and keeps the
// names that lie under it. One "recursive-passive" stats record per parent.
func runRecursivePassive(parent string, keyless []scraper.Source, client *http.Client, opts *Options, set *domainSet, stats *statsCollector) int {
	start := time.Now()
	stats.begin("recursive-passive", "passive")
	var (
		mu      sync.Mutex
		raw     int
		valid   = make(map[string]struct{})
		failed  []string
		lastErr error
	)
	// No retry here: the main run already gave every source its second
	// chance, and a recursive round is ten more queries per source.
	added := querySources(parent, parent, keyless, client, opts, set, false, func(o sourceOutcome) {
		mu.Lock()
		defer mu.Unlock()
		raw += o.raw
		for _, n := range o.names {
			valid[n] = struct{}{}
		}
		if o.err != nil {
			failed = append(failed, o.src.Name())
			lastErr = o.err
		}
	})

	var err error
	if len(failed) == len(keyless) && len(valid) == 0 {
		err = fmt.Errorf("all %d source(s) failed, last error: %w", len(failed), lastErr)
	}
	stats.record("recursive-passive", "passive", raw, len(valid), added, time.Since(start), err)

	sort.Strings(failed)
	line := fmt.Sprintf("[method] recursive-passive: %d result(s), %d valid under %s, %d new from %d keyless source(s)", raw, len(valid), parent, added, len(keyless))
	if len(failed) > 0 {
		line += fmt.Sprintf(" (%d failed: %s)", len(failed), strings.Join(failed, ", "))
	}
	if err != nil {
		logify.Errorf("%s: %s", line, oneLine(redactErr(err)))
	} else {
		logify.Infof("%s", line)
	}
	return added
}

// runRecursiveBruteForce DNS-probes word.parent for every word, skipping
// the names already known. One "recursive-bruteforce" stats record per
// parent.
func runRecursiveBruteForce(parent string, words []string, opts *Options, set *domainSet, stats *statsCollector) int {
	start := time.Now()
	stats.begin("recursive-bruteforce", "active")
	seen := make(map[string]struct{}, len(words))
	candidates := make([]string, 0, len(words))
	for _, w := range words {
		h := utils.NormalizeHost(w + "." + parent)
		if h == "" || !utils.InScope(h, parent) || set.Has(h) {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		candidates = append(candidates, h)
	}

	o := probeCandidates(candidates, opts, set, stats)
	stats.record("recursive-bruteforce", "active", len(candidates), o.resolved, o.added, time.Since(start), nil)
	logify.Infof("[method] recursive-bruteforce: %d candidate(s), %d resolved (%d dangling CNAME), %d new under %s", len(candidates), o.resolved, o.dangling, o.added, parent)
	return o.added + o.httpAdded
}
