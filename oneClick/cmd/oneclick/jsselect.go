package main

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Choosing which JS files to analyze.
//
// Archives list every version of every file a site ever served. A big
// site's history easily holds a million JS URLs that are a few thousand
// files in many versions: the same path with a different build hash,
// cache-buster, store id or query string. Analyzing each version costs a
// request (and, for the many dead ones, a slow archive lookup) and finds
// the same things again. So the JS URLs are grouped by template -- the
// URL with its query dropped and its variable path tokens replaced -- and
// only a few of each group are analyzed, the most promising first; the
// total per run is capped as well (-max-js; -js-all turns all of this
// off). What is left out is listed in js_not_analyzed.txt.

const (
	// jsPerTemplate is how many versions of one file are analyzed.
	jsPerTemplate = 2
	// defaultMaxJS caps the JS files analyzed in one jsAnalyzer run.
	defaultMaxJS = 20000
)

// maxJSFiles is the effective -max-js value: 0 (not set, or a run from an
// older version) is the default, a negative value means no cap.
func maxJSFiles(v int) int {
	switch {
	case v == 0:
		return defaultMaxJS
	case v < 0:
		return 0
	}
	return v
}

var (
	jsUUIDRe   = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	jsHexRe    = regexp.MustCompile(`^[0-9A-Fa-f]{6,}$`)
	jsAlnumRe  = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	jsLabelRe  = regexp.MustCompile(`^([a-z][a-z-]*?)-?[0-9]+$`)
	jsTokenSep = regexp.MustCompile(`[-_.~]`)
)

// jsVariableToken reports whether one piece of a path segment looks like
// a version, hash or id rather than a name.
func jsVariableToken(t string) bool {
	if t == "" {
		return false
	}
	digits, letters := 0, 0
	for _, c := range t {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		}
	}
	switch {
	case digits == len(t):
		return true
	case digits > 0 && jsHexRe.MatchString(t):
		return true
	case len(t) >= 8 && digits >= 2 && letters >= 2 && jsAlnumRe.MatchString(t):
		return true
	}
	return false
}

// jsTemplateSegment replaces the variable tokens of one path segment.
func jsTemplateSegment(s string) string {
	if jsUUIDRe.MatchString(s) {
		return "*"
	}
	var b strings.Builder
	last := 0
	for _, loc := range jsTokenSep.FindAllStringIndex(s, -1) {
		tok := s[last:loc[0]]
		if jsVariableToken(tok) {
			b.WriteByte('*')
		} else {
			b.WriteString(tok)
		}
		b.WriteString(s[loc[0]:loc[1]])
		last = loc[1]
	}
	if tok := s[last:]; jsVariableToken(tok) {
		b.WriteByte('*')
	} else {
		b.WriteString(tok)
	}
	return b.String()
}

// jsTemplate is the shape of a JS URL: host with numbered labels collapsed
// (cdn11 and cdn2 serve the same files), path with versions, hashes and
// ids replaced by "*", no query or fragment.
func jsTemplate(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	labels := strings.Split(strings.ToLower(u.Hostname()), ".")
	for i, l := range labels {
		if m := jsLabelRe.FindStringSubmatch(l); m != nil && i < len(labels)-2 {
			labels[i] = m[1] + "*"
		}
	}
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		segs[i] = jsTemplateSegment(s)
	}
	host := strings.Join(labels, ".")
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return strings.ToLower(u.Scheme) + "://" + host + strings.Join(segs, "/")
}

// jsSelection is what selectJS decided for the JS URLs not analyzed yet.
type jsSelection struct {
	Analyze    []string // handed to jsAnalyzer, most promising first
	Duplicates []string // more versions of a file already chosen enough times
	OverCap    []string // beyond -max-js
}

// selectJS picks the files to analyze from todo. seen counts how many
// versions of each template earlier runs already analyzed; rank orders
// candidates (lower is better: a script the probe saw on a live page
// before one on a live host before one only known from an archive).
// perTemplate <= 0 disables the grouping, maxFiles <= 0 the cap.
func selectJS(todo []string, seen map[string]int, rank func(string) int, perTemplate, maxFiles int) jsSelection {
	type cand struct {
		url   string
		rank  int
		order int // position within its template group
	}
	groups := map[string][]cand{}
	var tplOrder []string
	for _, u := range todo {
		t := u
		if perTemplate > 0 {
			t = jsTemplate(u)
		}
		if _, ok := groups[t]; !ok {
			tplOrder = append(tplOrder, t)
		}
		groups[t] = append(groups[t], cand{url: u, rank: rank(u)})
	}
	var sel jsSelection
	var picked []cand
	for _, t := range tplOrder {
		g := groups[t]
		sort.SliceStable(g, func(i, j int) bool {
			a, b := g[i], g[j]
			if a.rank != b.rank {
				return a.rank < b.rank
			}
			// The clean URL before cache-busted copies of it, then the
			// shorter one.
			aq, bq := strings.ContainsAny(a.url, "?#"), strings.ContainsAny(b.url, "?#")
			if aq != bq {
				return !aq
			}
			if len(a.url) != len(b.url) {
				return len(a.url) < len(b.url)
			}
			return a.url < b.url
		})
		room := len(g)
		if perTemplate > 0 {
			room = max(perTemplate-seen[t], 0)
		}
		for i, c := range g {
			if i < room {
				c.order = i
				picked = append(picked, c)
			} else {
				sel.Duplicates = append(sel.Duplicates, c.url)
			}
		}
	}
	// Under the cap, cover as many files as possible: every file's best
	// version before any file's second one.
	sort.SliceStable(picked, func(i, j int) bool {
		if picked[i].rank != picked[j].rank {
			return picked[i].rank < picked[j].rank
		}
		if picked[i].order != picked[j].order {
			return picked[i].order < picked[j].order
		}
		return picked[i].url < picked[j].url
	})
	for i, c := range picked {
		if maxFiles > 0 && i >= maxFiles {
			sel.OverCap = append(sel.OverCap, c.url)
		} else {
			sel.Analyze = append(sel.Analyze, c.url)
		}
	}
	sort.Strings(sel.Duplicates)
	sort.Strings(sel.OverCap)
	return sel
}

// templateCounts counts the URLs of each template.
func templateCounts(urls []string) map[string]int {
	out := make(map[string]int, len(urls))
	for _, u := range urls {
		out[jsTemplate(u)]++
	}
	return out
}
