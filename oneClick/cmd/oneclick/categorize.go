package main

import (
	"net/url"
	"os"
	"sort"
	"strings"
	"unicode"
)

// keywordCategory describes one bucket of "interesting by name" targets
// (admin panels, dev/test environments) and how to recognise it from the
// words that make up a hostname or URL.
//
// Matching is done per token -- the alphanumeric runs left after splitting
// on dots, dashes, slashes, underscores and so on -- rather than as a raw
// substring of the whole line, because plain substring matching on short
// words is mostly noise: "test" is inside "latest", "contest" and
// "testimonials"; "dev" is inside "device"; "qa" is inside "qatar".
type keywordCategory struct {
	// substrings match anywhere inside a token. Only for words long and
	// specific enough that they never occur by accident ("admin" also
	// covers administrator, wp-admin, phpmyadmin, sysadmin, adminer...).
	substrings []string
	// tokens match a whole token, ignoring leading/trailing digits
	// (dev, dev2, 01dev, qa3 all match "dev"/"qa").
	tokens map[string]struct{}
	// prefixes match the start of a token (devapi, testapp, uatportal).
	prefixes []string
	// suffixes match the end of a token, digits trimmed (apidev, webuat).
	suffixes []string
	// stop lists real words that a prefix/suffix rule would otherwise
	// misfire on.
	stop map[string]struct{}
	// versions also matches API version segments: v1, v2, v10 (the letter
	// needs its number -- a bare "v", as in the cache-busting ?v=3 found on
	// every static asset, says nothing about an API).
	versions bool
}

func set(words ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(words))
	for _, w := range words {
		m[w] = struct{}{}
	}
	return m
}

var adminCategory = keywordCategory{
	substrings: []string{"admin"},
	tokens: set(
		"adm", "administrator", "administration", "superuser", "sysop",
		"cpanel", "whm", "plesk", "webmin", "cp", "acp", "panel", "controlpanel",
		"dashboard", "dashboards", "console", "manage", "manager", "management", "mgmt",
		"backoffice", "backend", "backstage", "staff", "moderator", "moderation",
		"supervisor", "operator", "internal", "intranet", "sudo", "superadmin",
	),
}

var devCategory = keywordCategory{
	substrings: []string{"staging", "preprod", "sandbox", "develop", "nonprod", "preproduction"},
	tokens: set(
		"dev", "devel", "test", "tests", "testing", "tst", "qa", "uat", "sit",
		"stage", "stag", "stg", "pre", "prerelease", "preview", "demo", "beta",
		"alpha", "lab", "labs", "debug", "int", "integration", "sbx", "canary",
		"temp", "tmp", "perf", "poc", "localhost", "nonprd",
	),
	prefixes: []string{"dev", "test", "uat", "stg", "qa"},
	suffixes: []string{"dev", "uat", "stg"},
	stop: set(
		"device", "devices", "devise", "devil", "devon",
		"testimonial", "testimonials", "testament",
		"qatar", "qantas", "qaeda",
	),
}

// apiCategory catches API hosts and endpoints: api/apis, also as a prefix
// or suffix (apiv2, apidocs, devapi, restapi), GraphQL, Swagger/OpenAPI
// docs, REST/RPC/SOAP/WSDL services, gateways, and version path segments
// like /v1/ or /v2/.
var apiCategory = keywordCategory{
	substrings: []string{"graphql", "swagger", "openapi"},
	tokens: set(
		"api", "apis", "rest", "restful", "gql", "graphiql", "rpc", "jsonrpc",
		"xmlrpc", "grpc", "soap", "wsdl", "odata", "gateway", "apigw", "gw",
		"websocket", "webservice", "webservices", "endpoint", "endpoints",
	),
	prefixes: []string{"api"},
	suffixes: []string{"api"},
	stop:     set("apiary", "apical", "apiece"),
	versions: true,
}

func (c *keywordCategory) matchToken(tok string) bool {
	if tok == "" {
		return false
	}
	if _, stopped := c.stop[tok]; stopped {
		return false
	}
	for _, s := range c.substrings {
		if strings.Contains(tok, s) {
			return true
		}
	}
	if c.versions && len(tok) >= 2 && len(tok) <= 4 && tok[0] == 'v' && strings.TrimFunc(tok[1:], unicode.IsDigit) == "" {
		return true
	}
	core := strings.TrimFunc(tok, unicode.IsDigit)
	if core == "" {
		return false
	}
	if _, ok := c.tokens[core]; ok {
		return true
	}
	for _, p := range c.prefixes {
		if strings.HasPrefix(tok, p) {
			return true
		}
	}
	for _, s := range c.suffixes {
		if strings.HasSuffix(core, s) {
			return true
		}
	}
	return false
}

func (c *keywordCategory) matchAny(tokens []string) bool {
	for _, t := range tokens {
		if c.matchToken(t) {
			return true
		}
	}
	return false
}

// tokenize lowercases s and splits it into alphanumeric runs.
func tokenize(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// hostTokens returns the tokens of host's subdomain part only. The
// registrable/target domain itself is stripped first: with a target like
// "devcorp.com" or "test-bank.com", matching on it would put every single
// host in scope into dev.txt and make the file useless.
func hostTokens(host string, roots []string) []string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	host = strings.TrimSuffix(host, ".")

	best := ""
	for _, r := range roots {
		if (host == r || strings.HasSuffix(host, "."+r)) && len(r) > len(best) {
			best = r
		}
	}
	switch {
	case best != "":
		host = strings.TrimSuffix(strings.TrimSuffix(host, best), ".")
	default:
		// Not under a known root (shouldn't happen after scope
		// filtering): fall back to dropping the last two labels.
		labels := strings.Split(host, ".")
		if len(labels) <= 2 {
			return nil
		}
		host = strings.Join(labels[:len(labels)-2], ".")
	}
	return tokenize(host)
}

// urlTokens returns the subdomain tokens of a URL's host plus the tokens of
// its path and its query parameter NAMES (values are user data -- e.g.
// utm_source=testing -- and would only add noise).
func urlTokens(raw string, roots []string) []string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil
	}
	toks := hostTokens(u.Host, roots)
	toks = append(toks, tokenize(u.Path)...)
	for name := range u.Query() {
		toks = append(toks, tokenize(name)...)
	}
	return toks
}

// categorizeTargets picks out the hosts and URLs whose names suggest an
// admin interface or a dev/test/staging environment. Each result lists the
// matching hosts first, then the matching URLs, both sorted and deduped.
func categorizeTargets(roots, hosts, urls []string) (admin, dev []string) {
	out := categorize(roots, hosts, urls, &adminCategory, &devCategory)
	return out[0], out[1]
}

// categorize sorts hosts and URLs into one list per category, in the order
// the categories are given. Each list holds the matching hosts first, then
// the matching URLs, both sorted and deduped. A target can land in several
// lists ("dev-api.example.com" is both dev and API).
func categorize(roots, hosts, urls []string, cats ...*keywordCategory) [][]string {
	normRoots := make([]string, 0, len(roots))
	for _, r := range roots {
		if r = normalizeRoot(r); r != "" {
			normRoots = append(normRoots, r)
		}
	}

	hostHits := make([][]string, len(cats))
	urlHits := make([][]string, len(cats))

	seenHost := map[string]struct{}{}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, ok := seenHost[h]; ok {
			continue
		}
		seenHost[h] = struct{}{}
		toks := hostTokens(h, normRoots)
		for i, c := range cats {
			if c.matchAny(toks) {
				hostHits[i] = append(hostHits[i], h)
			}
		}
	}

	seenURL := map[string]struct{}{}
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, ok := seenURL[u]; ok {
			continue
		}
		seenURL[u] = struct{}{}
		toks := urlTokens(u, normRoots)
		for i, c := range cats {
			if c.matchAny(toks) {
				urlHits[i] = append(urlHits[i], u)
			}
		}
	}

	out := make([][]string, len(cats))
	for i := range cats {
		sort.Strings(hostHits[i])
		sort.Strings(urlHits[i])
		out[i] = append(hostHits[i], urlHits[i]...)
	}
	return out
}

// normalizeRoot reduces a user-supplied target ("https://Example.com/",
// "*.example.com", "example.com:443") to a bare lowercase domain, or "" if
// nothing valid is left.
func normalizeRoot(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" || strings.HasPrefix(h, "#") {
		return ""
	}
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, ":"); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimLeft(h, "*.")
	h = strings.TrimRight(h, ".")
	if !hostnameRe.MatchString(h) {
		return ""
	}
	return h
}

// inScope reports whether host (optionally "host:port") is one of roots or
// a subdomain of one. An empty roots list means "no filtering".
func inScope(host string, roots []string) bool {
	if len(roots) == 0 {
		return true
	}
	h := strings.ToLower(host)
	if i := strings.LastIndex(h, ":"); i >= 0 {
		h = h[:i]
	}
	for _, r := range roots {
		if h == r || strings.HasSuffix(h, "."+r) {
			return true
		}
	}
	return false
}

// writeCategoryFiles builds admin.txt, dev.txt and api.txt from the run's
// final subdomain and URL lists and returns how many entries each received.
// All three files are always written (empty when nothing matches) so
// they're reliable paths for scripts to consume.
func writeCategoryFiles(roots []string, subsPath, urlsPath, adminPath, devPath, apiPath string) (int, int, int) {
	hosts, err := readLines(subsPath)
	if err != nil && !os.IsNotExist(err) {
		warn("Could not read %s for categorization: %v", subsPath, err)
	}
	urls, err := readLines(urlsPath)
	if err != nil && !os.IsNotExist(err) {
		warn("Could not read %s for categorization: %v", urlsPath, err)
	}

	out := categorize(roots, hosts, urls, &adminCategory, &devCategory, &apiCategory)
	for i, p := range []string{adminPath, devPath, apiPath} {
		if err := writeLines(p, out[i]); err != nil {
			warn("Could not write %s: %v", p, err)
		}
	}
	return len(out[0]), len(out[1]), len(out[2])
}
