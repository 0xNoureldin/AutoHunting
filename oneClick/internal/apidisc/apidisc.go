// Package apidisc finds API documentation and GraphQL endpoints on live web
// services: OpenAPI/Swagger documents, Swagger UI and other documentation
// pages, GraphQL endpoints (and whether introspection is on), OpenID
// configuration, WADL/WSDL descriptions and Spring Boot actuators.
//
// For every base URL a fixed list of well-known locations is requested.
// What is reported is decided by the content of the answers, never by the
// status code alone, and answers that look like what the server sends for
// any unknown path (soft 404) are dropped.
//
// All requests go to the target, so they go through netx: User-Agent, extra
// headers, per-host rate limit, proxy, resolve overrides and the exclusion
// list apply.
package apidisc

import (
	"context"
	"errors"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// Options tunes Discover.
type Options struct {
	Concurrency int           // bases in parallel (default 10)
	Timeout     time.Duration // per request (default 10s)
	MaxPerBase  int           // max findings per base (default 15)
}

// Finding kinds.
const (
	KindOpenAPI              = "openapi"
	KindSwaggerUI            = "swagger-ui"
	KindGraphQL              = "graphql"
	KindGraphQLIntrospection = "graphql-introspection"
	KindOpenIDConfiguration  = "openid-configuration"
	KindWADL                 = "wadl"
	KindWSDL                 = "wsdl"
	KindActuator             = "actuator"
	KindAPIIndex             = "api-index"
)

// Finding is one piece of API documentation, or one GraphQL endpoint, found
// on a base.
type Finding struct {
	Base      string   `json:"base"`                // e.g. https://api.example.com
	URL       string   `json:"url"`                 // where it was found
	Kind      string   `json:"kind"`                // openapi | swagger-ui | graphql | graphql-introspection | openid-configuration | wadl | wsdl | actuator | api-index
	Status    int      `json:"status"`              // HTTP status of the answer
	Title     string   `json:"title,omitempty"`     // spec title/version or page title
	Endpoints []string `json:"endpoints,omitempty"` // absolute URLs derived from an OpenAPI/Swagger spec (path templates kept as {id})
	Methods   []string `json:"methods,omitempty"`   // "GET /users/{id}" lines, same order as the spec
	Params    []string `json:"params,omitempty"`    // unique parameter names (query/path/header/body property names)
}

const (
	maxBody      = 8 << 20 // large OpenAPI documents exist
	maxErrors    = 10      // consecutive request errors before a base is given up
	maxThrottled = 5       // consecutive 429/503 answers before a base is given up
	maxFollow    = 12      // documents fetched per base because another one pointed at them
	maxRedirects = 5
	maxDepth     = 3 // Swagger UI -> configuration -> document
)

// probe is one well-known location.
type probe struct {
	path  string
	post  bool // GraphQL probe: the query is POSTed
	index bool // a JSON answer here is worth reporting as an API index
}

// probes is requested in this order; the locations most likely to hold a
// full API description come first because MaxPerBase can end the scan.
var probes = []probe{
	{path: "/openapi.json"},
	{path: "/swagger.json"},
	{path: "/v3/api-docs"},
	{path: "/v2/api-docs"},
	{path: "/api-docs", index: true},
	{path: "/api-docs.json"},
	{path: "/swagger/v1/swagger.json"},
	{path: "/swagger/v2/swagger.json"},
	{path: "/api/swagger.json"},
	{path: "/api/openapi.json"},
	{path: "/api/v1/swagger.json"},
	{path: "/api/v1/openapi.json"},
	{path: "/openapi/v3/api-docs"},
	{path: "/openapi/v1.json"},
	{path: "/swagger/doc.json"},
	{path: "/openapi.yaml"},
	{path: "/swagger.yaml"},
	{path: "/v3/api-docs/swagger-config"},
	{path: "/swagger-resources"},
	{path: "/swagger-ui.html"},
	{path: "/swagger-ui/"},
	{path: "/swagger-ui/index.html"},
	{path: "/swagger/index.html"},
	{path: "/api/swagger-ui.html"},
	{path: "/docs", index: true},
	{path: "/api/docs", index: true},
	{path: "/redoc"},
	{path: "/graphql", post: true},
	{path: "/api/graphql", post: true},
	{path: "/v1/graphql", post: true},
	{path: "/query", post: true},
	{path: "/graphiql", post: true},
	{path: "/playground", post: true},
	{path: "/graphql/console", post: true},
	{path: "/gql", post: true},
	{path: "/.well-known/openid-configuration"},
	{path: "/actuator"},
	{path: "/actuator/mappings"},
	{path: "/application.wadl"},
	{path: "/?wsdl"},
	{path: "/api", index: true},
	{path: "/api/v1", index: true},
	{path: "/api/v2", index: true},
}

// Discover probes every base (scheme://host[:port]; a path is ignored) and
// returns what it found, sorted by Base then URL, without duplicates.
//
// Finding.Base is the normalised base: lower-case scheme and host, no path.
// Bases whose host is excluded by netx are skipped. Redirects are followed
// on the same host only. A base is given up after 10 consecutive request
// errors or 5 consecutive 429/503 answers, and once it has MaxPerBase
// findings.
//
// Finding.Endpoints come from the document itself: when its "servers" or
// "host" name another host, the endpoints are on that host, not on Base, and
// the caller has to check them against the scope before requesting them.
func Discover(ctx context.Context, bases []string, opts Options) []Finding {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 10
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxPerBase <= 0 {
		opts.MaxPerBase = 15
	}

	out := []Finding{}
	targets := normalizeBases(bases)
	if len(targets) == 0 {
		return out
	}

	tr := netx.Transport()
	tr.MaxIdleConnsPerHost = 2
	tr.ResponseHeaderTimeout = opts.Timeout
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: netx.Wrap(tr),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Never leave the host that was asked: the redirect itself is
			// returned and simply does not classify as anything.
			if len(via) >= maxRedirects || !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	workers := opts.Concurrency
	if workers > len(targets) {
		workers = len(targets)
	}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		jobs = make(chan *url.URL)
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for base := range jobs {
				if ctx.Err() != nil {
					continue
				}
				s := newScanner(ctx, client, base, opts)
				s.run()
				mu.Lock()
				out = append(out, s.findings...)
				mu.Unlock()
			}
		}()
	}
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Base != out[j].Base {
			return out[i].Base < out[j].Base
		}
		return out[i].URL < out[j].URL
	})
	return out
}

// normalizeBases reduces the inputs to distinct scheme://host[:port] URLs
// and drops the ones that are malformed or excluded from the scope.
func normalizeBases(bases []string) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	for _, b := range bases {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		if !strings.Contains(b, "://") {
			b = "https://" + b
		}
		u, err := url.Parse(b)
		if err != nil || u.Hostname() == "" {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		base := &url.URL{Scheme: scheme, Host: strings.ToLower(u.Host)}
		if seen[base.String()] || netx.Excluded(base.Host) {
			continue
		}
		seen[base.String()] = true
		out = append(out, base)
	}
	return out
}

// scanner probes one base. It is used by a single goroutine.
type scanner struct {
	ctx     context.Context
	client  *http.Client
	origin  *url.URL
	base    string // origin as text
	opts    Options
	soft    baseline
	fetched map[string]bool // URLs already requested
	seen    map[string]bool // URLs already reported
	bodies  map[uint64]bool // documents already reported (the same one is often served at several paths)
	follows int

	errs, throttled int
	stopped         bool

	gqlFound    bool // a GraphQL endpoint was reported
	gqlChecked  bool // the catch-all check was made
	gqlCatchAll bool // the server answers GraphQL on any path

	findings []Finding
}

func newScanner(ctx context.Context, client *http.Client, origin *url.URL, opts Options) *scanner {
	return &scanner{
		ctx:     ctx,
		client:  client,
		origin:  origin,
		base:    origin.String(),
		opts:    opts,
		soft:    baseline{kinds: map[string]bool{}},
		fetched: map[string]bool{},
		seen:    map[string]bool{},
		bodies:  map[uint64]bool{},
	}
}

func (s *scanner) run() {
	s.learnBaseline()
	for _, p := range probes {
		if s.stopped {
			return
		}
		target := s.base + p.path
		if p.post {
			// A server that speaks GraphQL on every path is reported once.
			if !(s.gqlCatchAll && s.gqlFound) {
				s.probeGraphQL(target)
			}
			continue
		}
		s.probeDocument(target, p.index, 0)
	}
}

// response is an answer of the target.
type response struct {
	status  int
	body    []byte
	ctype   string
	url     *url.URL // final URL, after same-host redirects
	pathLen int      // length of the path and query that were requested
}

// fetch sends one request and keeps the give-up counters: 10 consecutive
// request errors or 5 consecutive 429/503 answers stop the base.
func (s *scanner) fetch(method, target, body string) *response {
	if s.stopped {
		return nil
	}
	if s.ctx.Err() != nil {
		s.stopped = true
		return nil
	}
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(s.ctx, method, target, rd)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json, text/html;q=0.9, */*;q=0.8")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.failed(err)
		return nil
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil && len(data) == 0 {
		s.failed(err)
		return nil
	}
	s.errs = 0
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		if s.throttled++; s.throttled >= maxThrottled {
			s.stopped = true
		}
	} else {
		s.throttled = 0
	}
	return &response{
		status:  resp.StatusCode,
		body:    data,
		ctype:   strings.ToLower(resp.Header.Get("Content-Type")),
		url:     resp.Request.URL,
		pathLen: len(req.URL.RequestURI()),
	}
}

func (s *scanner) failed(err error) {
	if s.ctx.Err() != nil {
		s.stopped = true
		return
	}
	if errors.Is(err, netx.ErrExcluded) {
		return // a redirect into an excluded host: not the base's fault
	}
	if s.errs++; s.errs >= maxErrors {
		s.stopped = true
	}
}

// add reports a finding unless its URL, or the very same document under
// another URL (body is nil when that does not apply), was reported already.
// The scan of the base ends when MaxPerBase is reached.
func (s *scanner) add(f Finding, body []byte) {
	if s.seen[f.URL] || len(s.findings) >= s.opts.MaxPerBase {
		return
	}
	if body != nil {
		h := fnv.New64a()
		h.Write([]byte(f.Kind))
		h.Write(body)
		if s.bodies[h.Sum64()] {
			return
		}
		s.bodies[h.Sum64()] = true
	}
	s.seen[f.URL] = true
	f.Base = s.base
	s.findings = append(s.findings, f)
	if len(s.findings) >= s.opts.MaxPerBase {
		s.stopped = true
	}
}

// probeDocument requests target and reports it when its content is API
// documentation. Documents it points at (the spec of a Swagger UI, the URLs
// of a Swagger configuration) are fetched too, on the same host only.
func (s *scanner) probeDocument(target string, index bool, depth int) {
	if s.fetched[target] {
		return
	}
	s.fetched[target] = true
	r := s.fetch(http.MethodGet, target, "")
	if r == nil {
		return
	}
	s.fetched[r.url.String()] = true
	c, ok := classify(r, index)
	if !ok || s.soft.matches(r, c) {
		return
	}

	// Sort the documents this one points at: the ones on this host are
	// fetched, the others are only named.
	var local, scripts, external []string
	for _, ref := range c.follow {
		if u, same := s.resolve(r.url, ref); u != "" {
			if same {
				local = appendUnique(local, u)
			} else {
				external = appendUnique(external, u)
			}
		}
	}
	for _, ref := range c.scripts {
		if u, same := s.resolve(r.url, ref); u != "" && same {
			scripts = appendUnique(scripts, u)
		}
	}
	if len(external) > 0 {
		if len(external) > 2 {
			external = external[:2]
		}
		c.title = strings.TrimSpace(c.title + " (spec: " + strings.Join(external, ", ") + ")")
	}
	s.add(Finding{
		URL:       r.url.String(),
		Kind:      c.kind,
		Status:    r.status,
		Title:     c.title,
		Endpoints: c.endpoints,
		Methods:   c.methods,
		Params:    c.params,
	}, r.body)
	if depth >= maxDepth {
		return
	}

	// A Swagger UI whose configuration lives in a script next to it.
	for _, script := range scripts {
		if len(local) > 0 || s.stopped || s.follows >= maxFollow || s.fetched[script] {
			break
		}
		s.fetched[script] = true
		s.follows++
		if js := s.fetch(http.MethodGet, script, ""); js != nil && js.status == http.StatusOK {
			for _, ref := range specReferences(string(js.body)) {
				if u, same := s.resolve(js.url, ref); u != "" && same {
					local = appendUnique(local, u)
				}
			}
		}
	}
	for _, next := range local {
		if s.stopped || s.follows >= maxFollow {
			return
		}
		if s.fetched[next] {
			continue
		}
		s.follows++
		s.probeDocument(next, false, depth+1)
	}
}

// resolve makes ref absolute against the page it was found on. same reports
// whether it is on the host of the base (and so may be requested).
func (s *scanner) resolve(page *url.URL, ref string) (abs string, same bool) {
	u, err := page.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	u.Fragment = ""
	return u.String(), strings.EqualFold(u.Hostname(), s.origin.Hostname())
}

// ---- soft-404 baseline ----

// signature is what is remembered of an answer to tell look-alikes apart.
type signature struct {
	status  int
	length  int
	hash    uint64
	title   string
	pathLen int
}

func signatureOf(r *response) signature {
	h := fnv.New64a()
	h.Write(r.body)
	return signature{status: r.status, length: len(r.body), hash: h.Sum64(), title: htmlTitle(r.body), pathLen: r.pathLen}
}

// baseline is how the server answers paths that cannot exist.
type baseline struct {
	sigs        []signature
	kinds       map[string]bool // what those answers classify as: a server that serves its Swagger UI on every path
	echo        int             // how many times the answer repeats the requested path
	slack       int             // length variation between two such answers that the echo does not explain
	titleVaries bool            // the two answers have different titles (the title repeats the path, say)
}

// learnBaseline requests two random paths of different shape and length.
func (s *scanner) learnBaseline() {
	paths := []string{
		"/" + randomToken(12),
		"/" + randomToken(8) + "/" + randomToken(16) + ".json",
	}
	for _, p := range paths {
		r := s.fetch(http.MethodGet, s.base+p, "")
		if r == nil {
			continue
		}
		s.soft.sigs = append(s.soft.sigs, signatureOf(r))
		if c, ok := classify(r, false); ok {
			s.soft.kinds[c.kind] = true
		}
	}
	if len(s.soft.sigs) == 2 && s.soft.sigs[0].status == s.soft.sigs[1].status {
		a, b := s.soft.sigs[0], s.soft.sigs[1]
		s.soft.titleVaries = a.title != b.title
		dLen, dPath := b.length-a.length, b.pathLen-a.pathLen
		if dPath != 0 && dLen%dPath == 0 && dLen/dPath >= 0 && dLen/dPath <= 50 {
			s.soft.echo = dLen / dPath
		} else {
			s.soft.slack = abs(dLen)
		}
	}
}

// matches reports whether r looks like the answer to a path that does not
// exist.
//
//   - An answer byte-identical to a baseline answer always does, and so does
//     recognised content when the baseline answers are that kind of content
//     themselves (a server that serves its Swagger UI on every path).
//   - Structured content (a spec, an OpenID configuration: JSON, XML or YAML
//     that was parsed) is otherwise accepted: a soft-404 page cannot be one
//     by accident.
//   - Everything else (a page recognised by a marker, which a page repeating
//     the requested path can contain by accident, and JSON that only counts
//     because of where it was found) is compared with the baseline by
//     status, length and title. The length a baseline answer would have for
//     this path is predicted from how often it repeats the path.
func (b *baseline) matches(r *response, c classification) bool {
	sig := signatureOf(r)
	for _, base := range b.sigs {
		if sig.status == base.status && sig.hash == base.hash {
			return true
		}
	}
	if c.strong && b.kinds[c.kind] {
		return true
	}
	if c.strong && !c.marker {
		return false
	}
	for _, base := range b.sigs {
		if sig.status != base.status {
			continue
		}
		expected := base.length + b.echo*(sig.pathLen-base.pathLen)
		tolerance := max(16, base.length/50, 2*b.slack)
		if abs(sig.length-expected) <= tolerance && (b.titleVaries || sig.title == base.title) {
			return true
		}
	}
	return false
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

const tokenAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

func randomToken(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = tokenAlphabet[rand.IntN(len(tokenAlphabet))]
	}
	return string(b)
}

func appendUnique(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}
