package cloudcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Package statuses.
const (
	NpmUnclaimed      = "unclaimed"       // unscoped name that is free on the public registry
	NpmExists         = "exists"          // published, or private under a scope that is in use
	NpmScopeUnclaimed = "scope-unclaimed" // scoped name not found and nothing public under its scope
	NpmError          = "error"           // the check could not be completed
)

// Package is the result of checking one npm package name.
type Package struct {
	Name   string `json:"name"`
	Scoped bool   `json:"scoped"`
	Status string `json:"status"` // unclaimed | exists | scope-unclaimed | error
	Detail string `json:"detail,omitempty"`
}

// npmInterval spaces the registry requests of the whole process: at most
// five per second.
var npmInterval = 200 * time.Millisecond

var npmGate struct {
	mu   sync.Mutex
	next time.Time
}

// npmWait blocks until the next registry request may be sent. A caller
// whose context ends does not keep its slot: a cancelled run must not delay
// the next one.
func npmWait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	npmGate.mu.Lock()
	now := time.Now()
	at := npmGate.next
	if at.Before(now) {
		at = now
	}
	npmGate.next = at.Add(npmInterval)
	reserved := npmGate.next
	npmGate.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			npmGate.mu.Lock()
			if npmGate.next.Equal(reserved) { // nobody queued behind: hand the slot back
				npmGate.next = at
			}
			npmGate.mu.Unlock()
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// CheckNpm asks the public npm registry whether each package name exists.
// A name that is free can be registered by anybody: if a build of the target
// pulls it from the public registry, that is a dependency-confusion issue.
//
// names may be import specifiers as found in bundles: a sub-path
// ("lodash/fp", "@scope/pkg/dist/x.js") or a version ("pkg@1.2.3") is cut
// off. Names that are not valid npm package names, Node built-in modules and
// obvious bundle paths ("./x", "src/app", "@/components") are skipped. Each
// remaining name is reported once, in input order.
//
// For "@scope/pkg" a 404 is ambiguous, because private packages answer 404
// too. The registry search is then asked about the scope: when nothing
// public is published under it the result is "scope-unclaimed" (the scope
// itself may be free; check by hand), otherwise "exists".
func CheckNpm(ctx context.Context, names []string, opts Options) []Package {
	opts = opts.withDefaults()
	var list []string
	seen := map[string]bool{}
	for _, raw := range names {
		name, ok := npmName(raw)
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		list = append(list, name)
	}
	out := make([]Package, len(list))
	client := newClient(opts.Timeout)
	scopes := &scopeCache{entries: map[string]*scopeEntry{}}
	forEach(len(list), opts.Concurrency, func(i int) {
		out[i] = checkNpm(ctx, client, scopes, list[i])
	})
	return out
}

func checkNpm(ctx context.Context, c *http.Client, scopes *scopeCache, name string) Package {
	p := Package{Name: name, Scoped: strings.HasPrefix(name, "@")}
	if err := npmWait(ctx); err != nil {
		p.Status, p.Detail = NpmError, err.Error()
		return p
	}
	// The registry wants the slash of a scoped name encoded.
	// Only the status is needed, so the (possibly huge) document is not read.
	r, err := fetch(ctx, c, strings.TrimSuffix(NpmRegistryURL, "/")+"/"+strings.Replace(name, "/", "%2f", 1),
		map[string]string{"Accept": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"}, 0)
	if err != nil {
		p.Status, p.Detail = NpmError, errDetail(ctx, err)
		return p
	}
	switch {
	case r.status == http.StatusOK:
		p.Status = NpmExists
	case r.status == http.StatusNotFound && !p.Scoped:
		p.Status = NpmUnclaimed
		p.Detail = "not on the public npm registry: dependency-confusion candidate if a build installs it from there"
	case r.status == http.StatusNotFound:
		scope := name[1:strings.Index(name, "/")]
		found, sample, err := scopes.lookup(ctx, c, scope)
		switch {
		case err != nil:
			p.Status, p.Detail = NpmError, "package not found (404); scope search failed: "+errDetail(ctx, err)
		case found:
			p.Status = NpmExists
			p.Detail = fmt.Sprintf("404, but the scope @%s publishes public packages (e.g. %s): most likely a private package", scope, sample)
		default:
			p.Status = NpmScopeUnclaimed
			p.Detail = fmt.Sprintf("404 and no public package under @%s: the scope may be unregistered. Verify by hand (npmjs.com/org/%s and npmjs.com/~%s) before reporting; a scope with only private packages looks the same", scope, scope, scope)
		}
	case r.status == http.StatusTooManyRequests:
		p.Status, p.Detail = NpmError, "registry rate limit (HTTP 429)"
	default:
		p.Status, p.Detail = NpmError, fmt.Sprintf("unexpected HTTP %d", r.status)
	}
	return p
}

// scopeCache asks the registry once per scope.
type scopeCache struct {
	mu      sync.Mutex
	entries map[string]*scopeEntry
}

type scopeEntry struct {
	once   sync.Once
	found  bool
	sample string
	err    error
}

// lookup reports whether the registry search knows a public package of the
// scope, and names one.
func (s *scopeCache) lookup(ctx context.Context, c *http.Client, scope string) (found bool, sample string, err error) {
	s.mu.Lock()
	e := s.entries[scope]
	if e == nil {
		e = &scopeEntry{}
		s.entries[scope] = e
	}
	s.mu.Unlock()
	e.once.Do(func() {
		if e.err = npmWait(ctx); e.err != nil {
			return
		}
		r, err := get(ctx, c, strings.TrimSuffix(NpmRegistryURL, "/")+"/-/v1/search?text="+url.QueryEscape("@"+scope)+"&size=20", nil)
		if err != nil {
			e.err = err
			return
		}
		if r.status != http.StatusOK {
			e.err = fmt.Errorf("HTTP %d", r.status)
			return
		}
		var doc struct {
			Objects []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"objects"`
		}
		if err := json.Unmarshal([]byte(r.body), &doc); err != nil {
			e.err = fmt.Errorf("invalid search answer: %w", err)
			return
		}
		// The search is full-text: only hits inside the scope count.
		for _, o := range doc.Objects {
			if strings.HasPrefix(strings.ToLower(o.Package.Name), "@"+scope+"/") {
				e.found, e.sample = true, o.Package.Name
				return
			}
		}
	})
	return e.found, e.sample, e.err
}

// npmNameRe is npm's rule for new package names: lower case, URL-safe, no
// leading dot or underscore.
var npmNameRe = regexp.MustCompile(`^(@[a-z0-9-][a-z0-9._-]*/)?[a-z0-9-][a-z0-9._-]*$`)

// nodeBuiltins are the modules that ship with Node.js: an import of one of
// them never reaches the registry.
var nodeBuiltins = map[string]bool{}

// bundleDirs are first path segments that mark a project-relative import
// rather than a package.
var bundleDirs = map[string]bool{}

// assetSuffixes mark a file name rather than a package name. ".js" is not in
// the list: "chart.js" and friends are real packages.
var assetSuffixes = []string{
	".css", ".scss", ".sass", ".less", ".json", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
	".woff", ".woff2", ".ttf", ".eot", ".html", ".htm", ".vue", ".ts", ".tsx", ".jsx", ".mjs", ".cjs",
	".map", ".node", ".wasm", ".md", ".txt", ".xml", ".yml", ".yaml",
}

func init() {
	for _, m := range strings.Fields(`assert async_hooks buffer child_process cluster console constants crypto
		dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path
		perf_hooks process punycode querystring readline repl sea sqlite stream string_decoder sys test
		timers tls trace_events tty url util v8 vm wasi worker_threads zlib`) {
		nodeBuiltins[m] = true
	}
	for _, d := range strings.Fields(`src app lib dist build out node_modules components pages views utils
		helpers assets static public styles images img fonts vendor webpack modules tests __tests__`) {
		bundleDirs[d] = true
	}
}

// npmName turns an import specifier into the npm package name it refers to.
// ok is false for anything that cannot be a package on the registry.
func npmName(raw string) (name string, ok bool) {
	s := strings.Trim(strings.TrimSpace(raw), "\"'`")
	if s == "" || len(s) > 512 {
		return "", false
	}
	// Relative and absolute paths, bundler aliases ("@/x", "~/x"), sub-path
	// imports ("#x"), loader chains and protocol specifiers ("node:fs",
	// "file:../x", "https://...").
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") ||
		strings.HasPrefix(s, "#") || strings.HasPrefix(s, "_") || strings.HasPrefix(s, "@/") ||
		strings.ContainsAny(s, ":\\!?*| \t\n") {
		return "", false
	}
	parts := strings.Split(s, "/")
	scoped := strings.HasPrefix(s, "@")
	if scoped {
		if len(parts) < 2 {
			return "", false
		}
		name = parts[0] + "/" + cutVersion(parts[1])
	} else {
		name = cutVersion(parts[0])
		if nodeBuiltins[name] || bundleDirs[name] {
			return "", false
		}
	}
	if len(name) > 214 || !npmNameRe.MatchString(name) {
		return "", false
	}
	if !scoped {
		for _, suffix := range assetSuffixes {
			if strings.HasSuffix(name, suffix) {
				return "", false
			}
		}
	}
	return name, true
}

// cutVersion drops a "@version" suffix ("pkg@1.2.3").
func cutVersion(s string) string {
	if i := strings.Index(s, "@"); i > 0 {
		return s[:i]
	}
	return s
}
