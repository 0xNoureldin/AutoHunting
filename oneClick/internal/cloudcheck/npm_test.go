package cloudcheck

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNpmName(t *testing.T) {
	tests := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"lodash", "lodash", true},
		{" 'react-dom' ", "react-dom", true},
		{"lodash/fp", "lodash", true},
		{"lodash@4.17.21", "lodash", true},
		{"chart.js", "chart.js", true},
		{"socket.io-client/dist/socket.io.js", "socket.io-client", true},
		{"@babel/core", "@babel/core", true},
		{"@acme/ui-kit/dist/index.js", "@acme/ui-kit", true},
		{"@acme/ui-kit@2.0.0", "@acme/ui-kit", true},
		{"@types/node", "@types/node", true},
		{"acme-internal-utils", "acme-internal-utils", true},
		{"a", "a", true},

		// Node built-ins
		{"fs", "", false},
		{"fs/promises", "", false},
		{"node:path", "", false},
		{"http", "", false},
		{"crypto", "", false},
		{"child_process", "", false},
		// bundle paths and aliases
		{"./utils", "", false},
		{"../lib/x", "", false},
		{"/abs/path.js", "", false},
		{"src/app", "", false},
		{"components/Button", "", false},
		{"node_modules/react/index.js", "", false},
		{"webpack/bootstrap", "", false},
		{"@/components/Button", "", false},
		{"~/store", "", false},
		{"#internal/x", "", false},
		{"style.css", "", false},
		{"data.json", "", false},
		{"logo.svg", "", false},
		{"C:\\proj\\x", "", false},
		{"file:../local", "", false},
		{"https://cdn.example.com/x.js", "", false},
		{"raw-loader!./x", "", false},
		// not valid npm names
		{"", "", false},
		{"UpperCase", "", false},
		{"@Acme/pkg", "", false},
		{"_private", "", false},
		{".hidden", "", false},
		{"has space", "", false},
		{"@scopeonly", "", false},
		{"@/", "", false},
		{"na~me", "", false},
		{"emoji😀", "", false},
		{strings.Repeat("a", 215), "", false},
	}
	for _, tc := range tests {
		got, ok := npmName(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("npmName(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
	if got, ok := npmName(strings.Repeat("a", 214)); !ok || len(got) != 214 {
		t.Errorf("a 214 character name is valid, got ok=%v", ok)
	}
}

// registry is a fake of registry.npmjs.org.
type registry struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	hits     []string // request URIs as sent on the wire
	times    []time.Time
	packages map[string]int    // escaped path -> status
	scopes   map[string]string // search text -> JSON answer
}

func newRegistry(t *testing.T) *registry {
	t.Helper()
	r := &registry{t: t, packages: map[string]int{}, scopes: map[string]string{}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.hits = append(r.hits, req.RequestURI)
		r.times = append(r.times, time.Now())
		r.mu.Unlock()
		if req.Method != http.MethodGet {
			t.Errorf("unexpected method %s", req.Method)
		}
		if req.URL.Path == "/-/v1/search" {
			if req.URL.Query().Get("size") == "" {
				t.Errorf("search without size: %s", req.RequestURI)
			}
			answer, ok := r.scopes[req.URL.Query().Get("text")]
			if !ok {
				http.Error(w, "search down", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, answer)
			return
		}
		status, ok := r.packages[req.URL.EscapedPath()]
		if !ok {
			status = http.StatusNotFound
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			io.WriteString(w, `{"name":"x","dist-tags":{"latest":"1.0.0"}}`)
		} else {
			io.WriteString(w, `{"error":"Not found"}`)
		}
	}))
	t.Cleanup(r.srv.Close)

	// The gate is process-wide: slots reserved by an earlier test (one that
	// was cancelled while waiting, say) must not delay this one.
	resetGate := func() {
		npmGate.mu.Lock()
		npmGate.next = time.Time{}
		npmGate.mu.Unlock()
	}
	resetGate()
	oldURL, oldInterval := NpmRegistryURL, npmInterval
	NpmRegistryURL, npmInterval = r.srv.URL, time.Millisecond
	t.Cleanup(func() {
		NpmRegistryURL, npmInterval = oldURL, oldInterval
		resetGate()
	})
	return r
}

func (r *registry) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hits...)
}

func TestCheckNpm(t *testing.T) {
	r := newRegistry(t)
	r.packages["/lodash"] = 200
	r.packages["/@types%2fnode"] = 200
	r.packages["/flaky"] = 500
	r.packages["/limited"] = 429
	r.scopes["@acme"] = `{"objects":[{"package":{"name":"acme-thing"}},{"package":{"name":"@acme/public-lib","scope":"acme"}}],"total":2}`
	r.scopes["@ghost-scope"] = `{"objects":[],"total":0,"time":"now"}`
	r.scopes["@fuzzy"] = `{"objects":[{"package":{"name":"fuzzy-search"}},{"package":{"name":"@fuzzyfinder/core"}}],"total":2}`
	// "@downscope" has no search answer: the search fails.

	names := []string{
		"lodash",
		"fs",                        // built-in: skipped
		"acme-internal-utils",       // free
		"lodash/fp",                 // same package as lodash
		"./local/module",            // path: skipped
		"@types/node",               // public scoped package
		"@acme/private-lib",         // 404, scope in use
		"@acme/other-private",       // same scope: one search
		"@ghost-scope/thing",        // 404, nothing under the scope
		"@fuzzy/thing",              // 404, the search only has look-alikes
		"@downscope/thing",          // 404, search fails
		"flaky",                     // registry error
		"limited",                   // rate limited
		"Invalid Name",              // skipped
		"acme-internal-utils@1.0.0", // duplicate
	}
	got := CheckNpm(context.Background(), names, Options{Concurrency: 3, Timeout: 5 * time.Second})

	type row struct {
		name   string
		scoped bool
		status string
		detail string // substring
	}
	want := []row{
		{"lodash", false, NpmExists, ""},
		{"acme-internal-utils", false, NpmUnclaimed, "dependency-confusion"},
		{"@types/node", true, NpmExists, ""},
		{"@acme/private-lib", true, NpmExists, "@acme/public-lib"},
		{"@acme/other-private", true, NpmExists, "private"},
		{"@ghost-scope/thing", true, NpmScopeUnclaimed, "by hand"},
		{"@fuzzy/thing", true, NpmScopeUnclaimed, "@fuzzy"},
		{"@downscope/thing", true, NpmError, "scope search failed"},
		{"flaky", false, NpmError, "500"},
		{"limited", false, NpmError, "429"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.Scoped != w.scoped || g.Status != w.status {
			t.Errorf("result %d = %+v, want name=%q scoped=%v status=%q", i, g, w.name, w.scoped, w.status)
			continue
		}
		if w.detail != "" && !strings.Contains(g.Detail, w.detail) {
			t.Errorf("%s: Detail = %q, want it to contain %q", g.Name, g.Detail, w.detail)
		}
		if w.status == NpmExists && w.detail == "" && g.Detail != "" {
			t.Errorf("%s: unexpected Detail %q", g.Name, g.Detail)
		}
	}

	// What went over the wire: scoped names with an encoded slash, one
	// search per scope, nothing for skipped names.
	count := map[string]int{}
	for _, h := range r.requests() {
		count[h]++
	}
	wantHits := map[string]int{
		"/lodash":                                  1,
		"/acme-internal-utils":                     1,
		"/@types%2fnode":                           1,
		"/@acme%2fprivate-lib":                     1,
		"/@acme%2fother-private":                   1,
		"/@ghost-scope%2fthing":                    1,
		"/@fuzzy%2fthing":                          1,
		"/@downscope%2fthing":                      1,
		"/flaky":                                   1,
		"/limited":                                 1,
		"/-/v1/search?text=%40acme&size=20":        1,
		"/-/v1/search?text=%40ghost-scope&size=20": 1,
		"/-/v1/search?text=%40fuzzy&size=20":       1,
		"/-/v1/search?text=%40downscope&size=20":   1,
	}
	if !reflect.DeepEqual(count, wantHits) {
		t.Errorf("registry requests:\n got  %v\n want %v", count, wantHits)
	}
}

func TestCheckNpmRateLimit(t *testing.T) {
	if npmInterval != 200*time.Millisecond {
		t.Errorf("default spacing = %v, want 200ms (5 requests/second)", npmInterval)
	}
	r := newRegistry(t)
	const interval = 60 * time.Millisecond
	npmInterval = interval // restored by newRegistry's cleanup
	r.scopes["@scope-a"] = `{"objects":[]}`

	// 5 package requests + 1 scope search = 6 registry requests, sent by
	// more workers than that.
	names := []string{"pkg-one", "pkg-two", "pkg-three", "pkg-four", "@scope-a/pkg"}
	start := time.Now()
	got := CheckNpm(context.Background(), names, Options{Concurrency: 16})
	elapsed := time.Since(start)
	if len(got) != 5 {
		t.Fatalf("got %+v", got)
	}
	r.mu.Lock()
	times := append([]time.Time(nil), r.times...)
	r.mu.Unlock()
	if len(times) != 6 {
		t.Fatalf("%d registry requests, want 6", len(times))
	}
	// Six requests cannot be released in less than five intervals.
	if min := 5 * interval; elapsed < min-5*time.Millisecond {
		t.Errorf("6 requests took %v, want at least %v", elapsed, min)
	}
	// As seen by the registry (the first request is not delayed).
	if span := times[len(times)-1].Sub(times[0]); span < 4*interval {
		t.Errorf("requests spanned only %v", span)
	}
}

func TestCheckNpmCancelled(t *testing.T) {
	r := newRegistry(t)
	npmInterval = 10 * time.Second // a waiting request must give up when the context ends
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := CheckNpm(ctx, []string{"pkg-one", "pkg-two", "pkg-three"}, Options{Concurrency: 1})
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("cancelled run took %v", d)
	}
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	errs := 0
	for _, p := range got {
		if p.Status == NpmError {
			errs++
		}
	}
	if errs < 2 {
		t.Errorf("want at least 2 of 3 names to end as errors, got %+v", got)
	}
	if n := len(r.requests()); n > 1 {
		t.Errorf("%d requests were sent, want at most 1", n)
	}
	// The names that gave up did not keep their slots: the gate is at most
	// one interval after the only request that was sent.
	npmGate.mu.Lock()
	next := npmGate.next
	npmGate.mu.Unlock()
	if limit := start.Add(npmInterval + 2*time.Second); next.After(limit) {
		t.Errorf("cancelled waiters left the gate %v in the future", time.Until(next))
	}
}
