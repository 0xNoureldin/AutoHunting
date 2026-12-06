package apidisc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

func TestMain(m *testing.M) {
	for _, k := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE"} {
		os.Unsetenv(k)
	}
	netx.Reload()
	os.Exit(m.Run())
}

// site is a test web server that records what it is asked.
type site struct {
	*httptest.Server
	mu   sync.Mutex
	hits []string // "METHOD /path?query"
}

func newSite(t *testing.T, h http.Handler) *site {
	t.Helper()
	s := &site{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits = append(s.hits, r.Method+" "+r.URL.RequestURI())
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *site) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hits...)
}

func (s *site) count(hit string) int {
	n := 0
	for _, h := range s.requests() {
		if h == hit {
			n++
		}
	}
	return n
}

func serve(ctype, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ctype)
		io.WriteString(w, body)
	}
}

func discover(t *testing.T, bases ...string) []Finding {
	t.Helper()
	return Discover(context.Background(), bases, Options{Timeout: 5 * time.Second})
}

func kinds(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Kind+" "+f.URL)
	}
	return out
}

func describe(fs []Finding) string {
	b, _ := json.MarshalIndent(fs, "", "  ")
	return string(b)
}

const petStore = `{
  "openapi": "3.0.1",
  "info": {"title": "Pet Store", "version": "1.2.3"},
  "servers": [
    {"url": "/api/v1"},
    {"url": "https://{env}.example.com/base/", "variables": {"env": {"default": "staging", "enum": ["staging", "prod"]}}},
    {"url": "http://localhost:8080/dev"},
    {"url": "https://{tenant}.example.com"}
  ],
  "paths": {
    "/zebras": {
      "get": {"parameters": [{"name": "limit", "in": "query"}, {"$ref": "#/components/parameters/Cursor"}]}
    },
    "/pets/{petId}": {
      "parameters": [{"name": "petId", "in": "path", "required": true}],
      "put": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}}},
      "get": {"parameters": [{"name": "X-Trace", "in": "header"}, {"name": "limit", "in": "query"}]},
      "delete": {}
    },
    "/apples": {
      "post": {"requestBody": {"$ref": "#/components/requestBodies/AppleBody"}}
    },
    "x-internal": {"get": {}}
  },
  "components": {
    "parameters": {"Cursor": {"name": "cursor", "in": "query"}},
    "requestBodies": {
      "AppleBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "object", "properties": {"colour": {}, "weight": {}}}}}}}
    },
    "schemas": {
      "Base": {"type": "object", "properties": {"id": {"type": "integer"}}},
      "Pet": {"allOf": [{"$ref": "#/components/schemas/Base"}, {"properties": {"name": {}, "tag": {"type": "object", "properties": {"deep": {}}}}}]}
    }
  }
}`

func TestDiscoverOpenAPIJSON(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", serve("application/json", petStore))
	s := newSite(t, mux)

	got := discover(t, s.URL)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %s", describe(got))
	}
	want := Finding{
		Base:   s.URL,
		URL:    s.URL + "/openapi.json",
		Kind:   "openapi",
		Status: 200,
		Title:  "Pet Store 1.2.3",
		Endpoints: []string{
			s.URL + "/api/v1/zebras",
			s.URL + "/api/v1/pets/{petId}",
			s.URL + "/api/v1/apples",
			"https://staging.example.com/base/zebras",
			"https://staging.example.com/base/pets/{petId}",
			"https://staging.example.com/base/apples",
			// localhost is replaced by the host the document came from
			s.URL + "/dev/zebras",
			s.URL + "/dev/pets/{petId}",
			s.URL + "/dev/apples",
		},
		Methods: []string{
			"GET /api/v1/zebras",
			"PUT /api/v1/pets/{petId}",
			"GET /api/v1/pets/{petId}",
			"DELETE /api/v1/pets/{petId}",
			"POST /api/v1/apples",
		},
		Params: []string{"limit", "cursor", "petId", "id", "name", "tag", "X-Trace", "colour", "weight"},
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("got  %s\nwant %s", describe(got[:1]), describe([]Finding{want}))
	}

	// Every well-known location is asked once, after the two baseline
	// requests; the spec is not fetched twice.
	reqs := s.requests()
	if n := len(reqs); n != len(probes)+2 {
		t.Errorf("%d requests, want %d", n, len(probes)+2)
	}
	if n := s.count("GET /openapi.json"); n != 1 {
		t.Errorf("/openapi.json requested %d times", n)
	}
	seen := map[string]bool{}
	for _, r := range reqs {
		if seen[r] {
			t.Errorf("duplicate request %s", r)
		}
		seen[r] = true
	}
}

func fakeResponse(rawurl, ctype, body string) *response {
	u, err := url.Parse(rawurl)
	if err != nil {
		panic(err)
	}
	return &response{status: 200, body: []byte(body), ctype: ctype, url: u, pathLen: len(u.RequestURI())}
}

func TestParseSwagger2(t *testing.T) {
	const doc = `{
	  "swagger": "2.0",
	  "info": {"title": "Orders", "version": "v7"},
	  "host": "api.example.com",
	  "basePath": "/v2/",
	  "schemes": ["https", "http"],
	  "parameters": {"Tenant": {"name": "X-Tenant", "in": "header"}},
	  "paths": {
	    "/orders": {
	      "post": {"parameters": [
	        {"in": "body", "name": "body", "schema": {"$ref": "#/definitions/Order"}},
	        {"$ref": "#/parameters/Tenant"}]},
	      "get": {"parameters": [{"name": "page", "in": "query"}, {"name": "file", "in": "formData"}]}
	    },
	    "/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}}
	  },
	  "definitions": {"Order": {"properties": {"sku": {}, "qty": {}, "address": {"properties": {"zip": {}}}}}}
	}`
	c, ok := classify(fakeResponse("http://docs.example.com/v2/api-docs", "application/json", doc), false)
	if !ok || c.kind != KindOpenAPI || !c.strong {
		t.Fatalf("classification = %+v, %v", c, ok)
	}
	if c.title != "Orders v7" {
		t.Errorf("title = %q", c.title)
	}
	// The scheme the document was fetched with is kept when it is offered.
	if want := []string{"http://api.example.com/v2/orders", "http://api.example.com/v2/orders/{id}"}; !reflect.DeepEqual(c.endpoints, want) {
		t.Errorf("endpoints = %v, want %v", c.endpoints, want)
	}
	if want := []string{"POST /v2/orders", "GET /v2/orders", "GET /v2/orders/{id}"}; !reflect.DeepEqual(c.methods, want) {
		t.Errorf("methods = %v, want %v", c.methods, want)
	}
	if want := []string{"sku", "qty", "address", "X-Tenant", "page", "file", "id"}; !reflect.DeepEqual(c.params, want) {
		t.Errorf("params = %v, want %v", c.params, want)
	}

	// Scheme not offered, host missing, localhost host.
	tests := []struct{ doc, specURL, want string }{
		{`{"swagger":"2.0","schemes":["https"],"host":"api.example.com","paths":{"/a":{}}}`, "http://docs.example.com/swagger.json", "https://api.example.com/a"},
		{`{"swagger":"2.0","basePath":"/base","paths":{"/a":{}}}`, "https://docs.example.com:8443/swagger.json", "https://docs.example.com:8443/base/a"},
		{`{"swagger":"2.0","host":"localhost:3000","basePath":"/","paths":{"/a":{}}}`, "https://docs.example.com/swagger.json", "https://docs.example.com/a"},
		{`{"swagger":"2.0","paths":{"/a":{}}}`, "https://docs.example.com/x/swagger.json", "https://docs.example.com/a"},
		{`{"openapi":"3.1.0","servers":[{"url":"v3"}],"paths":{"/a":{}}}`, "https://docs.example.com/x/openapi.json", "https://docs.example.com/x/v3/a"},
		{`{"openapi":"3.1.0","servers":[{"url":"https://{region}.example.com"}],"paths":{"/a":{}}}`, "https://docs.example.com/openapi.json", "https://docs.example.com/a"},
		{`{"openapi":"3.1.0","servers":[{"url":"https://api.example.com/{version}","variables":{}}],"paths":{"/a":{}}}`, "https://docs.example.com/openapi.json", "https://api.example.com/{version}/a"},
	}
	for _, tc := range tests {
		c, ok := classify(fakeResponse(tc.specURL, "application/json", tc.doc), false)
		if !ok || len(c.endpoints) != 1 || c.endpoints[0] != tc.want {
			t.Errorf("%s at %s: endpoints = %v, want [%s]", tc.doc, tc.specURL, c.endpoints, tc.want)
		}
	}

	// Titles fall back to the specification version.
	c, _ = classify(fakeResponse("https://x.example/s.json", "", `{"swagger":"2.0","paths":{}}`), false)
	if c.title != "Swagger 2.0" {
		t.Errorf("fallback title = %q", c.title)
	}

	// JSON with the keys but no usable "paths" is not a spec.
	for _, doc := range []string{`{"openapi":"3.0.0"}`, `{"openapi":"3.0.0","paths":[]}`, `{"swagger":"2.0","paths":"none"}`, `{"paths":{"/a":{}}}`} {
		if c, ok := classify(fakeResponse("https://x.example/openapi.json", "application/json", doc), false); ok {
			t.Errorf("%s classified as %s", doc, c.kind)
		}
	}
}

func TestDiscoverYAMLSpec(t *testing.T) {
	const doc = `# generated
openapi: "3.0.3"
info:
  title: 'Billing: internal API'
  version: 2024-01   # date based
  contact:
    name: Someone
servers:
  - description: production
    url: https://billing.example.com/v1/
  - url: https://staging.example.com
paths:
  /invoices:
    get:
      summary: List
      parameters:
        - name: get
          in: query
    post:
      summary: Create
  "/invoices/{id}":
    parameters:
      - name: id
        in: path
    delete: {}
  /health: {}
components:
  schemas:
    /not/a/path:
      get: {}
`
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.yaml", serve("application/yaml", doc))
	// Text that merely mentions the words is not a spec.
	mux.HandleFunc("/swagger.yaml", serve("text/plain", "this page talks about openapi: and paths: but is prose\n"))
	s := newSite(t, mux)

	got := discover(t, s.URL)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %s", describe(got))
	}
	f := got[0]
	if f.Kind != "openapi" || f.URL != s.URL+"/openapi.yaml" || f.Title != "Billing: internal API 2024-01" {
		t.Errorf("finding = %s", describe(got))
	}
	if want := []string{"https://billing.example.com/v1/invoices", "https://billing.example.com/v1/invoices/{id}", "https://billing.example.com/v1/health"}; !reflect.DeepEqual(f.Endpoints, want) {
		t.Errorf("endpoints = %v, want %v", f.Endpoints, want)
	}
	if want := []string{"GET /v1/invoices", "POST /v1/invoices", "DELETE /v1/invoices/{id}"}; !reflect.DeepEqual(f.Methods, want) {
		t.Errorf("methods = %v, want %v", f.Methods, want)
	}
}

const minimalSpec = `{"openapi":"3.0.0","info":{"title":"%s","version":"1"},"paths":{"/things":{"get":{}}}}`

func TestDiscoverSwaggerUIPointingAtSpec(t *testing.T) {
	const page = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Acme  API
  console</title><link rel="stylesheet" type="text/css" href="./swagger-ui.css" /></head>
<body><div id="swagger-ui"></div>
<script src="./swagger-ui-bundle.js" charset="UTF-8"> </script>
<script>
window.onload = function() {
  const ui = SwaggerUIBundle({
    url: "../custom/acme-spec.json",
    dom_id: '#swagger-ui',
    validatorUrl: "https://validator.swagger.io/validator",
    presets: [SwaggerUIBundle.presets.apis],
    layout: "StandaloneLayout"
  });
};
</script></body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/swagger-ui.html", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/swagger-ui/index.html", http.StatusFound)
	})
	mux.HandleFunc("/swagger-ui/index.html", serve("text/html; charset=utf-8", page))
	mux.HandleFunc("/custom/acme-spec.json", serve("application/json", fmt.Sprintf(minimalSpec, "Acme")))
	s := newSite(t, mux)

	got := discover(t, s.URL)
	want := []string{
		"openapi " + s.URL + "/custom/acme-spec.json",
		"swagger-ui " + s.URL + "/swagger-ui/index.html",
	}
	if !reflect.DeepEqual(kinds(got), want) {
		t.Fatalf("findings = %s", describe(got))
	}
	if got[1].Title != "Acme API console" || got[1].Status != 200 {
		t.Errorf("swagger-ui finding = %+v", got[1])
	}
	if got[0].Title != "Acme 1" || !reflect.DeepEqual(got[0].Endpoints, []string{s.URL + "/things"}) || !reflect.DeepEqual(got[0].Methods, []string{"GET /things"}) {
		t.Errorf("spec finding = %+v", got[0])
	}
	// The page reached through the redirect is not requested again, and the
	// validator URL (another host) is neither requested nor reported.
	if n := s.count("GET /swagger-ui/index.html"); n != 1 {
		t.Errorf("/swagger-ui/index.html requested %d times", n)
	}
	if n := s.count("GET /custom/acme-spec.json"); n != 1 {
		t.Errorf("spec requested %d times", n)
	}
}

func TestDiscoverSwaggerUIConfigurations(t *testing.T) {
	// springdoc layout: the page has no URL, its initializer script names a
	// configuration document, which lists the specs.
	const springPage = `<!DOCTYPE html><html><head><title>Swagger UI</title></head><body><div id="swagger-ui"></div>
<script src="./swagger-ui-bundle.js"></script><script src="./swagger-initializer.js" charset="UTF-8"></script></body></html>`
	const initializer = `window.onload = function() {
  window.ui = SwaggerUIBundle({
    url: "",
    dom_id: '#swagger-ui',
    "configUrl" : "/internal/docs/swagger-config",
    "validatorUrl" : ""
  });
};`
	spring := http.NewServeMux()
	spring.HandleFunc("/swagger-ui/index.html", serve("text/html", springPage))
	spring.HandleFunc("/swagger-ui/swagger-initializer.js", serve("application/javascript", initializer))
	spring.HandleFunc("/internal/docs/swagger-config", serve("application/json",
		`{"configUrl":"/internal/docs/swagger-config","oauth2RedirectUrl":"http://x/swagger-ui/oauth2-redirect.html","urls":[{"url":"/internal/docs/users","name":"users"},{"url":"/internal/docs/orders","name":"orders"}],"validatorUrl":""}`))
	spring.HandleFunc("/internal/docs/users", serve("application/json", fmt.Sprintf(minimalSpec, "Users")))
	spring.HandleFunc("/internal/docs/orders", serve("application/json", fmt.Sprintf(minimalSpec, "Orders")))
	s1 := newSite(t, spring)

	got := discover(t, s1.URL)
	want := []string{
		"openapi " + s1.URL + "/internal/docs/orders",
		"swagger-ui " + s1.URL + "/internal/docs/swagger-config",
		"openapi " + s1.URL + "/internal/docs/users",
		"swagger-ui " + s1.URL + "/swagger-ui/index.html",
	}
	if !reflect.DeepEqual(kinds(got), want) {
		t.Fatalf("springdoc layout: findings = %s\nwant %v", describe(got), want)
	}

	// Swashbuckle layout: the configuration is JSON inside a script, with a
	// relative URL that is also a well-known location (probed earlier).
	const dotnetPage = `<!DOCTYPE html><html><head><title>My API</title></head><body><div id="swagger-ui"></div><script>
var configObject = JSON.parse('{"urls":[{"url":"v1/swagger.json","name":"My API V1"}],"deepLinking":false,"validatorUrl":null}');
var oauthConfigObject = JSON.parse('{"scopeSeparator":" "}');</script></body></html>`
	dotnet := http.NewServeMux()
	dotnet.HandleFunc("/swagger/index.html", serve("text/html", dotnetPage))
	dotnet.HandleFunc("/swagger/v1/swagger.json", serve("application/json", fmt.Sprintf(minimalSpec, "My API")))
	s2 := newSite(t, dotnet)

	got = discover(t, s2.URL)
	want = []string{
		"swagger-ui " + s2.URL + "/swagger/index.html",
		"openapi " + s2.URL + "/swagger/v1/swagger.json",
	}
	if !reflect.DeepEqual(kinds(got), want) {
		t.Fatalf("swashbuckle layout: findings = %s", describe(got))
	}
	if n := s2.count("GET /swagger/v1/swagger.json"); n != 1 {
		t.Errorf("spec requested %d times, want 1", n)
	}

	// An unconfigured UI points at another host: named, never requested.
	// The page is served under /swagger-ui/ and /swagger-ui/index.html:
	// the same document is reported once.
	other := newSite(t, serve("application/json", fmt.Sprintf(minimalSpec, "Elsewhere")))
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	demo := http.NewServeMux()
	demo.HandleFunc("/swagger-ui/", serve("text/html", `<html><head><title>Swagger UI</title></head><body><div id="swagger-ui"></div><script>
SwaggerUIBundle({ url: "`+otherURL+`/v2/swagger.json", dom_id: '#swagger-ui' })</script></body></html>`))
	s3 := newSite(t, demo)

	got = discover(t, s3.URL)
	if len(got) != 1 || got[0].Kind != "swagger-ui" || got[0].URL != s3.URL+"/swagger-ui/" {
		t.Fatalf("external spec: findings = %s", describe(got))
	}
	if want := "Swagger UI (spec: " + otherURL + "/v2/swagger.json)"; got[0].Title != want {
		t.Errorf("title = %q, want %q", got[0].Title, want)
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("the other host received %d requests: %v", n, other.requests())
	}
}

// graphQL is a GraphQL endpoint for tests.
func graphQL(t *testing.T, introspection bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			io.WriteString(w, `{"errors":[{"message":"GraphQL only supports POST requests."}]}`)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("GraphQL POST with Content-Type %q", ct)
		}
		var req struct {
			Query string `json:"query"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("GraphQL POST body is not JSON: %v", err)
		}
		switch {
		case req.Query == "{__typename}":
			io.WriteString(w, `{"data":{"__typename":"Query"}}`)
		case strings.Contains(req.Query, "__schema") && introspection:
			if req.Query != "{__schema{queryType{name} types{name}}}" {
				t.Errorf("unexpected introspection query %q", req.Query)
			}
			io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"String"},{"name":"User"},{"name":"ID"},{"name":"__Schema"},{"name":"__Type"},{"name":"Order"},{"name":"Boolean"},{"name":"T4"},{"name":"T5"},{"name":"T6"},{"name":"T7"},{"name":"T8"},{"name":"T9"},{"name":"T10"},{"name":"T11"},{"name":"T12"}]}}}`)
		case strings.Contains(req.Query, "__schema"):
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"errors":[{"message":"GraphQL introspection is not allowed by Apollo Server, but the query contained __schema or __type.","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}`)
		default:
			t.Errorf("unexpected GraphQL query %q", req.Query)
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

func TestDiscoverGraphQL(t *testing.T) {
	open := http.NewServeMux()
	open.HandleFunc("/graphql", graphQL(t, true))
	s1 := newSite(t, open)

	closed := http.NewServeMux()
	closed.HandleFunc("/api/graphql", graphQL(t, false))
	s2 := newSite(t, closed)

	// Answers every query with a parse error (400): still a GraphQL endpoint.
	strict := http.NewServeMux()
	strict.HandleFunc("/v1/graphql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"errors":[{"message":"Syntax Error: Unexpected Name \"x\".","locations":[{"line":1,"column":1}]}]}`)
	})
	s3 := newSite(t, strict)

	got := discover(t, s1.URL, s2.URL, s3.URL)
	byBase := map[string][]Finding{}
	for _, f := range got {
		byBase[f.Base] = append(byBase[f.Base], f)
	}

	if fs := byBase[s1.URL]; len(fs) != 1 || fs[0].Kind != "graphql-introspection" || fs[0].URL != s1.URL+"/graphql" || fs[0].Status != 200 ||
		fs[0].Title != "Query, User, Order, T4, T5, T6, T7, T8, T9, T10" {
		t.Errorf("introspection on: %s", describe(fs))
	}
	if fs := byBase[s2.URL]; len(fs) != 1 || fs[0].Kind != "graphql" || fs[0].URL != s2.URL+"/api/graphql" || fs[0].Status != 200 ||
		fs[0].Title != "__typename: Query" {
		t.Errorf("introspection off: %s", describe(fs))
	}
	if fs := byBase[s3.URL]; len(fs) != 1 || fs[0].Kind != "graphql" || fs[0].URL != s3.URL+"/v1/graphql" || fs[0].Status != 400 ||
		!strings.HasPrefix(fs[0].Title, "error: Syntax Error") {
		t.Errorf("error-only endpoint: %s", describe(fs))
	}
	if len(got) != 3 {
		t.Errorf("want 3 findings, got %s", describe(got))
	}
	// Sorted by base, then URL.
	if !sort.SliceIsSorted(got, func(i, j int) bool {
		if got[i].Base != got[j].Base {
			return got[i].Base < got[j].Base
		}
		return got[i].URL < got[j].URL
	}) {
		t.Errorf("findings are not sorted: %v", kinds(got))
	}
	// The GraphQL locations are only POSTed to.
	for _, r := range s1.requests() {
		if strings.Contains(r, "graphql") && !strings.HasPrefix(r, "POST ") {
			t.Errorf("unexpected request %s", r)
		}
	}
}

func TestDiscoverGraphQLOnEveryPath(t *testing.T) {
	// A server that speaks GraphQL whatever the path: one finding.
	everywhere := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "landing page", http.StatusNotFound)
			return
		}
		graphQL(t, true)(w, r)
	}))
	got := discover(t, everywhere.URL)
	if len(got) != 1 || got[0].Kind != "graphql-introspection" || got[0].URL != everywhere.URL+"/graphql" {
		t.Errorf("GraphQL on every path: findings = %s", describe(got))
	}

	// A REST API whose every POST gets a JSON error mentioning "query" is
	// not GraphQL.
	rest := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"errors":[{"message":"Invalid query parameter"}]}`)
	}))
	if got := discover(t, rest.URL); len(got) != 0 {
		t.Errorf("generic JSON errors: findings = %s", describe(got))
	}

	// Same error format, but one real endpoint behind it.
	mixed := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/graphql" {
			graphQL(t, false)(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"errors":[{"message":"Invalid query parameter"}]}`)
	}))
	got = discover(t, mixed.URL)
	if len(got) != 1 || got[0].Kind != "graphql" || got[0].URL != mixed.URL+"/api/graphql" {
		t.Errorf("real endpoint behind a generic error format: findings = %s", describe(got))
	}
}

func TestDiscoverSoft404YieldsNothing(t *testing.T) {
	var n int
	var mu sync.Mutex
	next := func() int {
		mu.Lock()
		defer mu.Unlock()
		n++
		return n
	}
	servers := map[string]http.HandlerFunc{
		"static page": serve("text/html", `<html><head><title>Welcome</title></head><body>Our single page app. <div id="swagger-ui"></div></body></html>`),
		"static JSON": serve("application/json", `{"status":"ok","service":"gateway","version":"1.0"}`),
		"JSON echoing the path": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"service":"router","requested":%q,"links":{"self":%q}}`, r.URL.Path, r.URL.Path)
		},
		"HTML echoing the path": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><head><title>%s - Docs</title></head><body><redoc spec-url="/x"></redoc>You asked for %s</body></html>`, r.URL.Path, r.URL.Path)
		},
		"JSON with a request id": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"service":"edge","request_id":"%08d","time":"%s"}`, next(), time.Now().Format(time.RFC3339Nano)[:19])
		},
		"JSON of varying length": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"service":"edge","pad":%q}`, strings.Repeat("x", next()%12))
		},
		"a spec on every path": serve("application/json", petStore),
		"a spec with a changing field on every path": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"openapi":"3.0.0","info":{"title":"Gateway","version":"%d"},"paths":{"/a":{"get":{}}}}`, next())
		},
		"Swagger UI on every path": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><head><title>Swagger UI</title></head><body><div id="swagger-ui" data-nonce="%d"></div></body></html>`, next())
		},
		"OpenID configuration on every path": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"issuer":"https://id.example.com","jwks_uri":"https://id.example.com/jwks","nonce":"%d"}`, next())
		},
		"empty 200": func(w http.ResponseWriter, r *http.Request) {},
		"redirect to login": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/login" {
				io.WriteString(w, `<html><head><title>Sign in</title></head><body>swagger-ui</body></html>`)
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		},
	}
	for name, h := range servers {
		t.Run(name, func(t *testing.T) {
			s := newSite(t, h)
			if got := discover(t, s.URL); len(got) != 0 {
				t.Errorf("a server that answers everything the same way must yield nothing, got %s", describe(got))
			}
			if len(s.requests()) < len(probes) {
				t.Errorf("only %d requests were made", len(s.requests()))
			}
		})
	}
}

func TestDiscoverRealContentBehindSoft404(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", serve("text/html", `<html><head><title>Acme</title></head><body>single page app shell</body></html>`))
	mux.HandleFunc("/openapi.json", serve("application/json", fmt.Sprintf(minimalSpec, "Real")))
	mux.HandleFunc("/api", serve("application/json", `{"users_url":"/api/users","orders_url":"/api/orders","docs":"/help"}`))
	mux.HandleFunc("/graphql", graphQL(t, false))
	s := newSite(t, mux)

	got := discover(t, s.URL)
	want := []string{
		"api-index " + s.URL + "/api",
		"graphql " + s.URL + "/graphql",
		"openapi " + s.URL + "/openapi.json",
	}
	if !reflect.DeepEqual(kinds(got), want) {
		t.Fatalf("findings = %s", describe(got))
	}
	if got[0].Title != "keys: users_url, orders_url, docs" {
		t.Errorf("api-index title = %q", got[0].Title)
	}
}

func TestDiscoverOtherKinds(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", serve("application/json",
		`{"issuer":"https://login.example.com","authorization_endpoint":"https://login.example.com/authorize","jwks_uri":"https://login.example.com/jwks"}`))
	mux.HandleFunc("/actuator", serve("application/vnd.spring-boot.actuator.v3+json",
		`{"_links":{"self":{"href":"http://x/actuator","templated":false},"health":{"href":"http://x/actuator/health"},"env":{"href":"http://x/actuator/env"},"heapdump":{"href":"http://x/actuator/heapdump"}}}`))
	mux.HandleFunc("/actuator/mappings", serve("application/json",
		`{"contexts":{"application":{"mappings":{"dispatcherServlets":{"dispatcherServlet":[{"details":{"requestMappingConditions":{"methods":["GET"],"patterns":["/api/users/{id}"]}}},{"details":{"requestMappingConditions":{"patterns": ["/api/orders"]}}}]}}}}}`))
	mux.HandleFunc("/application.wadl", serve("application/vnd.sun.wadl+xml",
		`<?xml version="1.0" encoding="UTF-8"?><application xmlns="http://wadl.dev.java.net/2009/02"><resources base="http://x/rest/"><resource path="users"><resource path="{id}"/></resource><resource path="orders"/></resources></application>`))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.URL.RawQuery == "wsdl" {
			serve("text/xml", `<?xml version="1.0"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:x"><wsdl:service name="BillingService"><wsdl:port name="p"/></wsdl:service></wsdl:definitions>`)(w, r)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/redoc", serve("text/html", `<!DOCTYPE html><html><head><title>Acme reference</title></head><body><redoc spec-url='/specs/public.json'></redoc><script src="https://cdn.example.net/redoc.standalone.js"></script></body></html>`))
	mux.HandleFunc("/specs/public.json", serve("application/json", fmt.Sprintf(minimalSpec, "Public")))
	mux.HandleFunc("/api", serve("application/json", `{"name":"acme-api","version":"4.2","_links":{"self":{"href":"/api"},"users":{"href":"/api/users"}}}`))
	mux.HandleFunc("/api/v1", serve("application/json", `{"error":"unauthorized"}`))
	mux.HandleFunc("/api/v2", serve("application/json", `{"message":"Route not found"}`))
	mux.HandleFunc("/api-docs", serve("application/json",
		`{"apiVersion":"1.0","swaggerVersion":"1.2","apis":[{"path":"/users","operations":[{"method":"GET","parameters":[{"name":"q"}]}]},{"path":"/orders"}]}`))
	mux.HandleFunc("/swagger-resources", serve("application/json", `[{"name":"default","url":"/specs/public.json","swaggerVersion":"3.0","location":"/specs/public.json"}]`))
	mux.HandleFunc("/docs", serve("text/html", `<html><head><title>Company handbook</title></head><body>Nothing about APIs.</body></html>`))
	s := newSite(t, mux)

	got := discover(t, s.URL)
	type row struct{ kind, path, title string }
	want := []row{
		{"openid-configuration", "/.well-known/openid-configuration", "https://login.example.com"},
		{"wsdl", "/?wsdl", "service BillingService"},
		{"actuator", "/actuator", "endpoints: health, env, heapdump"},
		{"actuator", "/actuator/mappings", "mappings: 2 handler(s)"},
		{"api-index", "/api", "links: users"},
		{"openapi", "/api-docs", "Swagger 1.2 1.0"},
		{"wadl", "/application.wadl", "3 resource(s)"},
		{"api-index", "/redoc", "Acme reference"},
		{"openapi", "/specs/public.json", "Public 1"},
		{"swagger-ui", "/swagger-resources", "swagger-resources: 1 document(s)"},
	}
	if len(got) != len(want) {
		t.Fatalf("want %d findings, got %s", len(want), describe(got))
	}
	for i, w := range want {
		f := got[i]
		if f.Kind != w.kind || f.URL != s.URL+w.path || f.Title != w.title || f.Base != s.URL || f.Status != 200 {
			t.Errorf("finding %d = %+v\n want kind=%s path=%s title=%q", i, f, w.kind, w.path, w.title)
		}
	}
	// The Swagger 1.2 listing yields endpoints too.
	for _, f := range got {
		if strings.HasSuffix(f.URL, "/api-docs") {
			if !reflect.DeepEqual(f.Endpoints, []string{s.URL + "/users", s.URL + "/orders"}) || !reflect.DeepEqual(f.Methods, []string{"GET /users"}) || !reflect.DeepEqual(f.Params, []string{"q"}) {
				t.Errorf("swagger 1.2 finding = %+v", f)
			}
		}
	}
	// The spec named by two documents is fetched once.
	if n := s.count("GET /specs/public.json"); n != 1 {
		t.Errorf("spec requested %d times", n)
	}
}

func TestDiscoverRedirects(t *testing.T) {
	other := newSite(t, serve("application/json", fmt.Sprintf(minimalSpec, "Other host")))
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)

	mux := http.NewServeMux()
	// To another host: not followed.
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL+"/openapi.json", http.StatusFound)
	})
	// On the same host: followed, and reported where it ends.
	mux.HandleFunc("/swagger.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/specs/main.json", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/api/swagger.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/specs/main.json", http.StatusFound)
	})
	mux.HandleFunc("/specs/main.json", serve("application/json", fmt.Sprintf(minimalSpec, "Main")))
	s := newSite(t, mux)

	got := discover(t, s.URL)
	if want := []string{"openapi " + s.URL + "/specs/main.json"}; !reflect.DeepEqual(kinds(got), want) {
		t.Fatalf("findings = %s", describe(got))
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("a redirect to another host was followed (%d requests there)", n)
	}
}

func TestDiscoverGivesUp(t *testing.T) {
	// Connection errors: 10 in a row end the scan of the base.
	broken := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}))
	if got := discover(t, broken.URL); len(got) != 0 {
		t.Errorf("findings on a broken server: %s", describe(got))
	}
	if n := len(broken.requests()); n != maxErrors {
		t.Errorf("%d requests to a server that fails every time, want %d", n, maxErrors)
	}

	// Throttling: 5 answers 429/503 in a row end it too.
	var i int
	var mu sync.Mutex
	busy := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		i++
		odd := i%2 == 1
		mu.Unlock()
		if odd {
			w.WriteHeader(http.StatusTooManyRequests)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	if got := discover(t, busy.URL); len(got) != 0 {
		t.Errorf("findings on a throttling server: %s", describe(got))
	}
	if n := len(busy.requests()); n != maxThrottled {
		t.Errorf("%d requests to a throttling server, want %d", n, maxThrottled)
	}

	// An occasional 429 does not: the counter restarts on a normal answer.
	// Here four requests out of five are throttled.
	var j int
	flaky := http.NewServeMux()
	flaky.HandleFunc("/openapi.json", serve("application/json", fmt.Sprintf(minimalSpec, "Flaky")))
	sometimes := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		j++
		limited := j%5 != 0 && r.URL.Path != "/openapi.json"
		mu.Unlock()
		if limited {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		flaky.ServeHTTP(w, r)
	}))
	got := discover(t, sometimes.URL)
	if len(got) != 1 || got[0].Kind != "openapi" {
		t.Errorf("occasional throttling: findings = %s", describe(got))
	}
	if n := len(sometimes.requests()); n != len(probes)+2 {
		t.Errorf("occasional throttling: %d requests, want the full %d", n, len(probes)+2)
	}
}

func TestDiscoverMaxPerBase(t *testing.T) {
	// A distinct document on every well-known location that looks like a
	// spec address (16 of them); anything else is a 404.
	known := map[string]bool{}
	for _, p := range probes {
		known[p.path] = true
	}
	s := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if known[r.URL.Path] && (strings.HasSuffix(r.URL.Path, ".json") || strings.Contains(r.URL.Path, "api-docs")) {
			serve("application/json", fmt.Sprintf(minimalSpec, r.URL.Path))(w, r)
			return
		}
		http.NotFound(w, r)
	}))

	got := Discover(context.Background(), []string{s.URL}, Options{MaxPerBase: 3, Timeout: 5 * time.Second})
	if len(got) != 3 {
		t.Fatalf("MaxPerBase 3: got %d findings: %v", len(got), kinds(got))
	}
	// The scan stops as soon as the limit is reached: 2 baseline requests
	// and the first three well-known locations.
	if n := len(s.requests()); n != 5 {
		t.Errorf("%d requests, want 5: %v", n, s.requests())
	}

	all := Discover(context.Background(), []string{s.URL}, Options{Timeout: 5 * time.Second})
	if len(all) != 15 {
		t.Errorf("default MaxPerBase: got %d findings, want 15", len(all))
	}
}

func TestDiscoverBases(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", serve("application/json", fmt.Sprintf(minimalSpec, "One")))
	s := newSite(t, mux)
	hostport := strings.TrimPrefix(s.URL, "http://")

	// The same base written five ways, plus things that are not bases.
	got := discover(t,
		s.URL+"/",
		s.URL+"/some/path?x=1",
		"HTTP://"+strings.ToUpper(hostport),
		" "+s.URL+" ",
		s.URL,
		"", "   ", "ftp://"+hostport, "http://", "::::",
	)
	if len(got) != 1 || got[0].Base != s.URL || got[0].URL != s.URL+"/openapi.json" {
		t.Fatalf("findings = %s", describe(got))
	}
	if n := s.count("GET /openapi.json"); n != 1 {
		t.Errorf("the base was scanned %d times", n)
	}

	if got := Discover(context.Background(), nil, Options{}); got == nil || len(got) != 0 {
		t.Errorf("no bases: got %#v, want an empty non-nil slice", got)
	}
}

func TestDiscoverFollowsNetxPolicy(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", serve("application/json", fmt.Sprintf(minimalSpec, "One")))
	var mu sync.Mutex
	headers := map[string]int{}
	s := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers[r.Header.Get("User-Agent")+" | "+r.Header.Get("X-Bug-Bounty")]++
		mu.Unlock()
		mux.ServeHTTP(w, r)
	}))

	t.Cleanup(func() { netx.Reload() })
	t.Setenv("AUTOHUNTING_HEADERS", "X-Bug-Bounty: tester-1")
	netx.Reload()
	if got := discover(t, s.URL); len(got) != 1 {
		t.Fatalf("findings = %s", describe(got))
	}
	mu.Lock()
	if want := netx.DefaultUserAgent + " | tester-1"; len(headers) != 1 || headers[want] == 0 {
		t.Errorf("request headers seen = %v, want only %q", headers, want)
	}
	mu.Unlock()

	// An excluded base is not touched at all.
	before := len(s.requests())
	file := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(file, []byte("127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTOHUNTING_EXCLUDE", file)
	netx.Reload()
	if got := discover(t, s.URL); len(got) != 0 {
		t.Errorf("excluded base: findings = %s", describe(got))
	}
	if n := len(s.requests()) - before; n != 0 {
		t.Errorf("excluded base received %d requests", n)
	}
}

func TestDiscoverCancelled(t *testing.T) {
	release := make(chan struct{})
	s := newSite(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := Discover(ctx, []string{s.URL}, Options{Timeout: 30 * time.Second})
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Discover returned %v after the context ended", d)
	}
	if len(got) != 0 {
		t.Errorf("findings = %s", describe(got))
	}
	if n := len(s.requests()); n > 2 {
		t.Errorf("%d requests after cancellation", n)
	}
}

func TestSpecReferences(t *testing.T) {
	tests := []struct {
		name string
		text string
		want []string
	}{
		{"bundle call", `SwaggerUIBundle({ url: "/v3/api-docs", dom_id: '#swagger-ui' })`, []string{"/v3/api-docs"}},
		{"single quotes", `url: 'openapi.json?v=2',`, []string{"openapi.json?v=2"}},
		{"urls array", `urls: [{url: "/a.json", name: "A"}, {"url": "/b.yaml", "name": "B"}],`, []string{"/a.json", "/b.yaml"}},
		{"config url first", `"url" : "/fallback", "configUrl" : "/v3/api-docs/swagger-config"`, []string{"/v3/api-docs/swagger-config", "/fallback"}},
		{"escaped JSON in a script", `JSON.parse("{\"urls\":[{\"url\":\"\/swagger\/v1\/swagger.json\",\"name\":\"v1\"}]}")`, []string{"/swagger/v1/swagger.json"}},
		{"other *Url keys are not specs", `validatorUrl: "https://validator.example", oauth2RedirectUrl: "/oauth2-redirect.html", baseUrl: "/x"`, nil},
		{"assets and templates are not specs", `url: "/static/logo.png", url: "${base}/spec", url: "{{ spec }}", url: "", url: "#top"`, nil},
		{"nothing", `<html><body>hello</body></html>`, nil},
	}
	for _, tc := range tests {
		if got := specReferences(tc.text); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: specReferences = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestGraphQLAnswer(t *testing.T) {
	tests := []struct {
		body     string
		ok       bool
		answered bool
	}{
		{`{"data":{"__typename":"Query"}}`, true, true},
		{`{"data":{"__typename":"query_root"},"extensions":{}}`, true, true},
		{`{"errors":[{"message":"Must provide query string."}]}`, true, false},
		{`{"errors":[{"message":"Syntax Error: Expected Name, found <EOF>.","locations":[{"line":1,"column":2}]}]}`, true, false},
		{`{"errors":[{"message":"Something odd","locations":[{"line":1,"column":1}]}]}`, true, false},
		{`{"errors":[{"message":"Blocked","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}`, true, false},
		{`{"errors":[{"message":"Not Found"}]}`, false, false},
		{`{"errors":[{"message":"Unauthorized","locations":null}]}`, false, false},
		{`{"errors":"query failed"}`, false, false},
		{`{"errors":[]}`, false, false},
		{`{"data":null}`, false, false},
		{`{"data":{"user":1}}`, false, false},
		{`{"message":"query missing"}`, false, false},
		{`<html>query syntax graphql</html>`, false, false},
		{``, false, false},
	}
	for _, tc := range tests {
		ok, answered, _ := graphqlAnswer([]byte(tc.body))
		if ok != tc.ok || answered != tc.answered {
			t.Errorf("graphqlAnswer(%s) = %v, %v; want %v, %v", tc.body, ok, answered, tc.ok, tc.answered)
		}
	}
}
