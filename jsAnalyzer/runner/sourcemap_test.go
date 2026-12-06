package runner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const synthMapSecret = "glpat-" + "SynthMapOnlyToken01234"

// synthSourceMap is a source map whose first original source holds a
// secret, an endpoint and parameters that are NOT in the bundle.
func synthSourceMap(t *testing.T) []byte {
	t.Helper()
	config := "// dev notes\n" +
		"export const ADMIN = \"/internal/admin/reports\";\n" +
		"export const token = \"" + synthMapSecret + "\";\n" +
		"fetch(`/api/v3/audit?since=${t}&actor_id=${a}`);\n"
	data, err := json.Marshal(map[string]any{
		"version": 3,
		"file":    "app.js",
		"sources": []string{
			"webpack:///./src/config.ts",
			"webpack:///./node_modules/@synth/sdk/dist/index.js",
			"webpack:///./node_modules/left-pad/index.js",
			"webpack:///webpack/bootstrap",
		},
		"sourcesContent": []any{config, "module.exports = {};", nil, ""},
		"mappings":       "AAAA",
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkMapFindings(t *testing.T, name string, res ScanResult) {
	t.Helper()
	wantFiles := []string{
		"webpack:///./src/config.ts",
		"webpack:///./node_modules/@synth/sdk/dist/index.js",
		"webpack:///./node_modules/left-pad/index.js",
		"webpack:///webpack/bootstrap",
	}
	if strings.Join(res.SourceFiles, "|") != strings.Join(wantFiles, "|") {
		t.Errorf("%s: source_files = %v, want %v", name, res.SourceFiles, wantFiles)
	}
	for _, pkg := range []string{"@synth/sdk", "left-pad"} {
		if !contains(res.NpmPackages, pkg) {
			t.Errorf("%s: npm package %q (from the source paths) missing: %v", name, pkg, res.NpmPackages)
		}
	}
	for _, e := range []string{"/internal/admin/reports", "/api/v3/audit?since={var}&actor_id={var}"} {
		if !contains(res.Endpoints, e) {
			t.Errorf("%s: endpoint %q (from sourcesContent) missing: %v", name, e, res.Endpoints)
		}
	}
	for _, p := range []string{"since", "actor_id"} {
		if !contains(res.Parameters, p) {
			t.Errorf("%s: parameter %q (from sourcesContent) missing: %v", name, p, res.Parameters)
		}
	}
	m := secretByValue(res, synthMapSecret)
	if m == nil {
		t.Fatalf("%s: secret from sourcesContent missing: %v", name, secretValues(res))
	}
	if m.Source != SourceSourceMap || m.File != "webpack:///./src/config.ts" || m.Line != 3 {
		t.Errorf("%s: secret source=%q file=%q line=%d; want sourcemap, webpack:///./src/config.ts, 3", name, m.Source, m.File, m.Line)
	}
}

func TestSourceMaps(t *testing.T) {
	smap := synthSourceMap(t)
	var mapHits atomic.Int32
	serveMap := func(w http.ResponseWriter) {
		mapHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(smap)
	}
	bundle := `var live = "` + synthStripeTest + `"; fetch("/api/live");` + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/app.js": // explicit, relative reference
			serveJS(w, bundle+"//# sourceMappingURL=maps/app.js.map\n")
		case "/static/maps/app.js.map":
			serveMap(w)
		case "/static/guess.mjs": // no reference: <url>.map, query kept
			serveJS(w, bundle)
		case "/static/guess.mjs.map":
			if r.URL.RawQuery != "v=2" {
				http.NotFound(w, r)
				return
			}
			serveMap(w)
		case "/static/inline.js":
			serveJS(w, bundle+"//# sourceMappingURL=data:application/json;charset=utf-8;base64,"+base64.StdEncoding.EncodeToString(smap)+"\n")
		case "/static/header.js":
			w.Header().Set("SourceMap", "/elsewhere/header.map")
			serveJS(w, bundle)
		case "/elsewhere/header.map":
			serveMap(w)
		case "/static/xssi.js":
			serveJS(w, bundle+"//@ sourceMappingURL=xssi.js.map")
		case "/static/xssi.js.map":
			mapHits.Add(1)
			_, _ = w.Write(append([]byte(")]}'\n"), smap...))
		case "/static/nomap.js":
			serveJS(w, bundle)
		case "/static/badmap.js":
			serveJS(w, bundle+"//# sourceMappingURL=badmap.js.map")
		case "/static/badmap.js.map":
			_, _ = w.Write([]byte(`{"not":"a source map"}`))
		case "/static/sections.js.map":
			_, _ = w.Write([]byte(`{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":` + string(smap) + `}]}`))
		case "/static/broken.map":
			_, _ = w.Write([]byte(`var notJSON = true;`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	opts := scanOpts()
	opts.SourceMaps = true
	s, err := NewScanner(opts, 2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	for _, path := range []string{"/static/app.js", "/static/guess.mjs?v=2", "/static/inline.js", "/static/header.js", "/static/xssi.js"} {
		res, err := s.ScanURL(ctx, srv.URL+path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		checkMapFindings(t, path, res)
		// The bundle's own findings are still there, attributed to it.
		if m := secretByValue(res, synthStripeTest); m == nil || m.Source != SourceLive || m.File != "" {
			t.Errorf("%s: bundle secret: %+v", path, m)
		}
		if !contains(res.Endpoints, "/api/live") || res.Source != SourceLive {
			t.Errorf("%s: endpoints=%v source=%q", path, res.Endpoints, res.Source)
		}
	}

	// No map, or something that is not a source map: the file is still analysed.
	for _, path := range []string{"/static/nomap.js", "/static/badmap.js"} {
		res, err := s.ScanURL(ctx, srv.URL+path)
		if err != nil || len(res.SourceFiles) != 0 || secretByValue(res, synthStripeTest) == nil {
			t.Errorf("%s: err=%v source_files=%v secrets=%v", path, err, res.SourceFiles, secretValues(res))
		}
	}

	// A .map URL given directly in the input is analysed as a source map
	// (with or without -sourcemaps).
	plain, _ := NewScanner(scanOpts(), 1)
	for _, sc := range []*Scanner{s, plain} {
		for _, path := range []string{"/static/maps/app.js.map", "/static/sections.js.map?cache=1"} {
			res, err := sc.ScanURL(ctx, srv.URL+path)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			if res.URL != srv.URL+path || res.Source != SourceLive {
				t.Errorf("%s: url=%q source=%q", path, res.URL, res.Source)
			}
			checkMapFindings(t, path, res)
		}
	}
	if _, err := plain.ScanURL(ctx, srv.URL+"/static/broken.map"); err == nil {
		t.Error("broken.map: want an error (not a source map)")
	}

	// Without -sourcemaps no map is fetched for a JS file.
	before := mapHits.Load()
	res, err := plain.ScanURL(ctx, srv.URL+"/static/app.js")
	if err != nil || len(res.SourceFiles) != 0 || secretByValue(res, synthMapSecret) != nil {
		t.Errorf("without -sourcemaps: err=%v source_files=%v", err, res.SourceFiles)
	}
	if mapHits.Load() != before {
		t.Error("a source map was fetched although -sourcemaps is off")
	}
}

func TestSourceFilesAreCapped(t *testing.T) {
	sources := make([]string, 0, maxSourceFiles+500)
	for i := 0; i < maxSourceFiles+500; i++ {
		sources = append(sources, fmt.Sprintf("webpack:///./src/module-%d.js", i))
	}
	sources = append(sources, sources[0]) // a duplicate
	data, _ := json.Marshal(map[string]any{"version": 3, "sources": sources, "mappings": ""})
	sm, err := parseSourceMap(data)
	if err != nil {
		t.Fatal(err)
	}
	acc := newAccumulator()
	acc.addSourceMap(sm, scanOpts(), defaultPatternSet())
	res := acc.result()
	if len(res.SourceFiles) != maxSourceFiles || maxSourceFiles != 2000 {
		t.Errorf("source_files has %d entries, want the cap of 2000", len(res.SourceFiles))
	}
}

// A dead file read from the archive gets its map from the archive too, but
// only when the file names one.
func TestSourceMapOfArchivedFile(t *testing.T) {
	smap := synthSourceMap(t)
	live := httptest.NewServer(http.NotFoundHandler())
	defer live.Close()
	var log requestLog
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch {
		case strings.HasSuffix(r.RequestURI, "/old/app.js"):
			serveJS(w, `var a = "/archived/route";`+"\n//# sourceMappingURL=app.js.map")
		case strings.HasSuffix(r.RequestURI, "/old/app.js.map"):
			_, _ = w.Write(smap)
		case strings.HasSuffix(r.RequestURI, "/old/plain.js"):
			serveJS(w, `var a = "/archived/plain";`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer archive.Close()

	opts := scanOpts()
	opts.SourceMaps = true
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	s, _ := NewScanner(opts, 1)

	res, err := s.ScanURL(context.Background(), live.URL+"/old/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != SourceArchive || !contains(res.Endpoints, "/archived/route") {
		t.Errorf("source=%q endpoints=%v", res.Source, res.Endpoints)
	}
	checkMapFindings(t, "archived app.js", res)

	before := log.count()
	if _, err := s.ScanURL(context.Background(), live.URL+"/old/plain.js"); err != nil {
		t.Fatal(err)
	}
	if got := log.count() - before; got != 1 {
		t.Errorf("%d archive requests for a file without a map reference, want 1 (no guessing in the archive): %v", got, log.uris[before:])
	}
}

func TestSourceMapReferenceHelpers(t *testing.T) {
	if got := sourceMapReference("a();\n//# sourceMappingURL=first.map\nb();\n//# sourceMappingURL=last.map\n", nil); got != "last.map" {
		t.Errorf("reference = %q, want the last one", got)
	}
	if got := sourceMapReference("/*# sourceMappingURL=style.css.map */", nil); got != "style.css.map" {
		t.Errorf("reference = %q", got)
	}
	if got := sourceMapReference(`var s = "sourceMappingURL=nope";`, nil); got != "" {
		t.Errorf("reference = %q, want none", got)
	}
	cases := map[string]string{
		"https://a.example.test/js/app.js":       "https://a.example.test/js/app.js.map",
		"https://a.example.test/js/app.mjs?v=9":  "https://a.example.test/js/app.mjs.map?v=9",
		"https://a.example.test/js/chunk#anchor": "https://a.example.test/js/chunk.map",
	}
	for in, want := range cases {
		if got, ok := guessSourceMapURL(in); !ok || got != want {
			t.Errorf("guessSourceMapURL(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if got, ok := resolveSourceMapURL("https://a.example.test/js/app.js?v=1", "../maps/app.js.map"); !ok || got != "https://a.example.test/maps/app.js.map" {
		t.Errorf("resolveSourceMapURL = %q, %v", got, ok)
	}
	if _, ok := resolveSourceMapURL("https://a.example.test/app.js", "file:///etc/passwd"); ok {
		t.Error("a file: reference was accepted")
	}
	for u, want := range map[string]bool{
		"https://a.example.test/app.js.map": true, "https://a.example.test/app.js.MAP?x=1": true,
		"https://a.example.test/app.js": false, "https://a.example.test/sitemap": false,
	} {
		if isSourceMapURL(u) != want {
			t.Errorf("isSourceMapURL(%q) = %v", u, !want)
		}
	}
}
