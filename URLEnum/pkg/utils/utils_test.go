package utils

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadInputFromFileDropsTrailingEmptyLine is a regression test: a
// subdomain/URL list file written with a trailing newline (the normal
// case for a text editor or this codebase's own writeLines-style
// helpers -- including oneClick's, which feeds this exact file to
// URLEnum's -i) used to produce a spurious empty final entry, since
// strings.Split("a\n", "\n") returns ["a", ""]. Callers use the result
// directly with no filtering of their own, so that empty entry got
// enumerated as a real seed.
func TestReadInputFromFileDropsTrailingEmptyLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subs.txt")
	if err := os.WriteFile(path, []byte("example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ReadInputFromFile(path)
	if err != nil {
		t.Fatalf("ReadInputFromFile: %v", err)
	}
	want := []string{"example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v (a trailing newline must not produce an extra empty entry)", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestReadInputFromFileTrimsBlanksCommentsAndCRLF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subs.txt")
	content := "example.com\r\n\n  \n# a comment\nfoo.example.com\r\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ReadInputFromFile(path)
	if err != nil {
		t.Fatalf("ReadInputFromFile: %v", err)
	}
	want := []string{"example.com", "foo.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got[%d] = %q, want %q (full: got=%v want=%v)", i, got[i], want[i], got, want)
		}
	}
}

func TestIsInformationalURL(t *testing.T) {
	keep := []string{
		"https://a.example.com/",
		"https://a.example.com/login",
		"https://a.example.com/app.js",
		"https://a.example.com/app.js.map",
		"https://a.example.com/backup.zip",
		"https://a.example.com/db.sql",
		"https://a.example.com/.env",
		"https://a.example.com/web.config",
		"https://a.example.com/cgi-bin/test.cgi",
		"http://a.example.com/report.pdf",
	}
	drop := []string{
		"https://a.example.com/logo.png",
		"https://a.example.com/font.woff2",
		"https://a.example.com/site.CSS",
		"ftp://a.example.com/file.txt",
		"/relative/path",
		"not a url",
	}
	for _, u := range keep {
		if !IsInformationalURL(u) {
			t.Errorf("IsInformationalURL(%q) = false, want true", u)
		}
	}
	for _, u := range drop {
		if IsInformationalURL(u) {
			t.Errorf("IsInformationalURL(%q) = true, want false", u)
		}
	}
}

func TestDedupKeyKeepsParamNamesIgnoresValues(t *testing.T) {
	same := [][2]string{
		{"https://a.example.com/item?id=1", "https://A.example.com/item?id=2"},
		{"https://a.example.com/s?b=1&a=2", "https://a.example.com/s?a=9&b=8"},
		{"https://a.example.com/x#frag", "https://a.example.com/x"},
	}
	for _, p := range same {
		if DedupKey(p[0]) != DedupKey(p[1]) {
			t.Errorf("DedupKey(%q) != DedupKey(%q): %q vs %q", p[0], p[1], DedupKey(p[0]), DedupKey(p[1]))
		}
	}
	diff := [][2]string{
		{"https://a.example.com/item?id=1", "https://a.example.com/item?id=1&debug=1"},
		{"https://a.example.com/item?id=1", "https://a.example.com/item"},
		{"https://a.example.com/x", "https://b.example.com/x"},
	}
	for _, p := range diff {
		if DedupKey(p[0]) == DedupKey(p[1]) {
			t.Errorf("DedupKey(%q) == DedupKey(%q) (%q), want different", p[0], p[1], DedupKey(p[0]))
		}
	}
}

// The http and https copies of a URL are one endpoint; so is the same URL
// written with its default port.
func TestDedupKeyIgnoresSchemeAndDefaultPorts(t *testing.T) {
	same := [][2]string{
		{"http://a.example.com/x", "https://a.example.com/x"},
		{"http://a.example.com:80/x", "http://a.example.com/x"},
		{"https://a.example.com:443/x?q=1", "https://a.example.com/x?q=2"},
		{"http://a.example.com:80/x", "https://a.example.com:443/x"},
		{"HTTP://A.example.com", "https://a.example.com/"},
	}
	for _, p := range same {
		if DedupKey(p[0]) != DedupKey(p[1]) {
			t.Errorf("DedupKey(%q) = %q, DedupKey(%q) = %q, want equal", p[0], DedupKey(p[0]), p[1], DedupKey(p[1]))
		}
	}
	diff := [][2]string{
		// A non-default port is a different service.
		{"https://a.example.com:8443/x", "https://a.example.com/x"},
		{"http://a.example.com:8080/x", "http://a.example.com:80/x"},
		{"http://a.example.com:8080/x", "https://a.example.com:8443/x"},
	}
	for _, p := range diff {
		if DedupKey(p[0]) == DedupKey(p[1]) {
			t.Errorf("DedupKey(%q) == DedupKey(%q) (%q), want different", p[0], p[1], DedupKey(p[0]))
		}
	}
}

func TestDedupKeyCollapsesIDSegments(t *testing.T) {
	same := [][2]string{
		{"https://a.example.com/item/123", "https://a.example.com/item/456"},
		{"https://a.example.com/item/123/edit", "https://a.example.com/item/9/edit"},
		{"https://a.example.com/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301", "https://a.example.com/u/123E4567-E89B-12D3-A456-426614174000"},
		{"https://a.example.com/o/507f1f77bcf86cd799439011", "https://a.example.com/o/0123456789abcdef"},
		{"https://a.example.com/item/123?x=1", "https://a.example.com/item/77?x=2"},
	}
	for _, p := range same {
		if DedupKey(p[0]) != DedupKey(p[1]) {
			t.Errorf("DedupKey(%q) = %q, DedupKey(%q) = %q, want equal", p[0], DedupKey(p[0]), p[1], DedupKey(p[1]))
		}
	}
	diff := [][2]string{
		// Names are not IDs: short hex-looking words, versions, mixed tokens.
		{"https://a.example.com/item/abc", "https://a.example.com/item/def"},
		{"https://a.example.com/api/v1/users", "https://a.example.com/api/v2/users"},
		{"https://a.example.com/item/123", "https://a.example.com/other/123"},
		{"https://a.example.com/item/123", "https://a.example.com/item/123/edit"},
		{"https://a.example.com/f/deadbeef", "https://a.example.com/f/cafebabe"},
		{"https://a.example.com/item/123.html", "https://a.example.com/item/456.html"},
		{"https://a.example.com/item/123", "https://a.example.com/item/123x"},
	}
	for _, p := range diff {
		if DedupKey(p[0]) == DedupKey(p[1]) {
			t.Errorf("DedupKey(%q) == DedupKey(%q) (%q), want different", p[0], p[1], DedupKey(p[0]))
		}
	}
}

func TestCanonicalURLKeepsQuery(t *testing.T) {
	got := CanonicalURL("HTTPS://A.Example.com/p?x=1&y=2#top")
	want := "https://a.example.com/p?x=1&y=2"
	if got != want {
		t.Errorf("CanonicalURL = %q, want %q", got, want)
	}
}

func TestCanonicalURLDropsOnlyTheSchemesDefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		"http://a.example.com:80/x":    "http://a.example.com/x",
		"https://a.example.com:443/x":  "https://a.example.com/x",
		"https://a.example.com:80/x":   "https://a.example.com:80/x",
		"http://a.example.com:8080/x":  "http://a.example.com:8080/x",
		"https://a.example.com:8443":   "https://a.example.com:8443/",
		"http://a.example.com:443/x":   "http://a.example.com:443/x",
		"https://a.example.com:4430/x": "https://a.example.com:4430/x",
	} {
		if got := CanonicalURL(in); got != want {
			t.Errorf("CanonicalURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestURLSetPrefersHTTPSAndKeepsFirstSeen(t *testing.T) {
	s := NewURLSet()
	if !s.Add("http://a.example.com/login") {
		t.Fatal("first URL must be new")
	}
	v := s.Version()
	if s.Add("https://a.example.com/login") {
		t.Error("the https copy of a known http URL is not a new endpoint")
	}
	if s.Version() == v {
		t.Error("upgrading the representative to https must change Version (so it gets written)")
	}
	if s.Add("http://a.example.com:80/login") {
		t.Error("http copy must not count again")
	}

	// First seen wins among URLs of the same scheme.
	s.Add("https://a.example.com/item/123")
	v = s.Version()
	if s.Add("https://a.example.com/item/456") {
		t.Error("/item/456 collapses into /item/123")
	}
	if s.Version() != v {
		t.Error("a duplicate must not change Version")
	}
	// ...and https never loses to a later http URL.
	s.Add("http://a.example.com/item/789")

	got, ver := s.Sorted()
	want := []string{"https://a.example.com/item/123", "https://a.example.com/login"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("Sorted() = %v, want %v", got, want)
	}
	if ver != s.Version() || s.Len() != 2 {
		t.Errorf("version/len mismatch: ver=%d Version()=%d Len()=%d", ver, s.Version(), s.Len())
	}
}

func TestWriteLinesAtomicReplacesWholeFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "urls.txt")
	if err := WriteLinesAtomic(out, []string{"a", "b", "c"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteLinesAtomic(out, []string{"x"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "x\n" {
		t.Errorf("content = %q, want %q", data, "x\n")
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o044 == 0 {
		t.Errorf("output mode %v: must stay readable by other tools", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
	// A directory that does not exist is an error, not a silent no-op.
	if err := WriteLinesAtomic(filepath.Join(dir, "missing", "urls.txt"), []string{"a"}); err == nil {
		t.Error("expected an error writing into a missing directory")
	}
}

func TestWriteLinesAtomicWritesThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.txt")
	link := filepath.Join(dir, "link.txt")
	if err := os.WriteFile(real, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := WriteLinesAtomic(link, []string{"new"}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link itself was replaced (mode %v, err %v)", fi.Mode(), err)
	}
	if data, _ := os.ReadFile(real); string(data) != "new\n" {
		t.Errorf("target content = %q, want %q", data, "new\n")
	}
}

func TestScopeFromRoots(t *testing.T) {
	roots := ParseScopeRoots([]string{"example.com", "", "# comment", "*.Other.org", "https://third.net/path", ".dot.io", "example.com", "10.0.0.5"})
	want := []string{"example.com", "other.org", "third.net", "dot.io", "10.0.0.5"}
	if len(roots) != len(want) {
		t.Fatalf("roots = %v, want %v", roots, want)
	}
	for i := range want {
		if roots[i] != want[i] {
			t.Fatalf("roots = %v, want %v", roots, want)
		}
	}
	in := ScopeFromRoots(roots)
	for _, h := range []string{"example.com", "EXAMPLE.com", "a.example.com", "a.b.example.com", "a.example.com:8443", "example.com.", "x.other.org", "third.net", "10.0.0.5", "10.0.0.5:8080"} {
		if !in(h) {
			t.Errorf("%q must be in scope", h)
		}
	}
	for _, h := range []string{"", "notexample.com", "example.com.evil.net", "evilexample.com", "com", "10.0.0.6", "other.org.uk"} {
		if in(h) {
			t.Errorf("%q must be out of scope", h)
		}
	}
}

func TestSameRegistrableDomain(t *testing.T) {
	in := SameRegistrableDomain("www.shop.example.co.uk")
	for _, h := range []string{"example.co.uk", "app.example.co.uk", "www.shop.example.co.uk", "APP.example.co.uk:443"} {
		if !in(h) {
			t.Errorf("%q shares the registrable domain", h)
		}
	}
	for _, h := range []string{"other.co.uk", "co.uk", "example.com", ""} {
		if in(h) {
			t.Errorf("%q does not share the registrable domain", h)
		}
	}
	// IPs and single-label names have no registrable domain: only themselves.
	ip := SameRegistrableDomain("127.0.0.1")
	if !ip("127.0.0.1") || ip("10.0.0.1") || ip("127.0.0.2") {
		t.Error("an IP seed must only match itself")
	}
	local := SameRegistrableDomain("localhost")
	if !local("localhost") || local("otherhost") {
		t.Error("a single-label seed must only match itself")
	}
	if only := SameHost("a.example.com"); !only("A.example.com:8080") || only("b.example.com") || only("example.com") {
		t.Error("SameHost must match the seed host only")
	}
}

func TestRedactor(t *testing.T) {
	r := NewRedactor("S3cr3tKeyValue", "user-id:AnotherSecret99", "x", "p@ss word/1")
	cases := map[string]string{
		// Go's url.Error text for the VirusTotal request.
		`Get "https://www.virustotal.com/vtapi/v2/domain/report?apikey=S3cr3tKeyValue&domain=example.com": context deadline exceeded`: `Get "https://www.virustotal.com/vtapi/v2/domain/report?apikey=&domain=example.com": context deadline exceeded`,
		// A configured value outside a known parameter.
		"header X-OTX-API-KEY: S3cr3tKeyValue rejected": "header X-OTX-API-KEY: REDACTED rejected",
		"basic AnotherSecret99 failed":                  "basic REDACTED failed",
		"https://h/x?v=p%40ss+word%2F1":                 "https://h/x?v=REDACTED",
		// Parameters named like credentials are blanked even when the value
		// is not a configured key.
		"https://h/x?a=1&token=abc123&b=2":            "https://h/x?a=1&token=&b=2",
		"https://h/x?API_KEY=zzz#frag":                "https://h/x?API_KEY=#frag",
		"https://h/x?access_token=zzz&secret=s&auth=": "https://h/x?access_token=&secret=&auth=",
		"https://h/x?key=abc":                         "https://h/x?key=",
		// ...but names that merely end in one are left alone.
		"https://h/x?monkey=1&author=me&keys=2": "https://h/x?monkey=1&author=me&keys=2",
		"plain text x stays":                    "plain text x stays",
	}
	for in, want := range cases {
		if got := r.Redact(in); got != want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	var none *Redactor
	if got := none.Redact("u?apikey=abc"); got != "u?apikey=" {
		t.Errorf("nil Redactor: got %q", got)
	}
	if got := r.Error(nil); got != "" {
		t.Errorf("Error(nil) = %q", got)
	}
}

func TestWithParamNames(t *testing.T) {
	for _, tc := range []struct {
		target string
		names  []string
		want   string
	}{
		{"https://h/search", []string{"q", "lang"}, "https://h/search?q=&lang="},
		{"https://h/search?x=1", []string{"q"}, "https://h/search?x=1&q="},
		// Already in the URL, blank, or repeated: not added again.
		{"https://h/search?q=1", []string{"q", "", " ", "p", "p"}, "https://h/search?q=1&p="},
		{"https://h/a#frag", []string{"n"}, "https://h/a?n="},
		{"https://h/a", nil, "https://h/a"},
		{"https://h/a", []string{"user[name]", "a b", "x&y"}, "https://h/a?user%5Bname%5D=&a+b=&x%26y="},
		{"https://h/a?user%5Bname%5D=1", []string{"user[name]"}, "https://h/a?user%5Bname%5D=1"},
		{"http://[::1", []string{"q"}, ""},
	} {
		if got := WithParamNames(tc.target, tc.names); got != tc.want {
			t.Errorf("WithParamNames(%q, %q) = %q, want %q", tc.target, tc.names, got, tc.want)
		}
	}

	var many []string
	for i := 0; i < 200; i++ {
		many = append(many, "k"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	got := WithParamNames("https://h/a", many)
	if n := len(strings.Split(got, "&")); n != maxParamNames {
		t.Errorf("%d parameter names kept, want the cap of %d", n, maxParamNames)
	}
}
