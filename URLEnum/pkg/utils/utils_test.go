package utils

import (
	"os"
	"path/filepath"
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
		{"http://a.example.com/x", "https://a.example.com/x"},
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
