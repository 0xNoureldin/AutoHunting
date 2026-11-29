package utils

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadInputFromFileDropsTrailingEmptyLine is a regression test for a
// false-positive/empty-domain bug: a domain-list file written with a
// trailing newline (the normal case for any text editor or this
// codebase's own writeLines-style helpers) produced a spurious empty
// string as the final entry, since strings.Split("a\n", "\n") returns
// ["a", ""]. loadQueries in the SubEnum runner uses this result directly
// with no filtering of its own, so that empty entry got enumerated as a
// real query: passive sources failed on it, and DNS brute-force turned
// every wordlist word into "word." (word + "." + "") -- a bare
// root-zone query that spuriously "resolves" against ccTLDs known for
// wildcarding everything (.cm, .tk, .bd, ...), producing hundreds of
// fake "subdomains" that were really just wordlist entries.
func TestReadInputFromFileDropsTrailingEmptyLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(path, []byte("tuwaiq.edu.sa\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ReadInputFromFile(path)
	if err != nil {
		t.Fatalf("ReadInputFromFile: %v", err)
	}
	want := []string{"tuwaiq.edu.sa"}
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
	path := filepath.Join(dir, "domains.txt")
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

func TestReadInputFromFileMissingFile(t *testing.T) {
	if _, err := ReadInputFromFile("/does/not/exist"); err == nil {
		t.Error("expected an error reading a missing file")
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"API.Example.com":                "api.example.com",
		"*.dev.example.com":              "dev.example.com",
		"https://shop.example.com/a?b=c": "shop.example.com",
		"mail.example.com:8443":          "mail.example.com",
		".cdn.example.com.":              "cdn.example.com",
		"user@ftp.example.com":           "ftp.example.com",
		"":                               "",
		"not a host":                     "",
		"error: rate limited":            "",
		"*":                              "",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInScope(t *testing.T) {
	cases := []struct {
		host, root string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"notexample.com", "example.com", false},
		{"example.com.evil.net", "example.com", false},
		{"api.example.com", "Example.com.", true},
		{"", "example.com", false},
	}
	for _, c := range cases {
		if got := InScope(c.host, c.root); got != c.want {
			t.Errorf("InScope(%q, %q) = %v, want %v", c.host, c.root, got, c.want)
		}
	}
}

func TestSubdomainExtractorFindsMatches(t *testing.T) {
	ex, err := NewSubdomainExtractor("example.com")
	if err != nil {
		t.Fatal(err)
	}
	text := `<td><a href="https://api.example.com/x">api.example.com</a></td> *.dev.example.com, mail.example.com. other.net`
	got := ex.Extract(text)
	want := map[string]bool{"api.example.com": true, "dev.example.com": true, "mail.example.com": true}
	if len(got) != len(want) {
		t.Fatalf("Extract = %v, want keys of %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected extraction %q (all: %v)", g, got)
		}
	}
}
