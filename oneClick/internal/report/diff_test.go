package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	root := t.TempDir()
	prev, cur := filepath.Join(root, "prev"), filepath.Join(root, "cur")

	// Changed in both directions; blank lines, CRLF and duplicates ignored.
	writeLines(t, filepath.Join(prev, "subdomains.txt"), "a.example.com", "b.example.com", "", "old.example.com")
	writeLines(t, filepath.Join(cur, "subdomains.txt"), "b.example.com", "zeta.example.com\r", "a.example.com", "new.example.com", "new.example.com", "  ")
	// resolved.txt: only the host column counts.
	writeLines(t, filepath.Join(prev, "resolved.txt"), "a.example.com  203.0.113.1", "b.example.com  203.0.113.2  [CNAME x.example.net]")
	writeLines(t, filepath.Join(cur, "resolved.txt"), "a.example.com  198.51.100.9,198.51.100.10", "b.example.com  203.0.113.2", "c.example.com  203.0.113.3")
	// Unchanged (even reordered): left out.
	writeLines(t, filepath.Join(prev, "live_hosts.txt"), "https://a.example.com", "https://b.example.com")
	writeLines(t, filepath.Join(cur, "live_hosts.txt"), "https://b.example.com", "https://a.example.com")
	// Missing from the previous run: everything added.
	writeLines(t, filepath.Join(cur, "urls.txt"), "https://a.example.com/2", "https://a.example.com/1")
	// Missing from the current run: ignored.
	writeLines(t, filepath.Join(prev, "ports.txt"), "a.example.com:8080")
	// Only removals.
	writeLines(t, filepath.Join(prev, "403.txt"), "https://a.example.com/admin")
	writeLines(t, filepath.Join(cur, "403.txt"))
	// Present but empty on both sides, and new but empty: no change.
	writeLines(t, filepath.Join(prev, "takeovers.txt"))
	writeLines(t, filepath.Join(cur, "takeovers.txt"))
	writeLines(t, filepath.Join(cur, "admin.txt"))
	// Not one of the compared files.
	writeLines(t, filepath.Join(prev, "notes.txt"), "x")
	writeLines(t, filepath.Join(cur, "notes.txt"), "y")
	// secrets.json: compared on pattern + " " + value; the URL list is not.
	writeFileT(t, filepath.Join(prev, "secrets.json"), `[
		{"pattern": "AWS key", "value": "AKIAOLD", "urls": ["https://a.example.com/app.js"]},
		{"pattern": "Token", "value": "same", "urls": ["https://a.example.com/app.js"]}
	]`)
	writeFileT(t, filepath.Join(cur, "secrets.json"), `[
		{"pattern": "Token", "value": "same", "urls": ["https://a.example.com/other.js", "https://a.example.com/app.js"]},
		{"pattern": "AWS key", "value": "AKIANEW", "urls": []},
		{"pattern": "Private key", "value": "-----BEGIN\nKEY-----", "urls": []}
	]`)

	d, err := Compare(prev, cur)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	want := &Diff{
		Previous: prev,
		Files: []FileDiff{
			{File: "subdomains.txt", Added: []string{"new.example.com", "zeta.example.com"}, Removed: []string{"old.example.com"}},
			{File: "resolved.txt", Added: []string{"c.example.com"}},
			{File: "403.txt", Removed: []string{"https://a.example.com/admin"}},
			{File: "urls.txt", Added: []string{"https://a.example.com/1", "https://a.example.com/2"}},
			{File: "secrets.json", Added: []string{"AWS key AKIANEW", `Private key -----BEGIN\nKEY-----`}, Removed: []string{"AWS key AKIAOLD"}},
		},
	}
	if !reflect.DeepEqual(d, want) {
		got, _ := json.MarshalIndent(d, "", "  ")
		exp, _ := json.MarshalIndent(want, "", "  ")
		t.Errorf("Compare:\n got %s\nwant %s", got, exp)
	}
	if d.Empty() {
		t.Error("Empty() = true for a diff with changes")
	}

	// Same run against itself: nothing.
	same, err := Compare(cur, cur)
	if err != nil || !same.Empty() || len(same.Files) != 0 {
		t.Errorf("Compare(cur, cur) = %+v, %v; want an empty diff", same, err)
	}
}

func TestCompareEveryListedFile(t *testing.T) {
	root := t.TempDir()
	prev, cur := filepath.Join(root, "prev"), filepath.Join(root, "cur")
	names := []string{"subdomains.txt", "resolved.txt", "live_hosts.txt", "ports.txt", "takeovers.txt", "403.txt", "vhost_subdomains.txt", "origin_ips.txt", "urls.txt", "js_urls.txt", "js_endpoints.txt", "api_endpoints.txt", "cloud_buckets.txt", "sensitive_files.txt", "params.txt", "admin.txt", "dev.txt", "api.txt"}
	for _, name := range names {
		writeLines(t, filepath.Join(prev, name), "kept", "removed-from-"+name)
		writeLines(t, filepath.Join(cur, name), "kept", "added-to-"+name)
	}
	writeFileT(t, filepath.Join(prev, "secrets.json"), `[]`)
	writeFileT(t, filepath.Join(cur, "secrets.json"), `[{"pattern":"p","value":"v","urls":[]}]`)
	d, err := Compare(prev, cur)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range d.Files {
		got = append(got, f.File)
		if f.File == "secrets.json" {
			continue
		}
		if !reflect.DeepEqual(f.Added, []string{"added-to-" + f.File}) || !reflect.DeepEqual(f.Removed, []string{"removed-from-" + f.File}) {
			t.Errorf("%s: +%v -%v", f.File, f.Added, f.Removed)
		}
	}
	if want := append(names, "secrets.json"); !reflect.DeepEqual(got, want) {
		t.Errorf("files compared:\n got %v\nwant %v", got, want)
	}
}

func TestCompareErrors(t *testing.T) {
	root := t.TempDir()
	prev, cur := filepath.Join(root, "prev"), filepath.Join(root, "cur")
	writeLines(t, filepath.Join(prev, "subdomains.txt"), "a.example.com")
	writeLines(t, filepath.Join(cur, "subdomains.txt"), "a.example.com", "b.example.com")

	if d, err := Compare(filepath.Join(root, "missing"), cur); err == nil || d != nil {
		t.Errorf("Compare with a missing previous directory = %v, %v; want nil and an error", d, err)
	}
	if d, err := Compare(prev, filepath.Join(cur, "subdomains.txt")); err == nil || d != nil {
		t.Errorf("Compare with a file as current directory = %v, %v; want nil and an error", d, err)
	}

	// A broken secrets.json is reported, and the other files still compared.
	writeFileT(t, filepath.Join(prev, "secrets.json"), `[]`)
	writeFileT(t, filepath.Join(cur, "secrets.json"), `[{"pattern": "truncat`)
	d, err := Compare(prev, cur)
	if err == nil || !strings.Contains(err.Error(), "secrets.json") {
		t.Errorf("Compare with a broken secrets.json: err = %v, want one naming the file", err)
	}
	want := []FileDiff{{File: "subdomains.txt", Added: []string{"b.example.com"}}}
	if d == nil || !reflect.DeepEqual(d.Files, want) {
		t.Errorf("Compare with a broken secrets.json: diff = %+v, want %+v", d, want)
	}

	// An empty secrets.json (a placeholder) is an empty list, not an error.
	writeFileT(t, filepath.Join(cur, "secrets.json"), "\n")
	if _, err := Compare(prev, cur); err != nil {
		t.Errorf("Compare with an empty secrets.json: %v", err)
	}
}

func TestCompareLongLines(t *testing.T) {
	root := t.TempDir()
	prev, cur := filepath.Join(root, "prev"), filepath.Join(root, "cur")
	long := "https://example.com/?q=" + strings.Repeat("x", 300_000)
	writeLines(t, filepath.Join(prev, "urls.txt"), "https://example.com/")
	// No trailing newline on the last line.
	writeFileT(t, filepath.Join(cur, "urls.txt"), "https://example.com/\n"+long)
	d, err := Compare(prev, cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Files) != 1 || !reflect.DeepEqual(d.Files[0].Added, []string{long}) || d.Files[0].Removed != nil {
		t.Errorf("a 300 kB line was not compared as one line: %d files", len(d.Files))
	}
}

func TestDiffTextAndSummary(t *testing.T) {
	d := &Diff{
		Previous: "runs/1",
		Files: []FileDiff{
			{File: "subdomains.txt", Added: []string{"a", "b", "c", "d", "e"}, Removed: []string{"x", "y", "z"}},
			{File: "unchanged.txt"},
			{File: "urls.txt", Added: []string{"u1", "u2"}},
			{File: "403.txt", Removed: []string{"r1"}},
		},
	}
	if got, want := d.Summary(), "subdomains.txt: +5 -3\nurls.txt: +2 -0\n403.txt: +0 -1"; got != want {
		t.Errorf("Summary() =\n%s\nwant\n%s", got, want)
	}

	wantCapped := strings.Join([]string{
		"subdomains.txt: +5 -3",
		"+ a",
		"+ b",
		"... and 3 more",
		"- x",
		"- y",
		"... and 1 more",
		"",
		"urls.txt: +2 -0",
		"+ u1",
		"+ u2",
		"",
		"403.txt: +0 -1",
		"- r1",
	}, "\n")
	if got := d.Text(2); got != wantCapped {
		t.Errorf("Text(2) =\n%s\n\nwant\n%s", got, wantCapped)
	}

	for _, limit := range []int{0, -1, 5, 100} {
		full := d.Text(limit)
		if strings.Contains(full, "more") {
			t.Errorf("Text(%d) is capped:\n%s", limit, full)
		}
		for _, line := range []string{"+ a", "+ e", "- z", "+ u2", "- r1"} {
			if !strings.Contains(full, line+"\n") && !strings.HasSuffix(full, line) {
				t.Errorf("Text(%d) lacks %q", limit, line)
			}
		}
	}
	if got := d.Text(1); !strings.Contains(got, "+ a\n... and 4 more\n- x\n... and 2 more") {
		t.Errorf("Text(1) =\n%s", got)
	}

	// Empty and nil diffs.
	var none *Diff
	for name, e := range map[string]*Diff{"nil": none, "zero": {}, "no changes": {Files: []FileDiff{{File: "a.txt"}}}} {
		if !e.Empty() || e.Text(10) != "" || e.Summary() != "" {
			t.Errorf("%s diff: Empty()=%v Text=%q Summary=%q; want true and empty strings", name, e.Empty(), e.Text(10), e.Summary())
		}
	}
}

func TestWriteDiff(t *testing.T) {
	d := &Diff{
		Previous: "runs/2026-12-05",
		Files: []FileDiff{
			{File: "subdomains.txt", Added: manyLines("new-", 60), Removed: []string{"gone.example.com"}},
			{File: "urls.txt", Added: []string{"https://example.com/?a=1&b=2"}},
		},
	}
	dir := filepath.Join(t.TempDir(), "run")
	txtPath, jsonPath := filepath.Join(dir, "diff.txt"), filepath.Join(dir, "diff.json")
	if err := WriteDiff(txtPath, jsonPath, d); err != nil {
		t.Fatalf("WriteDiff: %v", err)
	}
	txt, _ := os.ReadFile(txtPath)
	if want := "Changes since the previous run (runs/2026-12-05)\n\n" + d.Text(0) + "\n"; string(txt) != want {
		t.Errorf("diff.txt =\n%s\nwant\n%s", txt, want)
	}
	// The file holds everything: no cap.
	if !strings.Contains(string(txt), "+ new-0059\n") || strings.Contains(string(txt), "more") {
		t.Errorf("diff.txt is truncated:\n%s", txt)
	}
	raw, _ := os.ReadFile(jsonPath)
	var back Diff
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("diff.json: %v", err)
	}
	if !reflect.DeepEqual(&back, d) {
		t.Errorf("diff.json round trip:\n got %+v\nwant %+v", back, d)
	}
	if !strings.Contains(string(raw), `"https://example.com/?a=1&b=2"`) || !strings.Contains(string(raw), `"previous": "runs/2026-12-05"`) {
		t.Errorf("diff.json:\n%s", raw)
	}

	// Nothing changed / no previous run.
	for name, e := range map[string]*Diff{"nil": nil, "empty": {Previous: "runs/1"}} {
		if err := WriteDiff(txtPath, jsonPath, e); err != nil {
			t.Fatalf("WriteDiff(%s): %v", name, err)
		}
		txt, _ := os.ReadFile(txtPath)
		if !strings.HasPrefix(string(txt), "No changes since the previous run") || strings.Count(string(txt), "\n") != 1 {
			t.Errorf("diff.txt for a %s diff = %q", name, txt)
		}
		raw, _ := os.ReadFile(jsonPath)
		var back struct {
			Files *[]FileDiff `json:"files"`
		}
		if err := json.Unmarshal(raw, &back); err != nil || back.Files == nil || len(*back.Files) != 0 {
			t.Errorf("diff.json for a %s diff = %s; want \"files\": []", name, raw)
		}
	}

	// An empty path skips that output.
	only := filepath.Join(dir, "only.txt")
	if err := WriteDiff(only, "", d); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Errorf("%d files in the directory, want diff.txt, diff.json and only.txt", len(entries))
	}
}

func writeFileT(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
