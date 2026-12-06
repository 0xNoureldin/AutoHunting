package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// diffFiles are the line lists Compare looks at, in pipeline order (the
// order they appear in Diff.Files).
var diffFiles = []string{
	"subdomains.txt",
	"resolved.txt",
	"live_hosts.txt",
	"ports.txt",
	"takeovers.txt",
	"403.txt",
	"vhost_subdomains.txt",
	"origin_ips.txt",
	"urls.txt",
	"js_urls.txt",
	"js_endpoints.txt",
	"api_endpoints.txt",
	"cloud_buckets.txt",
	"sensitive_files.txt",
	"params.txt",
	"admin.txt",
	"dev.txt",
	"api.txt",
}

const (
	// resolvedFile is compared on its host column only: its other columns
	// (IPs, CNAME) change between runs without the host being new.
	resolvedFile = "resolved.txt"
	// secretsFile is a JSON array of {pattern, value, urls}, compared on
	// pattern + " " + value.
	secretsFile = "secrets.json"
)

// FileDiff is what changed in one file between two runs.
type FileDiff struct {
	File    string   `json:"file"`
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// Diff is the difference between a run and the one before it.
type Diff struct {
	Previous string     `json:"previous"` // previous run directory
	Files    []FileDiff `json:"files"`
}

// Compare returns what changed from the run in prevDir to the run in curDir.
//
// Each known list is compared as a set of lines (blank lines and
// surrounding whitespace ignored). A file missing from prevDir counts as
// "everything added" when curDir has it; a file missing from curDir is
// ignored. Files without changes are left out; Added and Removed are
// sorted and Files follow the pipeline order.
//
// It fails when one of the directories cannot be read. A problem with a
// single file (unreadable, secrets.json that is not valid JSON) skips that
// file: the diff of the others is still returned, together with the error.
func Compare(prevDir, curDir string) (*Diff, error) {
	for _, dir := range []string{prevDir, curDir} {
		fi, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("report: compare: %w", err)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("report: compare: %s is not a directory", dir)
		}
	}
	d := &Diff{Previous: prevDir, Files: []FileDiff{}}
	var errs []error
	compare := func(name string, read func(string) (map[string]struct{}, bool, error)) {
		cur, ok, err := read(filepath.Join(curDir, name))
		if err != nil {
			errs = append(errs, fmt.Errorf("report: compare: %w", err))
			return
		}
		if !ok {
			return
		}
		prev, _, err := read(filepath.Join(prevDir, name))
		if err != nil {
			errs = append(errs, fmt.Errorf("report: compare: %w", err))
			return
		}
		fd := FileDiff{File: name, Added: missingFrom(cur, prev), Removed: missingFrom(prev, cur)}
		if len(fd.Added) > 0 || len(fd.Removed) > 0 {
			d.Files = append(d.Files, fd)
		}
	}
	for _, name := range diffFiles {
		read := readLineSet
		if name == resolvedFile {
			read = readFirstColumnSet
		}
		compare(name, read)
	}
	compare(secretsFile, readSecretSet)
	return d, errors.Join(errs...)
}

// missingFrom returns the sorted members of a that are not in b.
func missingFrom(a, b map[string]struct{}) []string {
	var out []string
	for k := range a {
		if _, ok := b[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func readLineSet(path string) (map[string]struct{}, bool, error) {
	return readSet(path, func(line string) string { return line })
}

func readFirstColumnSet(path string) (map[string]struct{}, bool, error) {
	return readSet(path, func(line string) string {
		if f := strings.Fields(line); len(f) > 0 {
			return f[0]
		}
		return ""
	})
}

// readSet reads the non-blank lines of path through key into a set. The
// bool is false when the file does not exist.
func readSet(path string, key func(string) string) (map[string]struct{}, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	set := map[string]struct{}{}
	// A Reader, not a Scanner: URL lists hold lines longer than any fixed
	// token limit.
	r := bufio.NewReaderSize(f, 1<<16)
	for {
		line, err := r.ReadString('\n')
		if k := key(strings.TrimSpace(line)); k != "" {
			set[k] = struct{}{}
		}
		if err == io.EOF {
			return set, true, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
	}
}

var secretKeyEscaper = strings.NewReplacer("\r", `\r`, "\n", `\n`)

func readSecretSet(path string) (map[string]struct{}, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	set := map[string]struct{}{}
	if len(bytes.TrimSpace(data)) == 0 {
		return set, true, nil
	}
	var secrets []struct {
		Pattern string `json:"pattern"`
		Value   string `json:"value"`
	}
	if err := json.Unmarshal(data, &secrets); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	for _, s := range secrets {
		// Keep the key on one line so the text diff stays line-based.
		set[secretKeyEscaper.Replace(s.Pattern+" "+s.Value)] = struct{}{}
	}
	return set, true, nil
}

// Empty reports whether nothing changed. A nil Diff is empty.
func (d *Diff) Empty() bool {
	if d == nil {
		return true
	}
	for _, f := range d.Files {
		if len(f.Added) > 0 || len(f.Removed) > 0 {
			return false
		}
	}
	return true
}

// Summary returns one line per file with changes, "subdomains.txt: +12 -3",
// without a trailing newline ("" when nothing changed). It holds counts
// only, so it is safe to send where the full diff is not.
func (d *Diff) Summary() string {
	if d == nil {
		return ""
	}
	var lines []string
	for _, f := range d.Files {
		if len(f.Added) > 0 || len(f.Removed) > 0 {
			lines = append(lines, summaryLine(f))
		}
	}
	return strings.Join(lines, "\n")
}

func summaryLine(f FileDiff) string {
	return fmt.Sprintf("%s: +%d -%d", f.File, len(f.Added), len(f.Removed))
}

// Text returns the diff for people: per file its summary line, then the
// added lines as "+ line" and the removed ones as "- line". At most
// maxPerFile added and maxPerFile removed lines are listed per file, each
// list followed by "... and N more" when it was cut; maxPerFile <= 0 lists
// everything. Files are separated by a blank line; there is no trailing
// newline ("" when nothing changed).
//
// Note that the secrets.json entries carry the secret values.
func (d *Diff) Text(maxPerFile int) string {
	if d == nil {
		return ""
	}
	var b strings.Builder
	for _, f := range d.Files {
		if len(f.Added) == 0 && len(f.Removed) == 0 {
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(summaryLine(f))
		writeCapped(&b, "+ ", f.Added, maxPerFile)
		writeCapped(&b, "- ", f.Removed, maxPerFile)
	}
	return b.String()
}

func writeCapped(b *strings.Builder, prefix string, lines []string, limit int) {
	shown := lines
	if limit > 0 && len(lines) > limit {
		shown = lines[:limit]
	}
	for _, l := range shown {
		b.WriteString("\n")
		b.WriteString(prefix)
		b.WriteString(l)
	}
	if rest := len(lines) - len(shown); rest > 0 {
		fmt.Fprintf(b, "\n... and %d more", rest)
	}
}

// WriteDiff writes the complete diff as text to txtPath and as JSON to
// jsonPath. An empty path skips that output; a nil Diff is written as "no
// changes".
func WriteDiff(txtPath, jsonPath string, d *Diff) error {
	if d == nil {
		d = &Diff{}
	}
	if txtPath != "" {
		var b strings.Builder
		if d.Empty() {
			b.WriteString("No changes since the previous run")
		} else {
			b.WriteString("Changes since the previous run")
		}
		if d.Previous != "" {
			b.WriteString(" (" + d.Previous + ")")
		}
		b.WriteString("\n")
		if !d.Empty() {
			b.WriteString("\n" + d.Text(0) + "\n")
		}
		if err := writeFile(txtPath, []byte(b.String())); err != nil {
			return fmt.Errorf("report: diff: %w", err)
		}
	}
	if jsonPath != "" {
		out := *d
		if out.Files == nil {
			out.Files = []FileDiff{}
		}
		var buf bytes.Buffer
		enc := newJSONEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return fmt.Errorf("report: diff: %w", err)
		}
		if err := writeFile(jsonPath, buf.Bytes()); err != nil {
			return fmt.Errorf("report: diff: %w", err)
		}
	}
	return nil
}
