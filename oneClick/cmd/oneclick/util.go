package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

var (
	bold, dim, green, yellow, red, cyan, reset string
)

func init() {
	if os.Getenv("NO_COLOR") == "" {
		bold, dim = "\x1b[1m", "\x1b[2m"
		green, yellow, red, cyan = "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[36m"
		reset = "\x1b[0m"
	}
}

func logf(format string, a ...any) {
	fmt.Printf("%s[%s]%s %s\n", dim, time.Now().Format("15:04:05"), reset, fmt.Sprintf(format, a...))
}
func step(format string, a ...any) {
	fmt.Printf("\n%s%s==> %s%s\n", bold, cyan, fmt.Sprintf(format, a...), reset)
}
func ok(format string, a ...any) {
	fmt.Printf("%s[ok]%s %s\n", green, reset, fmt.Sprintf(format, a...))
}
func warn(format string, a ...any) {
	fmt.Printf("%s[!]%s %s\n", yellow, reset, fmt.Sprintf(format, a...))
}
func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s[x]%s %s\n", red, reset, fmt.Sprintf(format, a...))
}

// subEnumExtras / urlEnumExtras describe the optional techniques enabled
// for a stage, for its banner.
func subEnumExtras(active, bruteforce, mutations, recursive bool) string {
	var parts []string
	if active {
		parts = append(parts, "zone transfer")
	}
	if recursive {
		parts = append(parts, "recursion into found subdomains")
	}
	if bruteforce {
		parts = append(parts, "DNS brute-force")
	}
	if mutations {
		parts = append(parts, "permutations")
	}
	if len(parts) == 0 {
		return ""
	}
	return " + " + strings.Join(parts, " + ")
}

func urlEnumExtras(active, fuzz bool) string {
	s := ""
	if active {
		s += ", crawling, headless browser"
	}
	if fuzz {
		s += ", path fuzzing"
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func gfSummary(counts map[string]int) string {
	var parts []string
	for _, c := range sortedKeys(gfPatterns) {
		parts = append(parts, fmt.Sprintf("%s=%d", c, counts[filepath.Join("gf", c+".txt")]))
	}
	return strings.Join(parts, " ")
}

// printToolStats prints a one-line-per-source digest of a sub-tool's stats
// report right after that stage, so empty/broken sources show up in the
// terminal while the run is still going, not only in the final report.
func printToolStats(path string) {
	f, err := readStatsFile(path)
	if err != nil {
		return
	}
	var good, bad []string
	for _, e := range f.Entries {
		switch e.Status {
		case statOK, statPartial:
			good = append(good, fmt.Sprintf("%s=%d", e.Source, e.Valid))
		case statEmpty:
			bad = append(bad, e.Source+"(0)")
		case statError:
			bad = append(bad, e.Source+"(failed)")
		}
	}
	if len(good) > 0 {
		logf("per source: %s", strings.Join(good, " "))
	}
	if len(bad) > 0 {
		warn("returned nothing / failed (retest): %s", strings.Join(bad, " "))
	}
}

// findRepoRoot locates the AutoHunting repo root by walking up from the
// current working directory (covers `go run ./oneClick/cmd/oneclick ...`
// invoked from anywhere inside the repo) and, failing that, from this
// source file's own location (covers `cd oneClick/cmd/oneclick && go run .`).
//
// Lookup order:
//  1. $AUTOHUNTING_HOME, if set (explicit override, e.g. after moving the clone)
//  2. the current directory and its parents
//  3. the executable's directory and its parents
//  4. the directory this source file was compiled from -- which is what
//     makes an installed binary (`go install ./oneClick/cmd/oneclick`, then
//     `oneclick ...` from any folder) find the clone it was built from.
func findRepoRoot() (string, error) {
	if home := strings.TrimSpace(os.Getenv("AUTOHUNTING_HOME")); home != "" {
		if root, ok := searchUpwardForRepoRoot(home); ok {
			return root, nil
		}
		return "", fmt.Errorf("AUTOHUNTING_HOME=%s is not an AutoHunting checkout (expected SubEnum, URLEnum, jsAnalyzer, vhosts and portScanner inside it)", home)
	}
	if wd, err := os.Getwd(); err == nil {
		if root, ok := searchUpwardForRepoRoot(wd); ok {
			return root, nil
		}
	}
	if execPath, err := os.Executable(); err == nil {
		if root, ok := searchUpwardForRepoRoot(filepath.Dir(execPath)); ok {
			return root, nil
		}
	}
	if _, file, _, ok := runtime.Caller(0); ok && filepath.IsAbs(file) {
		if root, ok := searchUpwardForRepoRoot(filepath.Dir(file)); ok {
			return root, nil
		}
	}
	return "", fmt.Errorf("could not locate the AutoHunting repo root (expected SubEnum, URLEnum, jsAnalyzer, vhosts and portScanner as siblings); set AUTOHUNTING_HOME to your AutoHunting clone")
}

// absPath makes a user-supplied path absolute relative to the current
// directory ("" stays "").
func absPath(p string) string {
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func searchUpwardForRepoRoot(start string) (string, bool) {
	dir := start
	for {
		if isRepoRoot(dir) {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func isRepoRoot(dir string) bool {
	for _, sub := range []string{"SubEnum", "URLEnum", "jsAnalyzer", "vhosts", "portScanner"} {
		info, err := os.Stat(filepath.Join(dir, sub))
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// hostnameRe accepts a bare hostname. Underscores are allowed: they are
// not valid in host names by the letter of the RFC but are common in real
// DNS (_dmarc, service names, sloppy internal naming) and resolve fine.
// Ports are not part of it: subdomains.txt holds names only, what listens
// where is in ports.txt and live_hosts.txt.
var hostnameRe = regexp.MustCompile(
	`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`,
)

var portSuffixRe = regexp.MustCompile(`^:[0-9]{1,5}$`)

// sanitizeHostLines keeps only lines that look like a valid hostname
// (dropping garbage a flaky/blocked source may have injected, such as
// error messages), dedupes, and sorts.
func sanitizeHostLines(lines []string) []string {
	return sanitizeHostLinesInScope(lines, nil)
}

// sanitizeHostLinesInScope is sanitizeHostLines plus a scope filter (see
// inScope; nil roots disables it). Lines are lowercased and stripped of a
// "*." wildcard prefix and trailing dot first, so "API.example.com",
// "api.example.com." and "*.api.example.com" all collapse into one entry
// instead of being kept as duplicates or dropped as invalid.
func sanitizeHostLinesInScope(lines []string, roots []string) []string {
	seen := make(map[string]struct{})
	var hosts []string
	for _, l := range lines {
		l = strings.ToLower(strings.TrimSpace(l))
		l = strings.TrimLeft(l, "*.")
		l = strings.TrimSuffix(l, ".")
		// A source that reports "host:port" still reports a host.
		if i := strings.LastIndexByte(l, ':'); i > 0 && portSuffixRe.MatchString(l[i:]) {
			l = l[:i]
		}
		if l == "" || !hostnameRe.MatchString(l) || !inScope(l, roots) {
			continue
		}
		if _, ok := seen[l]; ok {
			continue
		}
		seen[l] = struct{}{}
		hosts = append(hosts, l)
	}
	sort.Strings(hosts)
	return hosts
}

// mergeSanitizedHosts merges inputPath and subsPath, sanitizes the union
// (see sanitizeHostLines), and writes the result back to subsPath.
func mergeSanitizedHosts(inputPath, subsPath string) error {
	return mergeSanitizedHostsInScope(inputPath, subsPath, nil)
}

// mergeSanitizedHostsInScope is mergeSanitizedHosts that also drops every
// host outside roots (nil roots: no scope filtering).
func mergeSanitizedHostsInScope(inputPath, subsPath string, roots []string) error {
	touchFile(subsPath)
	inputLines, err := readLines(inputPath)
	if err != nil {
		return err
	}
	subLines, err := readLines(subsPath)
	if err != nil {
		return err
	}

	hosts := sanitizeHostLinesInScope(append(inputLines, subLines...), roots)
	return writeLines(subsPath, hosts)
}

var (
	jsIncludeRe = regexp.MustCompile(`(?i)\.(js|mjs|cjs)(\.map)?([?#].*)?$`)
	jsExcludeRe = regexp.MustCompile(`(?i)\.json\.js([?#]|$)`)
)

// filterJSURLs keeps the URLs of JavaScript files (.js, .mjs, .cjs) and of
// their source maps, drops .json.js false positives, dedupes and sorts.
// Source maps are kept on purpose: they hold the original sources, which is
// where comments, internal paths and forgotten keys are.
func filterJSURLs(urlsPath, jsPath string) error {
	lines, err := readLines(urlsPath)
	if err != nil {
		if os.IsNotExist(err) {
			lines = nil
		} else {
			return err
		}
	}

	seen := make(map[string]struct{})
	var jsURLs []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || !jsIncludeRe.MatchString(l) || jsExcludeRe.MatchString(l) {
			continue
		}
		if _, ok := seen[l]; ok {
			continue
		}
		seen[l] = struct{}{}
		jsURLs = append(jsURLs, l)
	}
	sort.Strings(jsURLs)
	return writeLines(jsPath, jsURLs)
}

// wordlistStatus reports the state of one independent fuzzing stage: off
// (not requested), on (a wordlist is ready to use), or unavailable (the
// user asked for it but no wordlist could be prepared -- see warnings
// printed during wordlist preparation).
func wordlistStatus(enabled bool, wordlist string) string {
	switch {
	case !enabled:
		return "off"
	case wordlist != "":
		return "on"
	default:
		return "requested, but unavailable (see warnings above)"
	}
}

// resolveTimeouts applies the "default to 300s under a deep/slow flag,
// unless the user set it explicitly" rule to both timeouts. timeout covers
// every stage except URL enumeration (subdomain enumeration, vhost
// discovery, the 403 check, port scanning, JS secret scanning) and is
// bumped by any of the deep/slow flags. urlTimeout covers URL enumeration
// alone (both its passive and active phases) and is bumped only by the
// flags that actually slow *that* stage down (-active, -fuzz-urls) --
// -fuzz-subs and -vhost don't touch URL enumeration's own workload, so
// they leave urlTimeout at its default.
func resolveTimeouts(timeout int, timeoutSet bool, urlTimeout int, urlTimeoutSet bool, active, fuzzSubs, fuzzUrls, vhost bool) (int, int) {
	if (active || fuzzSubs || fuzzUrls || vhost) && !timeoutSet {
		timeout = 300
	}
	if (active || fuzzUrls) && !urlTimeoutSet {
		urlTimeout = 300
	}
	return timeout, urlTimeout
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// liveLogsStatus describes the -live/-quiet-stages combination: off (the
// default, nothing streams), on (full raw stage output streams), or on
// but quieted (stage banners/summaries only, raw per-item stage output
// suppressed from the terminal -- though always still written in full to
// the log file).
func liveLogsStatus(live, quietStages bool) string {
	switch {
	case !live:
		return "off"
	case quietStages:
		return "on (stage banners/summaries only, see quiet-stages)"
	default:
		return "on"
	}
}

func sanitizeName(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}

// forEachLine calls fn with every line of path, without its line ending.
// Lines of any length are read whole: one absurdly long line (a URL with a
// megabyte of query string, say) must never stop a file of millions of
// lines from being read.
func forEachLine(path string, fn func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 256<<10)
	for {
		line, err := r.ReadString('\n')
		if line != "" {
			line = strings.TrimSuffix(line, "\n")
			fn(strings.TrimSuffix(line, "\r"))
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readLines(path string) ([]string, error) {
	var lines []string
	err := forEachLine(path, func(l string) { lines = append(lines, l) })
	return lines, err
}

// writeLines replaces path with lines, atomically (see writeAtomic).
func writeLines(path string, lines []string) error {
	return writeAtomic(path, func(w io.Writer) error {
		for _, l := range lines {
			if _, err := io.WriteString(w, l+"\n"); err != nil {
				return err
			}
		}
		return nil
	})
}

// countNonEmptyLines counts the lines of path that are not blank (0 when
// the file does not exist). The file is streamed, not loaded.
func countNonEmptyLines(path string) int {
	count := 0
	_ = forEachLine(path, func(l string) {
		if strings.TrimSpace(l) != "" {
			count++
		}
	})
	return count
}

// mergeLinesInto adds to dst every non-empty line of src it doesn't
// already contain, keeping dst sorted, and returns how many were added.
//
// dst can be very large (urls.txt holds millions of URLs) and is merged
// into many times, mostly with a few lines or none: it is streamed, never
// loaded, and only rewritten when something is new. Only src's lines are
// held in memory. A dst that is not sorted (edited by hand, say) is merged
// in memory instead.
func mergeLinesInto(src, dst string) (int, error) {
	add, err := readLines(src)
	if err != nil {
		return 0, err
	}
	seen := make(map[string]struct{}, len(add))
	var fresh []string
	for _, l := range add {
		if l = strings.TrimSpace(l); l != "" {
			if _, dup := seen[l]; !dup {
				seen[l] = struct{}{}
				fresh = append(fresh, l)
			}
		}
	}
	seen, add = nil, nil
	if len(fresh) == 0 {
		return 0, nil
	}
	sort.Strings(fresh)

	missing, sorted, err := missingFromSorted(dst, fresh)
	if err != nil {
		return 0, err
	}
	if !sorted {
		return mergeLinesInMemory(fresh, dst)
	}
	if len(missing) == 0 {
		return 0, nil
	}
	err = writeAtomic(dst, func(w io.Writer) error {
		var werr error
		write := func(l string) {
			if werr == nil {
				_, werr = io.WriteString(w, l+"\n")
			}
		}
		i, last := 0, ""
		ferr := forEachLine(dst, func(l string) {
			if l = strings.TrimSpace(l); l == "" || l == last {
				return
			}
			for i < len(missing) && missing[i] < l {
				write(missing[i])
				i++
			}
			write(l)
			last = l
		})
		if ferr != nil && !os.IsNotExist(ferr) {
			return ferr
		}
		for ; i < len(missing); i++ {
			write(missing[i])
		}
		return werr
	})
	if err != nil {
		return 0, err
	}
	return len(missing), nil
}

// missingFromSorted returns the lines of fresh (sorted, unique) that the
// sorted file dst lacks, in one pass over dst. sorted is false when dst
// turns out not to be sorted; a missing dst lacks everything.
func missingFromSorted(dst string, fresh []string) (missing []string, sorted bool, err error) {
	i, prev := 0, ""
	sorted = true
	err = forEachLine(dst, func(l string) {
		if !sorted {
			return
		}
		if l = strings.TrimSpace(l); l == "" {
			return
		}
		if l < prev {
			sorted = false
			return
		}
		prev = l
		for i < len(fresh) && fresh[i] < l {
			missing = append(missing, fresh[i])
			i++
		}
		if i < len(fresh) && fresh[i] == l {
			i++
		}
	})
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, false, err
		}
		return fresh, true, nil
	}
	if !sorted {
		return nil, false, nil
	}
	return append(missing, fresh[i:]...), true, nil
}

// mergeLinesInMemory is mergeLinesInto for a dst that is not sorted.
func mergeLinesInMemory(fresh []string, dst string) (int, error) {
	have, err := readLines(dst)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	set := make(map[string]struct{}, len(have)+len(fresh))
	var out []string
	for _, l := range have {
		if l = strings.TrimSpace(l); l != "" {
			if _, ok := set[l]; !ok {
				set[l] = struct{}{}
				out = append(out, l)
			}
		}
	}
	added := 0
	for _, l := range fresh {
		if _, ok := set[l]; !ok {
			set[l] = struct{}{}
			out = append(out, l)
			added++
		}
	}
	sort.Strings(out)
	if err := writeLines(dst, out); err != nil {
		return 0, err
	}
	return added, nil
}

func touchFile(path string) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		f, err := os.Create(path)
		if err == nil {
			f.Close()
		}
	}
}
