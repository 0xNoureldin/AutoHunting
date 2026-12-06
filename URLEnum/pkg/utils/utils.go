package utils

import (
	"bufio"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// ReadInputFromFile reads one entry per line, trimming whitespace and
// dropping blank lines and "#"-prefixed comments. A trailing newline --
// the normal case for any file written by a text editor or by this
// codebase's own writeLines-style helpers -- would otherwise produce a
// spurious empty final entry (strings.Split on "a\n" returns ["a", ""]),
// which callers that don't do their own filtering would silently
// enumerate as a real query/seed.
func ReadInputFromFile(file string) ([]string, error) {
	fileData, err := os.ReadFile(file)
	if err != nil {
		return []string{}, err
	}

	lines := strings.Split(string(fileData), "\n")
	cleaned := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		cleaned = append(cleaned, l)
	}
	return cleaned, nil
}

// WriteOutputToFile writes one entry per line. The write is atomic (see
// WriteLinesAtomic), so a reader -- or an interrupted run -- never sees a
// half-written file.
func WriteOutputToFile(file string, data []string) error {
	return WriteLinesAtomic(file, data)
}

// WriteLinesAtomic writes lines to a temporary file next to file and renames
// it into place, so file always holds either the previous complete content
// or the new one. The runner rewrites its output after every phase; a plain
// truncate-and-write would leave an empty or partial file if the process is
// killed mid-write.
//
// A target that exists but is not a regular file (/dev/stdout, a FIFO, a
// symlink) is written in place instead: renaming over it would replace the
// device or the link itself.
func WriteLinesAtomic(file string, lines []string) error {
	if fi, err := os.Lstat(file); err == nil && !fi.Mode().IsRegular() {
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if err := writeLines(f, lines); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}

	tmp, err := os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := writeLines(tmp, lines); err != nil {
		return fail(err)
	}
	// CreateTemp makes the file 0600; the output used to be created with
	// os.Create (0666 before umask), so keep it readable by other tools.
	if err := tmp.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, file); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func writeLines(f *os.File, lines []string) error {
	w := bufio.NewWriterSize(f, 256*1024)
	for _, line := range lines {
		if _, err := w.WriteString(line); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return w.Flush()
}

func ExtractDomainsFromString(input string) []string {
	return strings.Split(input, ",")
}

// RegexSubdomainExtractor extracts subdomains from text using regex
type RegexSubdomainExtractor struct {
	extractor *regexp.Regexp
}

// NewSubdomainExtractor creates a new subdomain extractor for a specific domain
func NewSubdomainExtractor(domain string) (*RegexSubdomainExtractor, error) {
	// Escape special regex characters in the domain
	escapedDomain := regexp.QuoteMeta(domain)
	// Pattern: [alphanumeric, asterisk, underscore, dot, hyphen]+.domain
	// This matches subdomains like: api.example.com, sub.example.com, etc.
	pattern := `(?i)[a-zA-Z0-9\*_.-]+\.` + escapedDomain
	extractor, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return &RegexSubdomainExtractor{extractor: extractor}, nil
}

// Extract finds all subdomains matching the domain pattern in the given text.
//
// The extractor pattern has no capture group, so the match itself lives in
// element 0 of each FindAllString result. (This used to call
// FindAllStringSubmatch and only accept len(match) > 1 -- which can never be
// true without a capture group -- so every source built on this extractor
// silently returned zero results.)
func (r *RegexSubdomainExtractor) Extract(text string) []string {
	var results []string
	seen := make(map[string]bool)

	for _, match := range r.extractor.FindAllString(text, -1) {
		subdomain := strings.ToLower(strings.TrimSpace(match))

		// Clean up common HTML entities
		subdomain = strings.ReplaceAll(subdomain, "&#39;", "'")
		subdomain = strings.ReplaceAll(subdomain, "&quot;", "\"")
		subdomain = strings.ReplaceAll(subdomain, "&amp;", "&")

		// Remove HTML tags
		subdomain = htmlTagRe.ReplaceAllString(subdomain, "")

		// Trim punctuation and whitespace, then any wildcard/leading-dot prefix
		subdomain = strings.Trim(subdomain, ".,;:!?\"'()[]{}<> \t\n\r")
		subdomain = strings.TrimLeft(subdomain, "*.")

		// Validate and deduplicate
		if isValidSubdomain(subdomain) && !seen[subdomain] {
			seen[subdomain] = true
			results = append(results, subdomain)
		}
	}

	return results
}

var (
	htmlTagRe = regexp.MustCompile(`<[^>]+>`)
	labelRe   = regexp.MustCompile(`^[a-zA-Z0-9\*_]([a-zA-Z0-9\*_\-]*[a-zA-Z0-9\*_])?$`)
)

// isValidSubdomain validates that a string is a proper subdomain format
func isValidSubdomain(domain string) bool {
	if domain == "" {
		return false
	}
	// Must contain at least one dot
	if !strings.Contains(domain, ".") {
		return false
	}
	// Must not start or end with dot or hyphen
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}
	if strings.HasPrefix(domain, "-") || strings.HasSuffix(domain, "-") {
		return false
	}
	// Check each label (part between dots)
	parts := strings.Split(domain, ".")
	for _, part := range parts {
		if len(part) == 0 || len(part) > 63 {
			return false
		}
		// Each part must be alphanumeric, asterisk, underscore, or hyphen, but not start/end with hyphen
		if !labelRe.MatchString(part) {
			return false
		}
	}
	return true
}

// =========================
// 2) Informational URL filter
// =========================

// noiseExtensions are static assets that carry no recon value on their own:
// images, fonts, stylesheets and media. This is a deny-list on purpose. The
// previous allow-list (only .php/.js/.json/... and extensionless routes)
// silently threw away exactly the files a recon pass exists to find --
// backups (.bak, .old, .zip, .tar.gz, .sql), configs (.env, .config, .ini,
// .conf, .properties), logs, source maps (.js.map), documents, and any
// server-side extension it didn't happen to list (.cgi, .pl, .cfm, .jsf...).
var noiseExtensions = map[string]struct{}{
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".bmp": {}, ".ico": {},
	".svg": {}, ".webp": {}, ".avif": {}, ".tif": {}, ".tiff": {}, ".heic": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".otf": {}, ".eot": {},
	".css": {}, ".scss": {}, ".less": {},
	".mp3": {}, ".mp4": {}, ".m4a": {}, ".m4v": {}, ".avi": {}, ".mov": {},
	".wmv": {}, ".flv": {}, ".webm": {}, ".wav": {}, ".ogg": {}, ".flac": {},
}

// IsInformationalURL reports whether raw is a well-formed http(s) URL that
// isn't a static image/font/stylesheet/media asset.
func IsInformationalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return false
	}

	ext := strings.ToLower(path.Ext(u.Path))
	_, noise := noiseExtensions[ext]
	return !noise
}

// DedupKey identifies URLs that are the "same endpoint" for recon purposes:
// same host, same path shape, and the same SET of query parameter names.
//
//   - Parameter values and order are ignored, so /item?id=1 and /item?id=2
//     collapse to one entry, while /item?id=1 and /item?id=1&debug=true stay
//     separate (the second exposes an extra input worth testing).
//   - The scheme is ignored and so are the default ports (:80, :443): the
//     http and https copies of a URL are one endpoint, not two. (URLSet keeps
//     the https one as the representative.)
//   - ID-like path segments -- purely numeric, a UUID, or a hex string of 16+
//     characters -- are collapsed to "{id}", so /item/123 and /item/456 (or
//     ten thousand of them from an archive) count once.
func DedupKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}

	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p != "/" {
		segs := strings.Split(p, "/")
		for i, seg := range segs {
			if isIDSegment(seg) {
				segs[i] = "{id}"
			}
		}
		p = strings.Join(segs, "/")
	}

	key := stripDefaultPort(strings.ToLower(u.Host), "") + p
	// Only http and https are interchangeable; anything else keeps its scheme.
	if sc := strings.ToLower(u.Scheme); sc != "" && sc != "http" && sc != "https" {
		key = sc + "://" + key
	}
	if u.RawQuery != "" {
		names := make([]string, 0, 4)
		seen := make(map[string]struct{})
		for _, pair := range strings.Split(u.RawQuery, "&") {
			name := pair
			if i := strings.Index(pair, "="); i >= 0 {
				name = pair[:i]
			}
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
		sort.Strings(names)
		if len(names) > 0 {
			key += "?" + strings.Join(names, "&")
		}
	}
	return key
}

var uuidSegmentRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// isIDSegment reports whether a path segment is an identifier rather than a
// name: all digits, a UUID, or 16+ hex characters (object IDs, hashes).
func isIDSegment(seg string) bool {
	if seg == "" {
		return false
	}
	digits, hex := true, true
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case c >= '0' && c <= '9':
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			digits = false
		default:
			digits, hex = false, false
		}
		if !hex {
			break
		}
	}
	if digits {
		return true
	}
	if hex && len(seg) >= 16 {
		return true
	}
	return len(seg) == 36 && uuidSegmentRe.MatchString(seg)
}

// stripDefaultPort removes a default port from host[:port]. With scheme ""
// both :80 and :443 are dropped (DedupKey ignores the scheme); otherwise only
// the port that is the default for that scheme.
func stripDefaultPort(host, scheme string) string {
	switch scheme {
	case "http":
		return strings.TrimSuffix(host, ":80")
	case "https":
		return strings.TrimSuffix(host, ":443")
	case "":
		return strings.TrimSuffix(strings.TrimSuffix(host, ":80"), ":443")
	}
	return host
}

// CanonicalURL lowercases scheme/host, drops the fragment and the scheme's
// default port and normalizes an empty path to "/", but keeps the query
// string intact.
func CanonicalURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = stripDefaultPort(strings.ToLower(u.Host), u.Scheme)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// URLSet is the run's result set: URLs deduplicated by DedupKey, each key
// represented by the first URL seen for it -- except that an https URL
// replaces an http representative, since the two are the same endpoint and
// https is the one worth handing to the next stage. Safe for concurrent use.
type URLSet struct {
	mu      sync.Mutex
	byKey   map[string]string
	version uint64
}

func NewURLSet() *URLSet { return &URLSet{byKey: make(map[string]string)} }

// Add records raw and reports whether it was a new unique endpoint (an https
// URL upgrading an existing http representative is not "new").
func (s *URLSet) Add(raw string) bool {
	key := DedupKey(raw)
	if key == "" {
		return false
	}
	rep := CanonicalURL(raw)
	if rep == "" {
		rep = strings.TrimSpace(raw)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.byKey[key]
	if !exists {
		s.byKey[key] = rep
		s.version++
		return true
	}
	if strings.HasPrefix(rep, "https://") && !strings.HasPrefix(old, "https://") {
		s.byKey[key] = rep
		s.version++
	}
	return false
}

func (s *URLSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byKey)
}

// Version changes every time the set's content does, so a periodic writer
// can skip a snapshot that is already on disk.
func (s *URLSet) Version() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

// Sorted returns the representatives in sorted order (stable and diffable
// between runs) together with the Version they correspond to.
func (s *URLSet) Sorted() ([]string, uint64) {
	s.mu.Lock()
	out := make([]string, 0, len(s.byKey))
	for _, u := range s.byKey {
		out = append(out, u)
	}
	v := s.version
	s.mu.Unlock()
	sort.Strings(out)
	return out, v
}
