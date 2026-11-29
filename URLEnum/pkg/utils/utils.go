package utils

import (
	"bufio"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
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

func WriteOutputToFile(file string, data []string) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	defer f.Close()

	writer := bufio.NewWriter(f)
	for _, line := range data {
		if _, err := writer.WriteString(line + "\n"); err != nil {
			return err
		}
	}

	return writer.Flush()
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
// same scheme, host, path, and the same SET of query parameter names --
// values and parameter order are ignored. So /item?id=1 and /item?id=2
// collapse to one entry, while /item?id=1 and /item?id=1&debug=true stay
// separate (the second exposes an extra input worth testing). Ignoring the
// query entirely, as before, threw away every parameter -- the single most
// useful thing a URL list hands to the next stage (XSS, SQLi, SSRF, open
// redirect testing all start from parameters).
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

	key := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + p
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

// CanonicalURL lowercases scheme/host, drops the fragment and normalizes the
// path, but -- unlike before -- keeps the query string intact.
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
	u.Host = strings.ToLower(u.Host)
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}
