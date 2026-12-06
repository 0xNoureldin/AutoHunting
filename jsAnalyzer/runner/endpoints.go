package runner

import (
	"sort"
	"strings"
)

const (
	maxEndpointURLLen  = 2048
	maxEndpointPathLen = 500
)

// ExtractEndpoints returns the URLs and paths referenced by JavaScript
// source, sorted: absolute http(s)/ws(s) URLs, protocol-relative URLs,
// absolute paths and relative paths (with a slash or a known extension).
// Values never carry quotes; "${...}" of a template literal is "{var}".
func ExtractEndpoints(src string) []string {
	set := map[string]struct{}{}
	scanStringLiterals(src, func(l strLit) { endpointFromLiteral(l.Text, set) })
	endpointURLsInText(src, set)
	return sortedKeys(set)
}

// endpointFromLiteral adds the literal to set when the whole literal is an
// endpoint.
func endpointFromLiteral(text string, set map[string]struct{}) {
	if e, ok := classifyEndpoint(text); ok {
		set[e] = struct{}{}
	}
}

// endpointURLsInText adds the absolute URLs that appear anywhere in src:
// in comments and inside longer strings, where no literal is a URL.
func endpointURLsInText(src string, set map[string]struct{}) {
	for _, u := range EndpointURLInTextRegex.FindAllString(src, -1) {
		if e, ok := cleanEndpointURL(u); ok {
			set[e] = struct{}{}
		}
	}
}

// classifyEndpoint decides whether s (the content of a string literal) is
// an endpoint and returns its normalised form.
func classifyEndpoint(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || len(s) > maxEndpointURLLen {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] == 0x7f {
			return "", false // whitespace or a control character: prose, not a path
		}
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"),
		strings.HasPrefix(lower, "ws://"), strings.HasPrefix(lower, "wss://"):
		return cleanEndpointURL(s)
	case strings.HasPrefix(s, "//"):
		if !EndpointProtoRelRegex.MatchString(s) {
			return "", false
		}
		host := s[2:]
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if !strings.Contains(host, ".") && !strings.Contains(host, "{var}") && !strings.HasPrefix(host, "localhost") {
			return "", false
		}
		return s, true
	case s[0] == '/':
		if len(s) > maxEndpointPathLen || !EndpointAbsPathRegex.MatchString(s) {
			return "", false
		}
		path := pathPart(s)
		if strings.HasSuffix(path, "$") || !hasInformation(path, 1) {
			return "", false // "/foo$" is a regex source
		}
		return s, true
	}
	if len(s) > maxEndpointPathLen || !EndpointRelPathRegex.MatchString(s) {
		return "", false
	}
	return s, keepRelativePath(pathPart(s))
}

// pathPart is s without its query and fragment.
func pathPart(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		return s[:i]
	}
	return s
}

// hasInformation: at least min letters/digits outside "{var}" placeholders.
func hasInformation(s string, min int) bool {
	s = strings.ReplaceAll(s, "{var}", "")
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			n++
			if n >= min {
				return true
			}
		}
	}
	return false
}

// keepRelativePath applies the noise filters to a relative path: it needs
// a slash or a known extension, and must not be a MIME type, a date format,
// a fraction, a time zone or an "either/or" word pair.
func keepRelativePath(path string) bool {
	if !hasInformation(path, 2) || !strings.ContainsAny(strings.ReplaceAll(path, "{var}", ""), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return false
	}
	if strings.HasSuffix(path, "$") {
		return false
	}
	ext := pathExtension(path)
	if !strings.Contains(path, "/") {
		_, known := endpointExtensions[ext]
		return known
	}
	if strings.Contains(path, "//") || strings.Contains(path, "node_modules/") {
		return false // "a//b" is no path; node_modules paths go to npm_packages
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if isMIMEType(segs) || isDateFormat(segs) || isNumeric(segs) || isTimeZone(segs) {
		return false
	}
	if _, stop := wordPairs[strings.ToLower(path)]; stop {
		return false
	}
	if ext == "" {
		// LinkFinder's rule for extension-less REST paths: what follows the
		// first slash has 3+ characters ("km/h", "n/a", "and/or" are out).
		rest := path[strings.Index(path, "/")+1:]
		if strings.HasPrefix(path, "./") || strings.HasPrefix(path, "../") {
			rest = strings.TrimLeft(path, "./")
		}
		if len(strings.ReplaceAll(rest, "{var}", "xxx")) < 3 {
			return false
		}
	}
	return true
}

// pathExtension is the lowercase extension of the last path segment ("" if
// none, or if it does not look like one).
func pathExtension(path string) string {
	seg := path
	if i := strings.LastIndex(seg, "/"); i >= 0 {
		seg = seg[i+1:]
	}
	i := strings.LastIndex(seg, ".")
	if i <= 0 || i == len(seg)-1 {
		return ""
	}
	ext := seg[i+1:]
	if len(ext) > 8 {
		return ""
	}
	for j := 0; j < len(ext); j++ {
		c := ext[j]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return ""
		}
	}
	return strings.ToLower(ext)
}

// endpointExtensions are the extensions that make a slash-less literal
// ("search.php", "config.json", "app.mjs") an endpoint.
var endpointExtensions = toSet(
	"php", "php3", "php4", "php5", "phtml", "asp", "aspx", "ashx", "asmx", "axd", "svc",
	"jsp", "jspx", "jsf", "do", "action", "cgi", "pl", "cfm",
	"json", "xml", "html", "htm", "js", "mjs", "cjs", "map", "txt", "csv", "yaml", "yml",
	"graphql", "gql", "wsdl", "sql", "bak", "zip", "env", "ini", "conf", "log", "pdf",
)

var mimeTypes = toSet("application", "audio", "font", "image", "message", "model", "multipart", "text", "video", "chemical")

// mimeSubtypes: with one of the types above these make "type/subtype" a
// MIME type and not a path ("image/png" is dropped, "image/upload" kept).
var mimeSubtypes = toSet(
	"json", "xml", "javascript", "ecmascript", "octet-stream", "pdf", "zip", "gzip", "graphql", "wasm",
	"msword", "protobuf", "csp-report", "sdp", "ndjson", "font-woff", "font-woff2", "java-archive", "rtf",
	"yaml", "toml", "sql", "dns-message", "msgpack", "cbor", "jwt", "jose", "postscript", "pkcs7-mime",
	"html", "plain", "css", "csv", "markdown", "event-stream", "calendar", "vtt", "richtext",
	"tab-separated-values", "uri-list", "vcard", "cache-manifest", "jsx", "typescript", "template",
	"ng-template", "babel", "less", "scss", "coffeescript", "livescript", "turtle", "n3",
	"png", "jpeg", "jpg", "pjpeg", "gif", "webp", "svg", "bmp", "tiff", "avif", "apng", "heic", "heif",
	"ico", "jp2", "jxl",
	"mpeg", "mp3", "mp4", "ogg", "wav", "wave", "webm", "aac", "flac", "midi", "3gpp", "3gpp2", "opus",
	"aacp", "basic", "quicktime", "mp2t", "avi", "h264", "h265", "m4a", "m4v", "x-m4a",
	"woff", "woff2", "ttf", "otf", "collection", "sfnt", "opentype", "truetype",
	"form-data", "mixed", "alternative", "related", "byteranges", "digest", "signed", "encrypted",
	"rfc822", "http", "partial", "obj", "stl", "vrml", "gltf-binary",
)

func isMIMEType(segs []string) bool {
	if len(segs) != 2 {
		return false
	}
	t, sub := strings.ToLower(segs[0]), strings.ToLower(segs[1])
	if _, ok := mimeTypes[t]; !ok {
		return false
	}
	if strings.ContainsAny(sub, "+") || strings.HasPrefix(sub, "x-") || strings.HasPrefix(sub, "x.") ||
		strings.HasPrefix(sub, "vnd.") || strings.HasPrefix(sub, "prs.") {
		return true
	}
	_, ok := mimeSubtypes[sub]
	return ok
}

// isDateFormat: MM/DD/YYYY, dd/MM/yyyy, YYYY/MM/DD, M/D/YY, HH/mm ...
func isDateFormat(segs []string) bool {
	if len(segs) < 2 {
		return false
	}
	for _, s := range segs {
		if s == "" || len(s) > 4 || strings.Trim(s, "DdMmYyHhSsAaZz") != "" {
			return false
		}
	}
	return true
}

// isNumeric: 1/2, 24/7, 12/25/2020, 16/9.
func isNumeric(segs []string) bool {
	for _, s := range segs {
		if s == "" || strings.Trim(s, "0123456789.") != "" {
			return false
		}
	}
	return true
}

var timeZoneAreas = toSet(
	"Africa", "America", "Antarctica", "Arctic", "Asia", "Atlantic", "Australia", "Europe", "Indian",
	"Pacific", "Etc", "Brazil", "Canada", "Chile", "Mexico", "US",
)

// isTimeZone: America/New_York, Europe/London, Etc/GMT+1.
func isTimeZone(segs []string) bool {
	if len(segs) < 2 || len(segs) > 3 {
		return false
	}
	if _, ok := timeZoneAreas[segs[0]]; !ok {
		return false
	}
	c := segs[1]
	return c != "" && c[0] >= 'A' && c[0] <= 'Z'
}

// wordPairs are "either/or" phrases that look like two-segment paths.
var wordPairs = toSet(
	"true/false", "on/off", "read/write", "input/output", "client/server", "and/or", "either/or",
	"his/her", "him/her", "he/she", "start/stop", "start/end", "open/close", "show/hide",
	"enable/disable", "enabled/disabled", "min/max", "width/height", "pass/fail", "add/remove",
	"left/right", "top/bottom", "before/after", "key/value", "name/value", "request/response",
	"import/export", "public/private", "username/password", "login/logout", "user/group",
	"expand/collapse", "play/pause", "check/uncheck", "undo/redo", "encode/decode",
)

// cleanEndpointURL normalises an absolute URL found in a literal or in the
// text: "${...}" becomes "{var}", trailing punctuation is dropped, and
// namespace URIs that are in every bundle are refused.
func cleanEndpointURL(s string) (string, bool) {
	if strings.Contains(s, "${") {
		s = replaceTemplateExprs(s)
	}
	s = trimURLTail(s)
	if len(s) > maxEndpointURLLen || !EndpointURLRegex.MatchString(s) {
		return "", false
	}
	rest := s[strings.Index(s, "://")+3:]
	if !hasInformation(rest, 1) {
		return "", false // "http://", "https://{var}"
	}
	lower := strings.ToLower(rest)
	if strings.HasPrefix(lower, "www.w3.org/") || strings.HasPrefix(lower, "w3.org/") ||
		strings.HasPrefix(lower, "ns.adobe.com/") || strings.HasPrefix(lower, "purl.org/") ||
		strings.HasPrefix(lower, "schemas.xmlsoap.org/") || strings.HasPrefix(lower, "schemas.microsoft.com/") ||
		strings.HasPrefix(lower, "schemas.openxmlformats.org/") {
		return "", false // XML namespace URIs, not endpoints
	}
	return s, true
}

// replaceTemplateExprs replaces every "${...}" with "{var}"; an expression
// that does not close inside s cuts s there.
func replaceTemplateExprs(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		depth, end := 0, -1
		for j := i + 2; j < len(s); j++ {
			if s[j] == '{' {
				depth++
			} else if s[j] == '}' {
				if depth == 0 {
					end = j
					break
				}
				depth--
			}
		}
		if end < 0 {
			return b.String()
		}
		b.WriteString("{var}")
		s = s[end+1:]
	}
}

// trimURLTail drops punctuation that follows a URL in prose or code.
func trimURLTail(s string) string {
	for len(s) > 0 {
		c := s[len(s)-1]
		switch {
		case strings.IndexByte(".,;:!?'\"*", c) >= 0:
		case c == ')' && strings.Count(s, "(") < strings.Count(s, ")"):
		case c == ']' && strings.Count(s, "[") < strings.Count(s, "]"):
		case c == '}' && strings.Count(s, "{") < strings.Count(s, "}"):
		default:
			return s
		}
		s = s[:len(s)-1]
	}
	return s
}

func toSet(items ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, it := range items {
		m[it] = struct{}{}
	}
	return m
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
