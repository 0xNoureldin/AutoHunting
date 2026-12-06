package runner

import (
	"regexp"
	"strings"
)

// Parameter NAMES only. They come from:
//   - query strings of URLs and paths in string literals ("?id=5&sort=asc");
//   - the keys of object literals passed as request data: params:/data:/
//     body: {...}, JSON.stringify({...}), new URLSearchParams({...}),
//     axios.post(url, {...}), xhr.send(...);
//   - FormData/URLSearchParams .append("name", ...) and .get("name") /
//     .set("name", ...) on search params;
//   - name="..." of form controls in HTML strings.

var paramNameRe = regexp.MustCompile(`^` + paramName + `$`)

// jsKeywords: reserved words and literals, never parameter names.
var jsKeywords = toSet(
	"break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do",
	"else", "enum", "export", "extends", "false", "finally", "for", "function", "if", "implements",
	"import", "in", "instanceof", "interface", "let", "new", "null", "package", "private",
	"protected", "public", "return", "static", "super", "switch", "this", "throw", "true", "try",
	"typeof", "var", "void", "while", "with", "yield", "await", "async", "undefined", "NaN", "Infinity",
)

// requestConfigKeys: an object with one of these keys is a request
// configuration ({method, headers, body}), not request data; its own keys
// are not parameters (the data inside it is found on its own).
var requestConfigKeys = toSet(
	"headers", "method", "body", "params", "data", "credentials", "mode", "cache", "responseType",
	"timeout", "withCredentials", "signal", "baseURL", "url",
)

// httpHeaderNames: .append("Content-Type", ...) is a Headers call.
var httpHeaderNames = toSet(
	"accept", "authorization", "cache-control", "connection", "cookie", "host", "origin", "pragma",
	"referer", "user-agent", "range", "etag", "expires", "location", "vary", "date", "server",
)

func isHTTPHeaderName(s string) bool {
	l := strings.ToLower(s)
	if _, ok := httpHeaderNames[l]; ok {
		return true
	}
	for _, p := range []string{"x-", "content-", "accept-", "sec-", "if-", "access-control-", "proxy-"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// validParamName: the allowed shape, more than one character, no keyword.
func validParamName(s string) bool {
	if len(s) < 2 || !paramNameRe.MatchString(s) {
		return false
	}
	_, kw := jsKeywords[s]
	return !kw
}

func addParam(set map[string]struct{}, name string) {
	if validParamName(name) {
		set[name] = struct{}{}
	}
}

// ExtractParameters returns the parameter names found in JavaScript
// source, sorted.
func ExtractParameters(src string) []string {
	set := map[string]struct{}{}
	scanStringLiterals(src, func(l strLit) { paramsFromLiteral(l.Text, set) })
	paramsFromCode(src, set)
	return sortedKeys(set)
}

// paramsFromLiteral reads the names in the query string of a literal.
func paramsFromLiteral(text string, set map[string]struct{}) {
	if len(text) < 3 || !strings.Contains(text, "=") {
		return
	}
	if strings.Contains(text, "&amp;") {
		text = strings.ReplaceAll(text, "&amp;", "&")
	}
	for _, m := range QueryParamRegex.FindAllStringSubmatch(text, -1) {
		addParam(set, m[1])
	}
	if len(text) <= 2000 && FormEncodedRegex.MatchString(text) {
		for _, pair := range strings.Split(text, "&") {
			addParam(set, pair[:strings.Index(pair, "=")])
		}
	}
}

// paramsFromCode reads the names that are not inside a literal: request
// object keys, .append/.get/.set calls, HTML name attributes, and query
// strings of URLs in comments.
func paramsFromCode(src string, set map[string]struct{}) {
	for _, loc := range RequestObjectRegex.FindAllStringIndex(src, -1) {
		for _, k := range objectKeys(src, loc[1]-1) {
			addParam(set, k)
		}
	}

	// axios.post(url, {...}): the second argument is the body.
	for _, loc := range RequestCallRegex.FindAllStringIndex(src, -1) {
		limit := loc[1] + maxObjectScan
		if limit > len(src) {
			limit = len(src)
		}
		end := skipCode(src, loc[1], limit, true)
		if end >= limit || src[end] != ',' {
			continue
		}
		i := skipSpaceAndComments(src, end+1, limit)
		if i >= limit || src[i] != '{' {
			continue
		}
		keys := objectKeys(src, i)
		config := false
		for _, k := range keys {
			if _, ok := requestConfigKeys[k]; ok {
				config = true
				break
			}
		}
		if !config {
			for _, k := range keys {
				addParam(set, k)
			}
		}
	}

	for _, m := range AppendParamRegex.FindAllStringSubmatch(src, -1) {
		if !isHTTPHeaderName(m[1]) {
			addParam(set, m[1])
		}
	}
	for _, m := range SearchParamCallRegex.FindAllStringSubmatch(src, -1) {
		if !isHTTPHeaderName(m[1]) {
			addParam(set, m[1])
		}
	}

	// const p = new URLSearchParams(...); p.get("id") -- minified code keeps
	// no telling name, so follow the variable for a while after it is set.
	const follow = 4000
	for _, loc := range SearchParamVarRegex.FindAllStringSubmatchIndex(src, -1) {
		name := src[loc[2]:loc[3]]
		end := loc[1] + follow
		if end > len(src) {
			end = len(src)
		}
		for _, m := range MethodCallRegex.FindAllStringSubmatch(src[loc[1]:end], -1) {
			if m[1] == name && !isHTTPHeaderName(m[2]) {
				addParam(set, m[2])
			}
		}
	}

	for _, m := range HTMLNameRegex.FindAllStringSubmatch(src, -1) {
		addParam(set, m[1])
	}

	for _, u := range EndpointURLInTextRegex.FindAllString(src, -1) {
		if strings.Contains(u, "?") {
			paramsFromLiteral(u, set)
		}
	}
}
