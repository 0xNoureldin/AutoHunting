package runner

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// sourceMap is the part of a source map (revision 3) that matters here:
// the original file paths and, when the build embedded them, their
// contents. An index map carries its maps in sections.
type sourceMap struct {
	Sources        []*string `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
	Mappings       *string   `json:"mappings"`
	Sections       []struct {
		Map *sourceMap `json:"map"`
	} `json:"sections"`
}

// sourceFile is one original source of a map.
type sourceFile struct {
	Path    string
	Content string // "" when the map does not embed it
}

var errNotSourceMap = errors.New("not a source map")

// parseSourceMap parses a source map, accepting the ")]}'" XSSI prefix.
func parseSourceMap(data []byte) (*sourceMap, error) {
	data = bytes.TrimSpace(data)
	if bytes.HasPrefix(data, []byte(")]}")) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:]
		} else {
			return nil, errNotSourceMap
		}
	}
	var sm sourceMap
	if err := json.Unmarshal(data, &sm); err != nil {
		return nil, errNotSourceMap
	}
	if sm.Sources == nil && sm.Sections == nil && sm.Mappings == nil {
		return nil, errNotSourceMap
	}
	return &sm, nil
}

// files returns the original sources of the map and of its sections.
func (sm *sourceMap) files() []sourceFile {
	var out []sourceFile
	var walk func(m *sourceMap, depth int)
	walk = func(m *sourceMap, depth int) {
		if m == nil || depth > 4 {
			return
		}
		n := len(m.Sources)
		if len(m.SourcesContent) > n {
			n = len(m.SourcesContent)
		}
		for i := 0; i < n; i++ {
			var f sourceFile
			if i < len(m.Sources) && m.Sources[i] != nil {
				f.Path = *m.Sources[i]
			}
			if i < len(m.SourcesContent) && m.SourcesContent[i] != nil {
				f.Content = *m.SourcesContent[i]
			}
			if f.Path != "" || f.Content != "" {
				out = append(out, f)
			}
		}
		for _, s := range m.Sections {
			walk(s.Map, depth+1)
		}
	}
	walk(sm, 0)
	return out
}

// sourceMappingRe: "//# sourceMappingURL=..." (also the old "//@" form and
// the "/*# ... */" form used in CSS-style comments).
var sourceMappingRe = regexp.MustCompile(`(?://|/\*)[#@][ \t]*sourceMappingURL=([^\s'"` + "`" + `*]+)`)

// sourceMapReference returns the source map reference of a JS file: the
// last sourceMappingURL comment in the body, else the SourceMap response
// header. "" when there is none.
func sourceMapReference(body string, f *fetched) string {
	if strings.Contains(body, "sourceMappingURL=") {
		if all := sourceMappingRe.FindAllStringSubmatch(body, -1); len(all) > 0 {
			return all[len(all)-1][1]
		}
	}
	if f != nil && f.Header != nil {
		for _, h := range []string{"SourceMap", "X-SourceMap"} {
			if v := strings.TrimSpace(f.Header.Get(h)); v != "" {
				return v
			}
		}
	}
	return ""
}

// inlineSourceMap decodes a "data:" source map reference.
func inlineSourceMap(ref string) ([]byte, bool) {
	if !strings.HasPrefix(ref, "data:") {
		return nil, false
	}
	meta, payload, ok := strings.Cut(ref[len("data:"):], ",")
	if !ok {
		return nil, false
	}
	if strings.HasSuffix(strings.ToLower(meta), ";base64") {
		payload = strings.TrimRight(payload, "=")
		data, err := base64.RawStdEncoding.DecodeString(payload)
		if err != nil {
			if data, err = base64.RawURLEncoding.DecodeString(payload); err != nil {
				return nil, false
			}
		}
		return data, true
	}
	data, err := url.PathUnescape(payload)
	if err != nil {
		return nil, false
	}
	return []byte(data), true
}

// resolveSourceMapURL resolves a reference against the URL of its JS file.
func resolveSourceMapURL(jsURL, ref string) (string, bool) {
	base, err := url.Parse(jsURL)
	if err != nil {
		return "", false
	}
	u, err := base.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	u.Fragment = ""
	return u.String(), true
}

// guessSourceMapURL is "<url>.map": where bundlers put the map when the
// comment was stripped. The query is kept (cache-busting, signed URLs).
func guessSourceMapURL(jsURL string) (string, bool) {
	u, err := url.Parse(jsURL)
	if err != nil || u.Host == "" || u.Path == "" || strings.HasSuffix(u.Path, "/") {
		return "", false
	}
	u.Path += ".map"
	u.RawPath = ""
	u.Fragment = ""
	return u.String(), true
}

// isSourceMapURL: the URL names a source map (".map", query aside).
func isSourceMapURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.HasSuffix(strings.ToLower(u.Path), ".map")
}

// addSourceMap adds what a source map holds: its source paths go to
// source_files (and to the npm extraction); every embedded original source
// is searched for secrets, endpoints and parameters.
func (a *accumulator) addSourceMap(sm *sourceMap, opts AnalyzeOptions, ps *PatternSet) {
	sub := opts
	sub.Subdomains, sub.Cloud, sub.Npm = false, false, false
	for _, f := range sm.files() {
		if f.Path != "" {
			a.addSourceFile(f.Path)
			if opts.Npm {
				npmPackagesInto(f.Path, a.npm)
			}
		}
		if f.Content != "" {
			a.addText(f.Content, sub, ps, SourceSourceMap, f.Path)
		}
	}
}
