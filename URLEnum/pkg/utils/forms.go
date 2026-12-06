package utils

import (
	"net/url"
	"strings"
)

// maxParamNames bounds the synthetic query string built by WithParamNames;
// a JSON body with hundreds of keys would otherwise produce a URL nothing
// downstream accepts.
const maxParamNames = 50

// WithParamNames returns target with names appended as empty query
// parameters: "https://h/search" + [q lang] -> "https://h/search?q=&lang=".
//
// It is how inputs that never appear in a URL -- the fields of a form, the
// keys of a POST body -- are carried into a URL list: the next stage (XSS,
// SQLi, SSRF testing) starts from parameter names. Names already present in
// target's query, empty names and duplicates are skipped; the fragment is
// dropped. With no names to add, target is returned unchanged; an
// unparsable target gives "".
func WithParamNames(target string, names []string) string {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return ""
	}
	u.Fragment, u.RawFragment = "", ""

	seen := map[string]struct{}{}
	for _, pair := range strings.FieldsFunc(u.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		name, _, _ := strings.Cut(pair, "=")
		if unescaped, err := url.QueryUnescape(name); err == nil {
			name = unescaped
		}
		seen[name] = struct{}{}
	}

	var b strings.Builder
	added := 0
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 128 {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(name))
		b.WriteByte('=')
		if added++; added == maxParamNames {
			break
		}
	}
	if added == 0 {
		return u.String()
	}
	if u.RawQuery != "" {
		u.RawQuery += "&" + b.String()
	} else {
		u.RawQuery = b.String()
	}
	return u.String()
}
