package http

import (
	"html"
	"net/http"
	"regexp"
	"strings"
)

// Response is the fingerprint of one answer, in the terms two answers are
// compared in.
type Response struct {
	StatusCode int
	// ContentLength is the size of the body as received (after the
	// transport's transparent decompression).
	ContentLength int64
	// AdjustedLength is ContentLength minus every occurrence of the
	// requested hostname in the body. A page that reflects the Host header
	// ("no such site: <host>") is as long as the name asked for; taking the
	// reflections out makes it the same length for every name.
	AdjustedLength int64
	// Title is the HTML <title> as served, whitespace collapsed ("" when
	// there is none).
	Title string
	// TitleKey is Title in the form it is compared in: lowercase, with the
	// requested hostname masked.
	TitleKey string
	// Location is the Location header in the form it is compared in: the
	// requested hostname masked, so a redirect that merely echoes the host
	// ("https://<host>/") is identical for a candidate and a control.
	Location string
}

// hostMask stands in for the requested hostname wherever a response
// reflects it.
const hostMask = "{host}"

// titleScan is how far into the body the <title> is looked for; maxTitle is
// how much of it is kept.
const (
	titleScan = 256 << 10
	maxTitle  = 200
)

var titleRE = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)

// fingerprint builds the Response for an answer to a request for host. body
// is the inspected prefix of the body, total the full body length.
func fingerprint(host string, status int, header http.Header, body []byte, total int64) *Response {
	host = asciiLower(host)
	r := &Response{StatusCode: status, ContentLength: total, AdjustedLength: total}
	if host != "" {
		r.AdjustedLength -= int64(strings.Count(asciiLower(string(body)), host) * len(host))
	}

	head := body
	if len(head) > titleScan {
		head = head[:titleScan]
	}
	if m := titleRE.FindSubmatch(head); m != nil {
		title := strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " ")
		if rs := []rune(title); len(rs) > maxTitle {
			title = string(rs[:maxTitle])
		}
		r.Title = title
		r.TitleKey = maskHost(asciiLower(title), host)
	}
	r.Location = maskHost(header.Get("Location"), host)
	return r
}

// asciiLower lowercases A-Z only, so byte offsets in the result line up
// with the input (strings.ToLower can change the length of non-ASCII text).
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if c := b[j]; c >= 'A' && c <= 'Z' {
					b[j] = c + ('a' - 'A')
				}
			}
			return string(b)
		}
	}
	return s
}

// maskHost replaces every occurrence of host (already lowercase) in s,
// matched case-insensitively, with hostMask, leaving the rest of s as it
// is.
func maskHost(s, host string) string {
	if host == "" || s == "" {
		return s
	}
	lower := asciiLower(s)
	if !strings.Contains(lower, host) {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(lower, host)
		if i < 0 {
			break
		}
		b.WriteString(s[:i])
		b.WriteString(hostMask)
		s, lower = s[i+len(host):], lower[i+len(host):]
	}
	b.WriteString(s)
	return b.String()
}
