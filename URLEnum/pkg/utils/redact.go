package utils

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Redacted is what a configured secret is replaced with.
const Redacted = "REDACTED"

// minSecretLen keeps a short or placeholder config value ("x", "key") from
// turning every log line into REDACTED soup.
const minSecretLen = 6

// sensitiveParamRe matches a query parameter whose NAME says its value is a
// credential, wherever it appears in a string (error texts embed whole
// URLs). The leading group keeps "monkey=1" or "author=x" from matching.
var sensitiveParamRe = regexp.MustCompile(`(?i)(^|[?&;,\s"'(])(apikey|api_key|key|token|access_token|secret|auth)=[^&;\s"'#)]*`)

// Redactor removes credentials from text that is about to be logged or
// written to a report. Go's HTTP errors include the request URL, and some
// APIs (VirusTotal v2) only take their key as a query parameter, so an
// ordinary "context deadline exceeded" would otherwise print the key.
//
// A nil *Redactor is valid and still blanks sensitive query parameters.
type Redactor struct {
	secrets []string
}

// NewRedactor builds a Redactor for the configured secret values. A value of
// the form "id:secret" is also split, since either half can appear alone.
func NewRedactor(secrets ...string) *Redactor {
	seen := map[string]struct{}{}
	r := &Redactor{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < minSecretLen {
			return
		}
		for _, v := range []string{s, url.QueryEscape(s)} {
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			r.secrets = append(r.secrets, v)
		}
	}
	for _, s := range secrets {
		add(s)
		if strings.Contains(s, ":") {
			for _, part := range strings.Split(s, ":") {
				add(part)
			}
		}
	}
	// Longest first, so a secret that contains another is replaced whole.
	sort.SliceStable(r.secrets, func(i, j int) bool { return len(r.secrets[i]) > len(r.secrets[j]) })
	return r
}

// Redact replaces every configured secret with REDACTED and blanks the value
// of query parameters named apikey, key, api_key, token, access_token,
// secret or auth.
func (r *Redactor) Redact(s string) string {
	if s == "" {
		return s
	}
	if r != nil {
		for _, secret := range r.secrets {
			if strings.Contains(s, secret) {
				s = strings.ReplaceAll(s, secret, Redacted)
			}
		}
	}
	return sensitiveParamRe.ReplaceAllString(s, "${1}${2}=")
}

// Error is Redact for an error's text; a nil error gives "".
func (r *Redactor) Error(err error) string {
	if err == nil {
		return ""
	}
	return r.Redact(err.Error())
}
