package runner

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Many passive sources put their API key in the request URL
// (?key=..., ?apikey=..., ?access_token=...), and Go's HTTP errors quote the
// full URL: `Get "https://api.example/v1?key=SECRET&q=x": context deadline
// exceeded`. Those errors end up in the log and in the stats file, both of
// which get shared (bug reports, CI artifacts, screenshots). Everything
// that is logged or stored goes through Redact first.

// redactedMark replaces every secret.
const redactedMark = "REDACTED"

// Minimum lengths below which a configured value is not treated as a
// secret: replacing every occurrence of a 2-3 character string would only
// shred the message, and nothing that short is a real credential.
const (
	minSecretLen     = 4 // a whole configured value
	minSecretPartLen = 6 // one ":"-separated part of a composite value
)

// secretParamRe matches a query parameter whose name says it carries a
// credential -- key, apikey, api_key, api-key, token, access_token, secret,
// client_secret, auth, password, email, and the bare "k" intelx uses -- and
// captures its value. Names are matched case-insensitively (builtwith uses
// KEY=, whoisxmlapi apiKey=) and by suffix, so prefixed variants
// (x-api-key, access_token, client_secret) are covered too.
//
// It catches what the configured-value pass can't know about: keys loaded
// by a path that didn't register them, and credentials obtained at run time
// (the access token the facebook source exchanges its app secret for).
var secretParamRe = regexp.MustCompile(
	`(?i)(^|[^a-z0-9_.\-])` + // the name starts at a boundary
		`((?:[a-z0-9_.\-]*(?:key|token|secret|auth|password|passwd|pwd|signature)|k|e-?mail|authorization|credentials?))` +
		`=([^&;\s"'<>#)}\]]*)`)

var (
	secretsMu      sync.RWMutex
	secretReplacer *strings.Replacer
)

// registerSecrets makes Redact blank every configured API key value. Some
// values are composite ("id:secret", "email:key", "host:key"): each
// ":"-separated part of at least minSecretPartLen characters is blanked on
// its own as well, since sources send the parts separately.
func registerSecrets(apiKeys map[string][]string) {
	seen := make(map[string]struct{})
	var secrets []string
	add := func(v string) {
		for _, form := range []string{v, url.QueryEscape(v), url.PathEscape(v)} {
			if _, dup := seen[form]; dup || form == "" {
				continue
			}
			seen[form] = struct{}{}
			secrets = append(secrets, form)
		}
	}
	for _, values := range apiKeys {
		for _, v := range values {
			v = strings.TrimSpace(v)
			if len(v) >= minSecretLen {
				add(v)
			}
			if !strings.Contains(v, ":") {
				continue
			}
			for _, part := range strings.Split(v, ":") {
				if part = strings.TrimSpace(part); len(part) >= minSecretPartLen {
					add(part)
				}
			}
		}
	}

	// Longest first: strings.Replacer tries its arguments in order at each
	// position, and "id:secret" must win over "secret".
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	pairs := make([]string, 0, 2*len(secrets))
	for _, s := range secrets {
		pairs = append(pairs, s, redactedMark)
	}

	secretsMu.Lock()
	if len(pairs) == 0 {
		secretReplacer = nil
	} else {
		secretReplacer = strings.NewReplacer(pairs...)
	}
	secretsMu.Unlock()
}

// Redact removes credentials from s: every configured API key value (see
// registerSecrets), and the value of every query parameter named like a
// credential. Use it on any error or URL before logging or storing it.
func Redact(s string) string {
	if s == "" {
		return s
	}
	secretsMu.RLock()
	r := secretReplacer
	secretsMu.RUnlock()
	if r != nil {
		s = r.Replace(s)
	}
	return secretParamRe.ReplaceAllString(s, "${1}${2}="+redactedMark)
}

// redactErr is Redact for an error; "" for nil.
func redactErr(err error) string {
	if err == nil {
		return ""
	}
	return Redact(err.Error())
}

// yamlValueRe matches the back-quoted value yaml.v3 embeds in its
// type-mismatch errors ("cannot unmarshal !!str `abc123...` into []string").
var yamlValueRe = regexp.MustCompile("`[^`]*`")

// redactConfigError cleans an error from reading config.yaml. At that point
// no key has been registered yet (reading them is what failed), and the
// YAML decoder quotes the offending value -- the start of an API key when
// the mistake is "key: VALUE" instead of a list.
func redactConfigError(err error) string {
	if err == nil {
		return ""
	}
	return Redact(yamlValueRe.ReplaceAllString(err.Error(), "`"+redactedMark+"`"))
}
