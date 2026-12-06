package utils

import (
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// CleanHost reduces "Host", "host:port", "[v6]:port" or "host." to a bare
// lowercase hostname.
func CleanHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

// HostOfURL returns the bare lowercase hostname of raw, or "" when raw is
// not an absolute URL.
func HostOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return CleanHost(u.Hostname())
}

// ParseScopeRoots turns the lines of a scope file into root domains. Each
// line is a domain; a scheme, a path, a port, a leading "*." or "." and
// letter case are tolerated ("https://Example.com/", "*.example.com" and
// "example.com" all mean example.com). Blank lines, "#" comments and
// duplicates are dropped.
func ParseScopeRoots(lines []string) []string {
	var roots []string
	seen := map[string]struct{}{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if i := strings.Index(l, "://"); i >= 0 {
			l = l[i+3:]
		}
		if i := strings.IndexAny(l, "/?#"); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimPrefix(strings.TrimPrefix(l, "*"), ".")
		l = CleanHost(l)
		if l == "" {
			continue
		}
		if _, ok := seen[l]; ok {
			continue
		}
		seen[l] = struct{}{}
		roots = append(roots, l)
	}
	return roots
}

// ScopeFromRoots returns the scope function for a list of root domains: a
// host is in scope when it equals a root or is a subdomain of one. An IP
// address root matches only itself.
func ScopeFromRoots(roots []string) func(host string) bool {
	set := make(map[string]struct{}, len(roots))
	for _, r := range roots {
		if r = CleanHost(r); r != "" {
			set[r] = struct{}{}
		}
	}
	return func(host string) bool {
		h := CleanHost(host)
		if h == "" {
			return false
		}
		if _, ok := set[h]; ok {
			return true
		}
		if net.ParseIP(h) != nil {
			return false
		}
		for i := strings.IndexByte(h, '.'); i >= 0 && i+1 < len(h); {
			parent := h[i+1:]
			if _, ok := set[parent]; ok {
				return true
			}
			next := strings.IndexByte(parent, '.')
			if next < 0 {
				break
			}
			i += next + 1
		}
		return false
	}
}

// RegistrableDomain returns the eTLD+1 of host ("a.b.example.co.uk" ->
// "example.co.uk"). An IP address, a single-label name ("localhost") or a
// bare public suffix has no registrable domain and is returned unchanged, so
// it only ever matches itself.
func RegistrableDomain(host string) string {
	h := CleanHost(host)
	if h == "" || net.ParseIP(h) != nil {
		return h
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || d == "" {
		return h
	}
	return d
}

// SameRegistrableDomain returns the default scope for a seed when no
// explicit scope was given: every host that shares the seed's registrable
// domain (the seed itself, its subdomains, its siblings and its parent).
func SameRegistrableDomain(seedHost string) func(host string) bool {
	root := RegistrableDomain(seedHost)
	return func(host string) bool {
		return root != "" && RegistrableDomain(host) == root
	}
}

// SameHost returns a scope that accepts only seedHost itself.
func SameHost(seedHost string) func(host string) bool {
	want := CleanHost(seedHost)
	return func(host string) bool {
		return want != "" && CleanHost(host) == want
	}
}
