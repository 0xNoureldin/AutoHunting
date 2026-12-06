// Package netx is the one HTTP/dial layer AutoHunting tools use for traffic
// that goes to the TARGET (never for third-party API calls, which must keep
// TLS verification on and must not receive the target headers).
//
// It is configured through environment variables, so oneClick can set a
// policy once and every sub-tool it runs follows it:
//
//	AUTOHUNTING_UA       User-Agent for every target request. When unset a
//	                     current browser UA is used for requests that did not
//	                     set one themselves.
//	AUTOHUNTING_HEADERS  Extra request headers, one "Name: value" per line
//	                     (e.g. the "X-Bug-Bounty: <handle>" header many
//	                     programs require).
//	AUTOHUNTING_RATE     Maximum requests per second PER HOST (float). 0 or
//	                     unset means unlimited.
//	AUTOHUNTING_PROXY    Proxy URL (http://, https:// or socks5://) for
//	                     target requests, e.g. Burp.
//	AUTOHUNTING_RESOLVE  File of "host ip" lines: connections to host are
//	                     dialed to ip instead of asking DNS -- the
//	                     /etc/hosts equivalent that makes DNS-less virtual
//	                     hosts reachable.
//	AUTOHUNTING_EXCLUDE  File of out-of-scope entries, one per line: a host
//	                     ("blog.example.com" also covers its subdomains), a
//	                     wildcard ("*.corp.example.com"), an IP or a CIDR.
//	                     Requests to an excluded host fail without being sent.
//
// The file has no dependencies outside the standard library on purpose: the
// tools that live in their own Go module (SubEnum, vhosts) carry a copy.
package netx

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultUserAgent is sent when neither the request nor AUTOHUNTING_UA set
// one: Go's own "Go-http-client/1.1" is blocked outright by many WAFs, which
// turns "the WAF dislikes this client" into fake 403s and missed pages.
const DefaultUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// ErrExcluded is returned for a request to a host on the exclusion list.
var ErrExcluded = errors.New("netx: host is excluded from scope")

// Config is the parsed environment policy.
type Config struct {
	UserAgent    string // "" when AUTOHUNTING_UA is unset
	Headers      http.Header
	Rate         float64
	Proxy        *url.URL
	Overrides    map[string]string // lowercase host -> ip
	ExcludeHosts []string          // lowercase hosts; each also covers its subdomains
	ExcludeNets  []*net.IPNet
}

var (
	cfgMu sync.RWMutex
	cfg   *Config

	limMu    sync.Mutex
	limiters = map[string]*hostLimiter{}
)

// Settings returns the policy, parsing the environment on first use.
func Settings() *Config {
	cfgMu.RLock()
	c := cfg
	cfgMu.RUnlock()
	if c != nil {
		return c
	}
	return Reload()
}

// Reload re-reads the environment (and the files it points at). Tools call
// it implicitly through Settings; tests and long-running callers that add
// overrides mid-run call it directly.
func Reload() *Config {
	c := &Config{Headers: http.Header{}, Overrides: map[string]string{}}
	c.UserAgent = strings.TrimSpace(os.Getenv("AUTOHUNTING_UA"))
	for _, line := range strings.Split(os.Getenv("AUTOHUNTING_HEADERS"), "\n") {
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if ok && name != "" {
			c.Headers.Add(name, value)
		}
	}
	if r, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv("AUTOHUNTING_RATE")), 64); err == nil && r > 0 {
		c.Rate = r
	}
	if p := strings.TrimSpace(os.Getenv("AUTOHUNTING_PROXY")); p != "" {
		if u, err := url.Parse(p); err == nil && u.Host != "" {
			c.Proxy = u
		}
	}
	for _, f := range readLines(os.Getenv("AUTOHUNTING_RESOLVE")) {
		fields := strings.Fields(f)
		if len(fields) >= 2 && net.ParseIP(fields[1]) != nil {
			c.Overrides[strings.ToLower(strings.TrimSuffix(fields[0], "."))] = fields[1]
		}
	}
	for _, e := range readLines(os.Getenv("AUTOHUNTING_EXCLUDE")) {
		c.addExclude(e)
	}
	cfgMu.Lock()
	cfg = c
	cfgMu.Unlock()
	limMu.Lock()
	limiters = map[string]*hostLimiter{}
	limMu.Unlock()
	return c
}

func (c *Config) addExclude(e string) {
	e = strings.ToLower(strings.TrimSpace(e))
	if i := strings.Index(e, "://"); i >= 0 {
		e = e[i+3:]
	}
	if i := strings.IndexAny(e, "/?#"); i >= 0 && !strings.Contains(e, "/") {
		e = e[:i]
	}
	if e == "" {
		return
	}
	if _, n, err := net.ParseCIDR(e); err == nil {
		c.ExcludeNets = append(c.ExcludeNets, n)
		return
	}
	if i := strings.Index(e, "/"); i >= 0 {
		e = e[:i]
	}
	if ip := net.ParseIP(e); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		c.ExcludeNets = append(c.ExcludeNets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		return
	}
	e = strings.TrimPrefix(strings.TrimPrefix(e, "*"), ".")
	e = strings.TrimSuffix(e, ".")
	if e != "" {
		c.ExcludeHosts = append(c.ExcludeHosts, e)
	}
}

func readLines(path string) []string {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Excluded reports whether host (a hostname or IP literal, with or without
// a port) is on the exclusion list.
func Excluded(host string) bool {
	c := Settings()
	if len(c.ExcludeHosts) == 0 && len(c.ExcludeNets) == 0 {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if ip := net.ParseIP(h); ip != nil {
		for _, n := range c.ExcludeNets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, e := range c.ExcludeHosts {
		if h == e || strings.HasSuffix(h, "."+e) {
			return true
		}
	}
	return false
}

// UserAgent is the User-Agent target requests carry.
func UserAgent() string {
	if ua := Settings().UserAgent; ua != "" {
		return ua
	}
	return DefaultUserAgent
}

// Override returns the IP connections to host are pinned to, if any.
func Override(host string) (string, bool) {
	ip, ok := Settings().Overrides[strings.ToLower(strings.TrimSuffix(host, "."))]
	return ip, ok
}

// DialContext dials addr, honouring AUTOHUNTING_RESOLVE overrides.
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if ip, ok := Override(host); ok {
			addr = net.JoinHostPort(ip, port)
		}
	}
	return d.DialContext(ctx, network, addr)
}

// Transport returns a new transport for target traffic: certificate errors
// are ignored (expired/self-signed/mismatched certificates are the norm on
// forgotten hosts, and they are exactly the hosts worth looking at), dialing
// honours the resolve overrides, and the configured proxy is used. Callers
// may tune the returned transport (connection pool sizes, keep-alives).
func Transport() *http.Transport {
	t := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialContext:           DialContext,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 0,
	}
	if p := Settings().Proxy; p != nil {
		t.Proxy = http.ProxyURL(p)
	}
	return t
}

// Wrap adds the target policy to rt: exclusion list, per-host rate limit,
// User-Agent and extra headers.
func Wrap(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = Transport()
	}
	return &policyTransport{base: rt}
}

// Client returns an http.Client for target traffic with the full policy.
// Redirects are followed (up to Go's default of 10); set CheckRedirect to
// NoRedirect to see them instead.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: Wrap(Transport())}
}

// NoRedirect is a CheckRedirect that returns the redirect response itself.
func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

type policyTransport struct{ base http.RoundTripper }

func (p *policyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c := Settings()
	host := r.URL.Hostname()
	if Excluded(host) {
		return nil, fmt.Errorf("%w: %s", ErrExcluded, host)
	}
	if err := Wait(r.Context(), host); err != nil {
		return nil, err
	}
	// RoundTrip must not modify the caller's request.
	if c.UserAgent != "" || r.Header.Get("User-Agent") == "" || len(c.Headers) > 0 {
		r = r.Clone(r.Context())
		if c.UserAgent != "" {
			r.Header.Set("User-Agent", c.UserAgent)
		} else if r.Header.Get("User-Agent") == "" {
			r.Header.Set("User-Agent", DefaultUserAgent)
		}
		for name, values := range c.Headers {
			if strings.EqualFold(name, "Host") {
				continue
			}
			r.Header.Del(name)
			for _, v := range values {
				r.Header.Add(name, v)
			}
		}
	}
	return p.base.RoundTrip(r)
}

type hostLimiter struct {
	mu   sync.Mutex
	next time.Time
}

// Wait blocks until a request to host is allowed under AUTOHUNTING_RATE (it
// returns at once when no rate is configured). Non-HTTP callers -- a raw TCP
// probe, a headless browser navigation -- call it directly.
func Wait(ctx context.Context, host string) error {
	rate := Settings().Rate
	if rate <= 0 {
		return nil
	}
	host = strings.ToLower(host)
	limMu.Lock()
	l := limiters[host]
	if l == nil {
		l = &hostLimiter{}
		limiters[host] = l
	}
	limMu.Unlock()

	interval := time.Duration(float64(time.Second) / rate)
	l.mu.Lock()
	now := time.Now()
	at := l.next
	if at.Before(now) {
		at = now
	}
	l.next = at.Add(interval)
	l.mu.Unlock()

	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// ChromeFlags returns the Chrome command-line flags that make a headless
// browser follow the same policy as the HTTP clients: resolve overrides,
// proxy and User-Agent. (Extra headers and the rate limit have no flag; the
// caller applies them through the DevTools protocol / Wait.)
func ChromeFlags() map[string]string {
	c := Settings()
	flags := map[string]string{}
	if len(c.Overrides) > 0 {
		rules := make([]string, 0, len(c.Overrides))
		for h, ip := range c.Overrides {
			rules = append(rules, "MAP "+h+" "+ip)
		}
		flags["host-resolver-rules"] = strings.Join(rules, ",")
	}
	if c.Proxy != nil {
		flags["proxy-server"] = c.Proxy.String()
	}
	if c.UserAgent != "" {
		flags["user-agent"] = c.UserAgent
	}
	return flags
}

// ExtraHeaders returns the configured extra headers as a flat map (last
// value wins), for clients that take headers in that form.
func ExtraHeaders() map[string]string {
	out := map[string]string{}
	for name, values := range Settings().Headers {
		if len(values) > 0 {
			out[name] = values[len(values)-1]
		}
	}
	return out
}
