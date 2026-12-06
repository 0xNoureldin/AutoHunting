package http

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/zomaxsec/vhoster/pkg/netx"
)

// Client sends requests for arbitrary hostnames to ONE base (scheme +
// ip:port), the way pinning a name to an IP in /etc/hosts does: the request
// is for "scheme://<hostname>[:port]/", so both the Host header and the TLS
// SNI carry the hostname, while the connection is always dialed to the
// base's address. Reverse proxies that route on SNI never see the candidate
// when only the Host header is swapped on a request for "https://<ip>/".
//
// Every request follows the toolkit's target policy (pkg/netx): the
// configured User-Agent and extra headers, the exclusion list, the proxy,
// and the rate limit -- counted per TARGET address, not per requested
// hostname (every candidate is a different URL host, so netx.Wrap's per-URL-
// host limit would never throttle anything here).
//
// Redirects are not followed: the redirect status/size is part of what
// distinguishes a configured vhost from the default one, and following one
// would leave the target for whatever the Location header names.
//
// Keep-alives are off. Connections are pooled per requested host and every
// candidate is requested once, so an idle connection could never be reused;
// it would only sit there holding a file descriptor (thousands of them over
// a wordlist) against the very server being scanned.
type Client struct {
	Base Base

	hc *http.Client
}

// dialError marks a failure to open the connection to the target itself
// (nothing listens on that port), as opposed to a TLS or HTTP failure on an
// open port.
type dialError struct{ err error }

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

// IsDialError reports whether err is a failure to connect to the target's
// port at all.
func IsDialError(err error) bool {
	var de *dialError
	return errors.As(err, &de)
}

// CheckProxy reports whether the configured proxy (AUTOHUNTING_PROXY) is of
// a kind this client can pin connections through. An unsupported proxy is an
// error rather than a silent direct connection: someone who configured a
// proxy does not want their traffic to bypass it.
func CheckProxy() error {
	p := netx.Settings().Proxy
	if p == nil {
		return nil
	}
	switch strings.ToLower(p.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return nil
	}
	return fmt.Errorf("unsupported proxy scheme %q (want http, https or socks5)", p.Scheme)
}

// NewClient returns a client pinned to b. timeout is in seconds and covers a
// whole request, body included.
func NewClient(b Base, timeout int) (*Client, error) {
	if err := CheckProxy(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 10
	}
	total := time.Duration(timeout) * time.Second
	handshake := 15 * time.Second
	if total < handshake {
		handshake = total
	}

	tr := &http.Transport{
		// Certificate errors are ignored on purpose: the certificate served
		// for an IP never matches the candidate hostname, and expired or
		// self-signed certificates are the norm on forgotten hosts.
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		TLSHandshakeTimeout: handshake,
		DisableKeepAlives:   true,
	}
	c := &Client{Base: b}

	dialer := &net.Dialer{Timeout: total}
	target := b.Addr()
	proxy := netx.Settings().Proxy
	var scheme string
	if proxy != nil {
		scheme = strings.ToLower(proxy.Scheme)
	}
	switch {
	case proxy == nil:
		// The address the transport asks for is "<candidate>:<port>". It is
		// ignored: every connection goes to the target.
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, "tcp", target)
			if err != nil {
				return nil, &dialError{err}
			}
			return conn, nil
		}
	case scheme == "http" || scheme == "https":
		// Through an HTTP proxy the tunnel to the target address is opened
		// here (CONNECT ip:port), and the transport then speaks TLS and
		// HTTP for the candidate inside it -- for plain HTTP targets too.
		// Go's own proxy support cannot be used: it derives what it asks
		// the proxy for from the request URL, i.e. it would have the proxy
		// resolve the candidate through DNS. Nor can the classic
		// "GET http://ip:port/" with a different Host header: a proxy must
		// replace the Host header of such a request with the host of its
		// request line (RFC 7230 5.4), so the target would never see the
		// candidate -- and every candidate would silently look like the
		// baseline. A proxy that refuses the tunnel fails loudly instead.
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return connectTunnel(ctx, dialer, proxy, target)
		}
	default: // socks5, socks5h
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return socks5Tunnel(ctx, dialer, proxy, target)
		}
	}

	c.hc = &http.Client{
		Timeout:       total,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// authority is what the Host header carries for host on this base: the bare
// name on the scheme's default port (as a browser sends it), "name:port"
// otherwise.
func (c *Client) authority(host string) string {
	if c.Base.defaultPort() {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, c.Base.Port)
}

func (c *Client) do(ctx context.Context, method, host string) (*http.Response, error) {
	if netx.Excluded(host) {
		return nil, fmt.Errorf("%w: %s", netx.ErrExcluded, host)
	}
	if err := netx.Wait(ctx, c.Base.IP); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, method, c.Base.Scheme+"://"+c.authority(host)+"/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", netx.UserAgent())
	for name, value := range netx.ExtraHeaders() {
		if strings.EqualFold(name, "Host") {
			continue
		}
		req.Header.Set(name, value)
	}
	return c.hc.Do(req)
}

const (
	// maxInspect is how much of a body is kept to look for the title and
	// for reflections of the requested hostname.
	maxInspect = 1 << 20
	// maxBody is where counting a body's length stops.
	maxBody = 16 << 20
)

// Get requests "/" for host on the client's base and fingerprints the
// answer.
func (c *Client) Get(ctx context.Context, host string) (*Response, error) {
	resp, err := c.do(ctx, http.MethodGet, host)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInspect))
	if err != nil {
		return nil, err
	}
	rest, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody-maxInspect))
	if err != nil {
		return nil, err
	}
	return fingerprint(host, resp.StatusCode, resp.Header, body, int64(len(body))+rest), nil
}

// Alive reports (as a nil error) whether the base answers HTTP at all when
// asked for host.
func (c *Client) Alive(ctx context.Context, host string) error {
	resp, err := c.do(ctx, http.MethodHead, host)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Close releases the client's connections.
func (c *Client) Close() { c.hc.CloseIdleConnections() }
