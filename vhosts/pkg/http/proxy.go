package http

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// The two tunnels below exist because the client pins every connection to
// the target address while requesting a different hostname. Go's own proxy
// support derives the address it asks the proxy for from the request URL --
// the candidate hostname -- which the proxy would then resolve through DNS,
// leaving the target. So the tunnel to the target's ip:port is opened here,
// and the transport speaks (TLS and) HTTP for the candidate inside it: what
// reaches the target is byte for byte what a direct connection would carry.

func proxyAddr(proxy *url.URL, defaultPort string) string {
	if proxy.Port() != "" {
		return proxy.Host
	}
	return net.JoinHostPort(proxy.Hostname(), defaultPort)
}

// guard bounds a tunnel handshake on conn: it must finish within the
// dialer's timeout, and it is torn down if ctx ends first. The deadline is
// what matters in practice -- the transport detaches the context it dials
// with from the request's deadline and cancellation, so without it a proxy
// that stalls mid-handshake would hold the connection (and a goroutine)
// forever. release reports whether ctx is still live; the caller clears the
// deadline once the tunnel is up.
func guard(ctx context.Context, d *net.Dialer, conn net.Conn) (release func() bool) {
	if d.Timeout > 0 {
		conn.SetDeadline(time.Now().Add(d.Timeout))
	}
	return context.AfterFunc(ctx, func() { conn.Close() })
}

// connectTunnel opens an HTTP CONNECT tunnel to target through proxy
// (http:// or https://).
func connectTunnel(ctx context.Context, d *net.Dialer, proxy *url.URL, target string) (net.Conn, error) {
	defaultPort := "80"
	if proxy.Scheme == "https" {
		defaultPort = "443"
	}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr(proxy, defaultPort))
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	release := guard(ctx, d, conn)
	fail := func(err error) (net.Conn, error) {
		release()
		conn.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("proxy CONNECT %s: %w", target, err)
	}

	if proxy.Scheme == "https" {
		// Same TLS settings the toolkit's own transport uses for the hop to
		// an https:// proxy.
		tc := tls.Client(conn, &tls.Config{ServerName: proxy.Hostname(), InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(err)
		}
		conn = tc
	}

	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if u := proxy.User; u != nil {
		pass, _ := u.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pass)) + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusOK {
		return fail(errors.New(resp.Status))
	}
	if !release() {
		conn.Close()
		return nil, ctx.Err()
	}
	conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// Bytes the proxy sent right behind its reply belong to the tunnel.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// socks5Tunnel opens a SOCKS5 CONNECT to target through proxy (RFC 1928,
// with RFC 1929 username/password authentication when the proxy URL carries
// credentials).
func socks5Tunnel(ctx context.Context, d *net.Dialer, proxy *url.URL, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks5: bad port %q", portStr)
	}

	conn, err := d.DialContext(ctx, "tcp", proxyAddr(proxy, "1080"))
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	release := guard(ctx, d, conn)
	fail := func(err error) (net.Conn, error) {
		release()
		conn.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("socks5 connect %s: %w", target, err)
	}

	user, pass := "", ""
	if u := proxy.User; u != nil {
		user = u.Username()
		pass, _ = u.Password()
	}
	methods := []byte{0x00} // no authentication
	if user != "" {
		methods = []byte{0x00, 0x02} // ... or username/password
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return fail(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:2]); err != nil {
		return fail(err)
	}
	if reply[0] != 0x05 {
		return fail(errors.New("not a SOCKS5 proxy"))
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			return fail(errors.New("credentials too long"))
		}
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(conn, reply[:2]); err != nil {
			return fail(err)
		}
		if reply[1] != 0x00 {
			return fail(errors.New("authentication rejected"))
		}
	default:
		return fail(errors.New("no acceptable authentication method"))
	}

	req := []byte{0x05, 0x01, 0x00} // version, CONNECT, reserved
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(append(req, 0x01), ip4...)
		} else {
			req = append(append(req, 0x04), ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(errors.New("hostname too long"))
		}
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}

	if _, err := io.ReadFull(conn, reply[:4]); err != nil {
		return fail(err)
	}
	if reply[1] != 0x00 {
		return fail(fmt.Errorf("refused (reply code %d)", reply[1]))
	}
	// Skip the bound address that follows.
	skip := 0
	switch reply[3] {
	case 0x01:
		skip = net.IPv4len
	case 0x04:
		skip = net.IPv6len
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return fail(err)
		}
		skip = int(n[0])
	default:
		return fail(errors.New("malformed reply"))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)+2); err != nil {
		return fail(err)
	}

	if !release() {
		conn.Close()
		return nil, ctx.Err()
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}
