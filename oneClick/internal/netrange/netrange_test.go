package netrange

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

func TestMain(m *testing.M) {
	for _, k := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE"} {
		os.Unsetenv(k)
	}
	netx.Reload()
	os.Exit(m.Run())
}

// whoisServer answers every connection with reply and records the queries.
func whoisServer(t *testing.T, reply string) (addr string, queries func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				line, _ := bufio.NewReader(c).ReadString('\n')
				mu.Lock()
				got = append(got, strings.TrimRight(line, "\r\n"))
				mu.Unlock()
				_, _ = io.WriteString(c, reply)
			}(c)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func setVar(t *testing.T, p *string, v string) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestASNPrefixesRIPEstat(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"ok","data":{"resource":"13335","prefixes":[
			{"prefix":"2606:4700::/32","timelines":[]},
			{"prefix":"104.16.0.0/13"},
			{"prefix":"1.1.1.0/24"},
			{"prefix":"1.1.1.0/24"},
			{"prefix":"not-a-prefix"},
			{"prefix":"2400:cb00::/32"}]}}`)
	}))
	defer srv.Close()
	setVar(t, &RIPEstatURL, srv.URL+"/data/announced-prefixes/data.json")
	setVar(t, &RADBAddr, "127.0.0.1:1") // must not be needed

	for _, in := range []string{"AS13335", "13335", " as13335 "} {
		got, err := ASNPrefixes(context.Background(), in)
		if err != nil {
			t.Fatalf("ASNPrefixes(%q): %v", in, err)
		}
		want := []string{"1.1.1.0/24", "104.16.0.0/13", "2400:cb00::/32", "2606:4700::/32"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ASNPrefixes(%q) = %v, want %v", in, got, want)
		}
		if gotQuery != "resource=AS13335" {
			t.Errorf("query = %q, want resource=AS13335", gotQuery)
		}
	}
}

func TestASNPrefixesWhoisFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "maintenance", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	addr, queries := whoisServer(t, "route:      198.41.128.0/17\ndescr:      Example\norigin:     AS13335\n\n"+
		"route6:     2606:4700::/32\norigin:     AS13335\n\nroute:      198.41.128.0/17\norigin:     AS13335\n\n"+
		"ROUTE:   1.0.0.0/24\norigin: AS13335\n")
	setVar(t, &RIPEstatURL, srv.URL)
	setVar(t, &RADBAddr, addr)

	got, err := ASNPrefixes(context.Background(), "AS13335")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.0.0.0/24", "198.41.128.0/17", "2606:4700::/32"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if q := queries(); len(q) != 1 || q[0] != "-i origin AS13335" {
		t.Errorf("whois queries = %q, want one \"-i origin AS13335\"", q)
	}
}

func TestASNPrefixesFailures(t *testing.T) {
	if _, err := ASNPrefixes(context.Background(), "ASfoo"); err == nil {
		t.Error("invalid ASN: expected an error")
	}
	if _, err := ASNPrefixes(context.Background(), "0"); err == nil {
		t.Error("AS0: expected an error")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<html>not json</html>`)
	}))
	defer srv.Close()
	setVar(t, &RIPEstatURL, srv.URL)

	// RIPEstat unusable and RADB knows nothing: an error, not "no prefixes".
	addr, _ := whoisServer(t, "%  No entries found for the selected source(s).\n")
	setVar(t, &RADBAddr, addr)
	if got, err := ASNPrefixes(context.Background(), "64496"); err == nil {
		t.Errorf("expected an error, got %v", got)
	}

	// Both sources down.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	RADBAddr = dead
	if got, err := ASNPrefixes(context.Background(), "64496"); err == nil {
		t.Errorf("expected an error, got %v", got)
	}
}

func TestASNPrefixesEmptyAnswerIsNotAFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"status":"ok","data":{"prefixes":[]}}`)
	}))
	defer srv.Close()
	setVar(t, &RIPEstatURL, srv.URL)
	setVar(t, &RADBAddr, "127.0.0.1:1")
	got, err := ASNPrefixes(context.Background(), "64496")
	if err != nil || len(got) != 0 {
		t.Errorf("got %v, %v; want no prefixes and no error", got, err)
	}
}

func TestExpand(t *testing.T) {
	tests := []struct {
		name      string
		cidrs     []string
		max       int
		want      []string
		truncated bool
	}{
		{"slash30 skips network and broadcast", []string{"10.0.0.0/30"}, 10, []string{"10.0.0.1", "10.0.0.2"}, false},
		{"slash29", []string{"192.168.1.8/29"}, 100, []string{"192.168.1.9", "192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.14"}, false},
		{"slash31 keeps both", []string{"10.0.0.4/31"}, 10, []string{"10.0.0.4", "10.0.0.5"}, false},
		{"slash32", []string{"10.0.0.7/32"}, 10, []string{"10.0.0.7"}, false},
		{"bare address", []string{"10.0.0.9"}, 10, []string{"10.0.0.9"}, false},
		{"host bits are masked", []string{"10.0.0.2/30"}, 10, []string{"10.0.0.1", "10.0.0.2"}, false},
		{"dedupe across overlapping blocks", []string{"10.0.0.0/30", "10.0.0.1", "10.0.0.0/29"}, 100, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"}, false},
		{"ipv6 and junk ignored", []string{"2001:db8::/126", "::1", "nope", "", "300.1.1.1", "10.0.0.0/33", " 10.1.1.1 "}, 10, []string{"10.1.1.1"}, false},
		{"truncated at max", []string{"10.0.0.0/24"}, 3, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, true},
		{"exactly max is not truncated", []string{"10.0.0.0/30"}, 2, []string{"10.0.0.1", "10.0.0.2"}, false},
		{"max reached but the rest are duplicates", []string{"10.0.0.0/30", "10.0.0.1", "10.0.0.2/32"}, 2, []string{"10.0.0.1", "10.0.0.2"}, false},
		{"truncated by a later block", []string{"10.0.0.0/30", "10.0.1.1"}, 2, []string{"10.0.0.1", "10.0.0.2"}, true},
		{"top of the address space", []string{"255.255.255.252/30"}, 10, []string{"255.255.255.253", "255.255.255.254"}, false},
		{"nothing", nil, 10, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, truncated := Expand(tc.cidrs, tc.max)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ips = %v, want %v", got, tc.want)
			}
			if truncated != tc.truncated {
				t.Errorf("truncated = %v, want %v", truncated, tc.truncated)
			}
		})
	}
}

func TestExpandDefaultLimit(t *testing.T) {
	got, truncated := Expand([]string{"10.0.0.0/8"}, 0)
	if len(got) != DefaultMaxIPs || !truncated {
		t.Errorf("len = %d truncated = %v, want %d true", len(got), truncated, DefaultMaxIPs)
	}
	if got[0] != "10.0.0.1" {
		t.Errorf("first = %s", got[0])
	}
}

// tlsServer serves a certificate with the given subject CN and SANs and
// reports the SNI of each handshake.
func tlsServer(t *testing.T, cn string, sans []string) (addr string, sni func() []string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     sans,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			seen = append(seen, h.ServerName)
			mu.Unlock()
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func TestTLSNames(t *testing.T) {
	addr, sni := tlsServer(t, "*.Example.COM", []string{"*.example.com", "API.example.com", "example.com", "api.example.com", "*.dev.example.org"})
	got, err := TLSNames(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "api.example.com", "dev.example.org"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("names = %v, want %v", got, want)
	}
	if s := sni(); len(s) != 1 || s[0] != "" {
		t.Errorf("SNI seen by the server = %q, want one handshake without SNI", s)
	}
}

func TestTLSNamesDefaultCertificateOfHTTPTest(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	got, err := TLSNames(context.Background(), srv.Listener.Addr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"example.com"}) {
		t.Errorf("names = %v, want [example.com]", got)
	}
}

func TestTLSNamesErrors(t *testing.T) {
	if _, err := TLSNames(context.Background(), "no-port", time.Second); err == nil {
		t.Error("address without port: expected an error")
	}

	// A plain-text server cannot complete a handshake.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	if _, err := TLSNames(context.Background(), plain.Listener.Addr().String(), 2*time.Second); err == nil {
		t.Error("plain HTTP server: expected a handshake error")
	}

	// A server that never answers is cut off by the timeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	start := time.Now()
	if _, err := TLSNames(context.Background(), ln.Addr().String(), 300*time.Millisecond); err == nil {
		t.Error("silent server: expected a timeout error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("timeout not honoured: took %v", d)
	}
}

func TestTLSNamesExcluded(t *testing.T) {
	addr, sni := tlsServer(t, "secret.example.com", nil)
	file := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(file, []byte("127.0.0.0/8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netx.Reload() })
	t.Setenv("AUTOHUNTING_EXCLUDE", file)
	netx.Reload()

	names, err := TLSNames(context.Background(), addr, time.Second)
	if !errors.Is(err, netx.ErrExcluded) {
		t.Fatalf("err = %v, want one wrapping netx.ErrExcluded", err)
	}
	if names != nil {
		t.Errorf("names = %v, want nil", names)
	}
	if s := sni(); len(s) != 0 {
		t.Errorf("an excluded address was contacted (%d handshakes)", len(s))
	}
}

func TestPTR(t *testing.T) {
	old := lookupAddr
	t.Cleanup(func() { lookupAddr = old })

	var asked string
	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		asked = ip
		return []string{"One.One.One.One.", "one.one.one.one.", "ptr.example.net", " "}, nil
	}
	got := PTR(context.Background(), " 1.1.1.1 ")
	if want := []string{"one.one.one.one", "ptr.example.net"}; !reflect.DeepEqual(got, want) {
		t.Errorf("PTR = %v, want %v", got, want)
	}
	if asked != "1.1.1.1" {
		t.Errorf("looked up %q", asked)
	}

	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	if got := PTR(context.Background(), "192.0.2.1"); got != nil {
		t.Errorf("failed lookup: got %v, want nil", got)
	}

	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		t.Error("lookup must not run for something that is not an IP")
		return nil, nil
	}
	if got := PTR(context.Background(), "example.com"); got != nil {
		t.Errorf("non-IP input: got %v, want nil", got)
	}
}
