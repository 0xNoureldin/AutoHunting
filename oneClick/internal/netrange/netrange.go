// Package netrange holds the ASN / CIDR helpers of the recon pipeline: the
// prefixes an autonomous system announces, CIDR expansion, and the two cheap
// ways of turning an IP back into names (certificate names and PTR records).
//
// ASNPrefixes and PTR talk to third parties (RIPEstat, RADB, the DNS
// resolver). TLSNames connects to the target, so it goes through netx.
package netrange

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

var (
	// RIPEstatURL is the RIPEstat "announced-prefixes" data call. The
	// "resource=AS<n>" query parameter is appended to it.
	RIPEstatURL = "https://stat.ripe.net/data/announced-prefixes/data.json"

	// RADBAddr is the whois server (host:port) asked for route objects when
	// RIPEstat cannot be used.
	RADBAddr = "whois.radb.net:43"
)

// DefaultMaxIPs is the limit Expand applies when it is called with max <= 0:
// an unbounded expansion of a short prefix would not fit in memory.
const DefaultMaxIPs = 1 << 16

const (
	lookupTimeout  = 20 * time.Second
	defaultTLSWait = 10 * time.Second
	ptrTimeout     = 5 * time.Second
	maxWhoisReply  = 16 << 20
	maxRIPEReply   = 32 << 20
)

// lookupAddr is the reverse lookup PTR uses; tests replace it.
var lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}

// ASNPrefixes returns the IPv4 and IPv6 prefixes announced by asn ("AS13335"
// or "13335"), IPv4 first, each family sorted. RIPEstat is asked first; when
// it fails, the route/route6 objects RADB holds for the origin are used
// instead (registered routes, which is the closest whois gets to
// "announced").
func ASNPrefixes(ctx context.Context, asn string) ([]string, error) {
	n, err := parseASN(asn)
	if err != nil {
		return nil, err
	}
	prefixes, rerr := ripestatPrefixes(ctx, n)
	if rerr == nil {
		return prefixes, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("netrange: AS%d: %w", n, err)
	}
	prefixes, werr := radbPrefixes(ctx, n)
	if werr != nil {
		return nil, fmt.Errorf("netrange: AS%d: ripestat: %v; radb: %w", n, rerr, werr)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("netrange: AS%d: ripestat: %w; radb has no route objects for it", n, rerr)
	}
	return prefixes, nil
}

func parseASN(asn string) (uint32, error) {
	s := strings.ToUpper(strings.TrimSpace(asn))
	s = strings.TrimSpace(strings.TrimPrefix(s, "AS"))
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("netrange: %q is not an AS number", asn)
	}
	return uint32(n), nil
}

func ripestatPrefixes(ctx context.Context, asn uint32) ([]string, error) {
	sep := "?"
	if strings.Contains(RIPEstatURL, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, RIPEstatURL+sep+"resource=AS"+strconv.FormatUint(uint64(asn), 10), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: lookupTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRIPEReply))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Status string `json:"status"`
		Data   *struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if doc.Data == nil || (doc.Status != "" && doc.Status != "ok") {
		return nil, fmt.Errorf("unexpected answer (status %q)", doc.Status)
	}
	raw := make([]string, 0, len(doc.Data.Prefixes))
	for _, p := range doc.Data.Prefixes {
		raw = append(raw, p.Prefix)
	}
	return normalizePrefixes(raw), nil
}

func radbPrefixes(ctx context.Context, asn uint32) ([]string, error) {
	reply, err := whoisQuery(ctx, RADBAddr, "-i origin AS"+strconv.FormatUint(uint64(asn), 10))
	if err != nil {
		return nil, err
	}
	var raw []string
	for _, line := range strings.Split(reply, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "route", "route6":
			raw = append(raw, strings.TrimSpace(value))
		}
	}
	return normalizePrefixes(raw), nil
}

// whoisQuery sends one query line to a whois server and returns the reply.
func whoisQuery(ctx context.Context, addr, query string) (string, error) {
	d := net.Dialer{Timeout: lookupTimeout / 2}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline := time.Now().Add(lookupTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxWhoisReply))
	if err != nil && len(data) == 0 {
		if cerr := ctx.Err(); cerr != nil {
			return "", cerr
		}
		return "", err
	}
	return string(data), nil
}

// normalizePrefixes validates, canonicalises and dedupes prefixes; IPv4
// comes first, each family ordered by address then prefix length.
func normalizePrefixes(raw []string) []string {
	type prefix struct {
		ip   net.IP
		ones int
		v6   bool
		text string
	}
	seen := map[string]bool{}
	var list []prefix
	for _, r := range raw {
		_, n, err := net.ParseCIDR(strings.TrimSpace(r))
		if err != nil {
			continue
		}
		text := n.String()
		if seen[text] {
			continue
		}
		seen[text] = true
		ones, _ := n.Mask.Size()
		list = append(list, prefix{ip: n.IP.To16(), ones: ones, v6: n.IP.To4() == nil, text: text})
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.v6 != b.v6 {
			return !a.v6
		}
		if c := bytes.Compare(a.ip, b.ip); c != 0 {
			return c < 0
		}
		return a.ones < b.ones
	})
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, p.text)
	}
	return out
}

// Expand lists the IPv4 addresses of cidrs (a bare IPv4 address counts as a
// /32), in input order and without duplicates. The network and broadcast
// addresses are left out for /30 and larger blocks; /31 and /32 are listed
// in full. IPv6 and unparsable entries are ignored. At most max addresses
// are returned (DefaultMaxIPs when max <= 0); truncated reports that more
// were available.
func Expand(cidrs []string, max int) (ips []string, truncated bool) {
	if max <= 0 {
		max = DefaultMaxIPs
	}
	seen := map[uint32]struct{}{}
	for _, c := range cidrs {
		first, last, ok := ipv4Range(strings.TrimSpace(c))
		if !ok {
			continue
		}
		for v := uint64(first); v <= uint64(last); v++ {
			addr := uint32(v)
			if _, dup := seen[addr]; dup {
				continue
			}
			if len(ips) >= max {
				return ips, true
			}
			seen[addr] = struct{}{}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], addr)
			ips = append(ips, net.IP(b[:]).String())
		}
	}
	return ips, false
}

// ipv4Range returns the first and last host address of an IPv4 CIDR or
// address.
func ipv4Range(c string) (first, last uint32, ok bool) {
	if c == "" {
		return 0, 0, false
	}
	if !strings.Contains(c, "/") {
		ip := net.ParseIP(c)
		if ip == nil || strings.Contains(c, ":") {
			return 0, 0, false
		}
		v4 := ip.To4()
		if v4 == nil {
			return 0, 0, false
		}
		v := binary.BigEndian.Uint32(v4)
		return v, v, true
	}
	_, n, err := net.ParseCIDR(c)
	if err != nil || strings.Contains(c, ":") {
		return 0, 0, false
	}
	ones, bits := n.Mask.Size()
	v4 := n.IP.To4()
	if v4 == nil || bits != 32 {
		return 0, 0, false
	}
	start := uint64(binary.BigEndian.Uint32(v4))
	end := start + (uint64(1) << (32 - ones)) - 1
	if ones <= 30 {
		start++
		end--
	}
	return uint32(start), uint32(end), true
}

// TLSNames connects to addr ("ip:port"), completes a TLS handshake without
// SNI and without certificate verification, and returns the names of the
// certificate the server presents by default: the subject common name
// followed by the DNS SANs, lower-cased, deduplicated, with a leading "*."
// removed. The connection goes through netx: an excluded address fails with
// an error wrapping netx.ErrExcluded, and the per-host rate limit applies.
func TLSNames(ctx context.Context, addr string, timeout time.Duration) ([]string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("netrange: %q: %w", addr, err)
	}
	if netx.Excluded(host) {
		return nil, fmt.Errorf("netrange: %s: %w", addr, netx.ErrExcluded)
	}
	if timeout <= 0 {
		timeout = defaultTLSWait
	}
	if err := netx.Wait(ctx, host); err != nil {
		return nil, fmt.Errorf("netrange: %s: %w", addr, err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := netx.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("netrange: %s: %w", addr, err)
	}
	defer conn.Close()
	// No ServerName: the point is the certificate the address serves when
	// it is asked for nothing in particular. Verification is off and old
	// protocol versions are accepted because only the names are read.
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("netrange: %s: tls handshake: %w", addr, err)
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("netrange: %s: %w", addr, errNoCertificate)
	}
	leaf := certs[0]
	var names []string
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		name = strings.TrimSuffix(strings.TrimPrefix(name, "*."), ".")
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	add(leaf.Subject.CommonName)
	for _, n := range leaf.DNSNames {
		add(n)
	}
	return names, nil
}

var errNoCertificate = errors.New("server sent no certificate")

// PTR returns the reverse DNS names of ip, lower-cased and without the
// trailing dot. It returns nil when there are none or the lookup fails. The
// query goes to the system resolver, not to the target.
func PTR(ctx context.Context, ip string) []string {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return nil
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ptrTimeout)
		defer cancel()
	}
	raw, err := lookupAddr(ctx, ip)
	if err != nil {
		return nil
	}
	var names []string
	seen := map[string]bool{}
	for _, n := range raw {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		names = append(names, n)
	}
	return names
}
