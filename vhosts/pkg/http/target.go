package http

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zomaxsec/vhoster/pkg/netx"
)

// Target is one line of the targets file:
//
//	<target>[ <zone>[,<zone>...]]
//
// where <target> is an IP, a hostname, "ip:port" or a full base URL
// "scheme://ip:port".
type Target struct {
	// Name is the first field of the line exactly as given. It is the key
	// results are reported under.
	Name string
	// Scheme is "http" or "https" when the line gave a full base URL, ""
	// otherwise.
	Scheme string
	// Host is the IP literal or hostname, lowercase, without brackets.
	Host string
	// Port is "" when the line gave none (the default ports are probed).
	Port string
	// Zones restricts the candidates tested against this target to names
	// equal to or under one of them. Empty means every candidate.
	Zones []string
}

// ParseTarget parses one non-blank, non-comment line of the targets file.
func ParseTarget(line string) (Target, error) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return Target{}, errors.New("empty target")
	}
	t := Target{Name: fields[0]}
	spec := fields[0]

	switch {
	case strings.Contains(spec, "://"):
		u, err := url.Parse(spec)
		if err != nil {
			return Target{}, fmt.Errorf("invalid target %q: %w", spec, err)
		}
		t.Scheme = strings.ToLower(u.Scheme)
		if t.Scheme != "http" && t.Scheme != "https" {
			return Target{}, fmt.Errorf("invalid target %q: scheme must be http or https", spec)
		}
		t.Host = u.Hostname()
		t.Port = u.Port()
		if t.Port == "" {
			t.Port = "80"
			if t.Scheme == "https" {
				t.Port = "443"
			}
		}
	case strings.Contains(spec, "/"):
		return Target{}, fmt.Errorf("invalid target %q: expected an IP, a hostname, ip:port or scheme://ip:port", spec)
	case net.ParseIP(strings.Trim(spec, "[]")) != nil:
		// A bare IPv4/IPv6 literal (net.SplitHostPort would misread the
		// colons of an IPv6 address as a port separator).
		t.Host = strings.Trim(spec, "[]")
	default:
		if h, p, err := net.SplitHostPort(spec); err == nil {
			t.Host, t.Port = h, p
		} else {
			t.Host = spec
		}
	}

	t.Host = strings.ToLower(strings.TrimSuffix(t.Host, "."))
	if t.Host == "" || strings.ContainsAny(t.Host, " \t@?#") {
		return Target{}, fmt.Errorf("invalid target %q: no usable host", spec)
	}
	if t.Port != "" {
		if n, err := strconv.Atoi(t.Port); err != nil || n < 1 || n > 65535 {
			return Target{}, fmt.Errorf("invalid target %q: bad port %q", spec, t.Port)
		}
	}

	seen := map[string]struct{}{}
zones:
	for _, f := range fields[1:] {
		for _, z := range strings.Split(f, ",") {
			if strings.HasPrefix(z, "#") {
				break zones // trailing comment
			}
			z = NormalizeZone(z)
			if z == "" {
				continue
			}
			if _, dup := seen[z]; dup {
				continue
			}
			seen[z] = struct{}{}
			t.Zones = append(t.Zones, z)
		}
	}
	return t, nil
}

// NormalizeZone lowercases a zone and strips a wildcard prefix, a leading
// dot and the trailing root dot ("*.Example.com." -> "example.com").
func NormalizeZone(z string) string {
	z = strings.ToLower(strings.TrimSpace(z))
	z = strings.TrimPrefix(z, "*")
	z = strings.TrimPrefix(z, ".")
	return strings.TrimSuffix(z, ".")
}

// InZones reports whether host is equal to or under one of zones.
func InZones(host string, zones []string) bool {
	for _, z := range zones {
		if host == z || strings.HasSuffix(host, "."+z) {
			return true
		}
	}
	return false
}

// Accepts reports whether candidate should be tested against t: always when
// t has no zones, otherwise only when candidate is equal to or under one of
// them.
func (t Target) Accepts(candidate string) bool {
	return len(t.Zones) == 0 || InZones(candidate, t.Zones)
}

// Resolve returns the address literal connections to t are dialed to. An IP
// target is its own answer; a hostname is looked up ONCE (honouring the
// toolkit's AUTOHUNTING_RESOLVE overrides first) and the scan stays pinned
// to that one address, so a round-robin DNS name cannot spread the baseline
// and the candidates over different servers.
func (t Target) Resolve(ctx context.Context, timeout time.Duration) (string, error) {
	if ip := net.ParseIP(t.Host); ip != nil {
		return ip.String(), nil
	}
	if ip, ok := netx.Override(t.Host); ok {
		return ip, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, t.Host)
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if a.IP.To4() != nil {
			return a.IP.String(), nil
		}
	}
	if len(addrs) > 0 {
		return addrs[0].IP.String(), nil
	}
	return "", fmt.Errorf("no address for %s", t.Host)
}

// Base is one web endpoint of a target: the scheme spoken and the address
// every connection is dialed to, whatever hostname is being requested.
type Base struct {
	Scheme string // "http" or "https"
	IP     string // address literal
	Port   string
}

// Addr is the "ip:port" connections are dialed to.
func (b Base) Addr() string { return net.JoinHostPort(b.IP, b.Port) }

// String renders the base as "scheme://ip:port".
func (b Base) String() string { return b.Scheme + "://" + b.Addr() }

func (b Base) defaultPort() bool {
	return (b.Scheme == "https" && b.Port == "443") || (b.Scheme == "http" && b.Port == "80")
}

// Bases lists the endpoints of t to try, best first, dialing ip:
//
//   - a full base URL is the only candidate;
//   - "ip:port" is tried as https then http (http first on port 80);
//   - otherwise https://ip:443, then http://ip:80, then every remaining port
//     of ports (DefaultPorts when empty) as https then http.
//
// https://:443 comes before http://:80 because a server that redirects all
// plain HTTP to HTTPS answers every Host header identically on port 80:
// each candidate would look exactly like the baseline and nothing would
// ever be found.
func (t Target) Bases(ip string, ports []string) []Base {
	if t.Scheme != "" {
		return []Base{{Scheme: t.Scheme, IP: ip, Port: t.Port}}
	}
	if t.Port != "" {
		if t.Port == "80" {
			return []Base{{"http", ip, t.Port}, {"https", ip, t.Port}}
		}
		return []Base{{"https", ip, t.Port}, {"http", ip, t.Port}}
	}
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	listed := map[string]bool{}
	for _, p := range ports {
		listed[p] = true
	}
	var out []Base
	if listed["443"] {
		out = append(out, Base{"https", ip, "443"})
	}
	if listed["80"] {
		out = append(out, Base{"http", ip, "80"})
	}
	done := map[string]bool{"443": true, "80": true}
	for _, p := range ports {
		if done[p] {
			continue
		}
		done[p] = true
		out = append(out, Base{"https", ip, p}, Base{"http", ip, p})
	}
	return out
}
