package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func listenLocal(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestPortStateSweepAndHTTPPorts(t *testing.T) {
	open := listenLocal(t)
	s := newPortState()
	covered, found := s.sweep(context.Background(), []string{"127.0.0.1", "not-an-ip"}, []int{open, 1}, 4)
	if covered != 1 || found != 1 {
		t.Fatalf("covered=%d found=%d, want 1/1", covered, found)
	}
	// A second sweep has nothing new to look at.
	if covered, _ := s.sweep(context.Background(), []string{"127.0.0.1"}, []int{open}, 4); covered != 0 {
		t.Errorf("address swept twice")
	}
	ports, known := s.httpPortsFor([]string{"127.0.0.1"})
	if !known || len(ports) != 1 || ports[0] != open {
		t.Errorf("httpPortsFor = %v known=%v", ports, known)
	}
	if _, known := s.httpPortsFor([]string{"198.51.100.9"}); known {
		t.Error("an address that was never swept must report no port information")
	}

	// Non-HTTP services are not handed to the HTTP probe.
	s.add("127.0.0.1", 22, 3306, 9200)
	ports, _ = s.httpPortsFor([]string{"127.0.0.1"})
	for _, p := range ports {
		if p == 22 || p == 3306 {
			t.Errorf("port %d should not be probed over HTTP", p)
		}
	}
}

func TestPortStateFullScanSkipsCDNAndTarpits(t *testing.T) {
	open := listenLocal(t)
	s := newPortState()
	var live []string
	scanned, found, tarpits := s.fullScan(context.Background(), []string{"127.0.0.1", "104.16.1.1"}, []int{open, 1}, 4,
		func(ip string, port int) { live = append(live, ip) })
	if scanned != 1 || found != 1 || len(tarpits) != 0 || len(live) != 1 {
		t.Fatalf("scanned=%d found=%d tarpits=%v live=%v (the Cloudflare address must be skipped)", scanned, found, tarpits, live)
	}
}

func TestPortReport(t *testing.T) {
	s := newPortState()
	s.add("198.51.100.7", 22, 80, 443, 8443, 9200)
	s.add("198.51.100.8", 6379)
	s.add("198.51.100.9", 8080)
	byHost, byIP, total := s.portReport(map[string][]string{"198.51.100.7": {"b.example.com", "a.example.com"}})
	if total != 7 {
		t.Errorf("total = %d", total)
	}
	if got := strings.Join(byHost, " "); got != "198.51.100.8:6379 a.example.com:22 a.example.com:9200 b.example.com:22 b.example.com:9200" {
		t.Errorf("byHost = %q (80/443/8080/8443 are not notable)", got)
	}
	if len(byIP) != 3 || !strings.Contains(byIP[0], "a.example.com,b.example.com") {
		t.Errorf("byIP = %v", byIP)
	}
}

func TestPortScanStatus(t *testing.T) {
	for _, c := range []struct {
		enabled, all bool
		spec, want   string
	}{
		{false, false, "", "off"},
		{true, false, "", "on (top 100 ports)"},
		{true, true, "", "on (all 65535 ports)"},
		{true, true, "80,443", "on (ports: 80,443)"},
	} {
		if got := portScanStatus(c.enabled, c.all, c.spec); got != c.want {
			t.Errorf("portScanStatus(%v,%v,%q) = %q, want %q", c.enabled, c.all, c.spec, got, c.want)
		}
	}
	if ports, err := portScanPorts(false, "443,80"); err != nil || len(ports) != 2 {
		t.Errorf("portScanPorts = %v, %v", ports, err)
	}
	if ports, _ := portScanPorts(true, ""); len(ports) != 65535 {
		t.Errorf("all ports = %d", len(ports))
	}
}

func TestNetworkFakesConnects(t *testing.T) {
	orig := selfTestDial
	t.Cleanup(func() { selfTestDial = orig })

	selfTestDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	if fake, _ := networkFakesConnects(context.Background(), time.Second); fake {
		t.Error("a normal network reported as faking connects")
	}
	selfTestDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == fakeConnectProbes[1] {
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if fake, addr := networkFakesConnects(context.Background(), time.Second); !fake || addr != fakeConnectProbes[1] {
		t.Errorf("fake = %v (%s); want true for %s", fake, addr, fakeConnectProbes[1])
	}
}

func TestSweepLooksLikeTarpit(t *testing.T) {
	for _, c := range []struct {
		found, swept int
		want         bool
	}{{29, 29, true}, {20, 29, true}, {5, 29, false}, {2, 2, false}, {4, 4, false}} {
		if got := sweepLooksLikeTarpit(c.found, c.swept); got != c.want {
			t.Errorf("%d of %d: %v, want %v", c.found, c.swept, got, c.want)
		}
	}
}
