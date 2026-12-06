package zonetransfer

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const testZone = "example.test"

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("bad test record %q: %v", s, err)
	}
	return r
}

// zoneRecords is a zone as an AXFR hands it over: SOA first and last.
func zoneRecords(t *testing.T) []dns.RR {
	t.Helper()
	soa := "example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 1 3600 600 86400 300"
	lines := []string{
		soa,
		"example.test. 300 IN NS ns1.example.test.",
		"example.test. 300 IN NS ns2.dns-provider.test.", // out-of-zone target
		"example.test. 300 IN MX 10 mail.example.test.",  // in-zone target without a record of its own
		"example.test. 300 IN MX 20 mx.mailhost.test.",   // out-of-zone target
		"www.example.test. 300 IN A 192.0.2.1",
		"api.example.test. 300 IN AAAA 2001:db8::1",
		"blog.example.test. 300 IN CNAME hosting.example.test.",
		"shop.example.test. 300 IN CNAME shops.evil-example.test.", // target only LOOKS like it is under the zone
		"*.dev.example.test. 300 IN A 192.0.2.2",
		"_sip._tcp.voip.example.test. 300 IN SRV 10 5 5060 sipserver.example.test.",
		"_dmarc.example.test. 300 IN TXT \"v=DMARC1; p=none\"",
		"txtonly.example.test. 300 IN TXT \"a name that only has a TXT record\"",
		"7.rev.example.test. 300 IN PTR ptrhost.example.test.",
		"deep.a.b.example.test. 300 IN A 192.0.2.3",
		"Upper.Example.Test. 300 IN A 192.0.2.4",
		"host.evil-example.test. 300 IN A 192.0.2.66", // a hostile server slipping in a foreign name
		soa,
	}
	out := make([]dns.RR, 0, len(lines))
	for _, l := range lines {
		out = append(out, mustRR(t, l))
	}
	return out
}

var wantNames = []string{
	"7.rev.example.test",
	"api.example.test",
	"blog.example.test",
	"deep.a.b.example.test",
	"dev.example.test",
	"hosting.example.test",
	"mail.example.test",
	"ns1.example.test",
	"ptrhost.example.test",
	"shop.example.test",
	"sipserver.example.test",
	"txtonly.example.test",
	"upper.example.test",
	"voip.example.test",
	"www.example.test",
}

// startTCPServer runs a DNS server over TCP on the given listener.
func startTCPServer(t *testing.T, ln net.Listener, handler dns.HandlerFunc) {
	t.Helper()
	srv := &dns.Server{Listener: ln, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
}

// openHandler answers AXFR with records and counts the transfers.
func openHandler(records []dns.RR, transfers *atomic.Int32) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) != 1 || r.Question[0].Qtype != dns.TypeAXFR {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			_ = w.WriteMsg(m)
			return
		}
		transfers.Add(1)
		ch := make(chan *dns.Envelope)
		tr := new(dns.Transfer)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tr.Out(w, r, ch)
		}()
		// Two messages, like a real server splitting a zone.
		half := len(records) / 2
		ch <- &dns.Envelope{RR: records[:half]}
		ch <- &dns.Envelope{RR: records[half:]}
		close(ch)
		wg.Wait()
		_ = w.Close()
	}
}

// refusingHandler answers every query, AXFR included, with REFUSED.
func refusingHandler(queries *atomic.Int32) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		queries.Add(1)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(m)
	}
}

// listenLoopback returns TCP listeners on the same port of several loopback
// addresses, so name servers with different addresses can share the single
// port a transferer contacts.
func listenLoopback(t *testing.T, ips ...string) ([]net.Listener, string) {
	t.Helper()
	for attempt := 0; attempt < 20; attempt++ {
		first, err := net.Listen("tcp", net.JoinHostPort(ips[0], "0"))
		if err != nil {
			t.Skipf("cannot listen on %s: %v", ips[0], err)
		}
		_, port, _ := net.SplitHostPort(first.Addr().String())
		listeners := []net.Listener{first}
		ok := true
		for _, ip := range ips[1:] {
			ln, err := net.Listen("tcp", net.JoinHostPort(ip, port))
			if err != nil {
				ok = false
				break
			}
			listeners = append(listeners, ln)
		}
		if ok {
			t.Cleanup(func() {
				for _, ln := range listeners {
					ln.Close()
				}
			})
			return listeners, port
		}
		for _, ln := range listeners {
			ln.Close()
		}
	}
	t.Skip("could not get the same free port on every loopback address")
	return nil, ""
}

func fixedNS(nss ...string) func(context.Context, string) ([]string, error) {
	return func(context.Context, string) ([]string, error) { return nss, nil }
}

func fixedIPs(table map[string][]string) func(context.Context, string) ([]string, error) {
	return func(_ context.Context, host string) ([]string, error) {
		ips, ok := table[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return ips, nil
	}
}

// One pass: every name server is asked once, and the names come from every
// record type -- owner names plus the in-zone targets of CNAME, MX, NS, SRV
// and PTR records -- with the suffix checked on a label boundary.
func TestTransferSinglePassCollectsEveryRecordType(t *testing.T) {
	lns, port := listenLoopback(t, "127.0.0.1", "127.0.0.3")
	var transfers, refused atomic.Int32
	startTCPServer(t, lns[0], openHandler(zoneRecords(t), &transfers))
	startTCPServer(t, lns[1], refusingHandler(&refused))

	tr := &transferer{
		lookupNS: fixedNS("ns1.example.test.", "NS2.example.test.", "ns3.example.test.", "ns1.example.test."),
		lookupIP: fixedIPs(map[string][]string{
			// Nothing listens on 127.0.0.2: the second address is tried.
			"ns1.example.test": {"127.0.0.2", "127.0.0.1"},
			"ns2.example.test": {"127.0.0.3"},
			// ns3 does not resolve.
		}),
		port:    port,
		timeout: 2 * time.Second,
	}
	res, err := tr.transfer("Example.Test.")
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}

	if !reflect.DeepEqual(res.Names, wantNames) {
		t.Fatalf("Names =\n  %v\nwant\n  %v", res.Names, wantNames)
	}
	if want := []string{"ns1.example.test", "ns2.example.test", "ns3.example.test"}; !reflect.DeepEqual(res.NameServers, want) {
		t.Fatalf("NameServers = %v, want %v", res.NameServers, want)
	}
	if want := []string{"ns1.example.test"}; !reflect.DeepEqual(res.Open, want) {
		t.Fatalf("Open = %v, want %v", res.Open, want)
	}
	if want := len(zoneRecords(t)); res.Records != want {
		t.Fatalf("Records = %d, want %d", res.Records, want)
	}
	// The zone used to be transferred twice (once to see whether it is
	// allowed, once more to read it).
	if n := transfers.Load(); n != 1 {
		t.Fatalf("the open name server served %d transfers, want exactly 1", n)
	}
	if n := refused.Load(); n != 1 {
		t.Fatalf("the refusing name server was asked %d times, want exactly 1", n)
	}
}

func TestTransferRefusedEverywhere(t *testing.T) {
	lns, port := listenLoopback(t, "127.0.0.1")
	var refused atomic.Int32
	startTCPServer(t, lns[0], refusingHandler(&refused))

	tr := &transferer{
		lookupNS: fixedNS("ns1.example.test."),
		lookupIP: fixedIPs(map[string][]string{"ns1.example.test": {"127.0.0.1"}}),
		port:     port,
		timeout:  2 * time.Second,
	}
	res, err := tr.transfer(testZone)
	if err != nil {
		t.Fatalf("a refused transfer is the normal case, not an error: %v", err)
	}
	if len(res.Names) != 0 || len(res.Open) != 0 || res.Records != 0 {
		t.Fatalf("got %+v, want an empty result", res)
	}
	if len(res.NameServers) != 1 {
		t.Fatalf("NameServers = %v, want the one that was tried", res.NameServers)
	}
}

// A name server that accepts the connection (or silently drops TCP/53) and
// never answers must cost one timeout, not minutes.
func TestTransferSilentNameServerCostsOneTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	defer ln.Close()
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c) // held open, never answered
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	tr := &transferer{
		lookupNS: fixedNS("ns1.example.test.", "ns2.example.test."),
		lookupIP: fixedIPs(map[string][]string{
			"ns1.example.test": {"127.0.0.1"},
			"ns2.example.test": {"127.0.0.1"},
		}),
		port:    port,
		timeout: 300 * time.Millisecond,
	}
	start := time.Now()
	res, err := tr.transfer(testZone)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	if len(res.Open) != 0 || len(res.Names) != 0 {
		t.Fatalf("got %+v, want nothing from a silent server", res)
	}
	// Both name servers are tried in parallel: about one timeout in total.
	if elapsed > 2*time.Second {
		t.Fatalf("took %s with a 300ms timeout: the silent name servers were not tried in parallel, or more than once", elapsed)
	}
}

// The caller's timeout is the tool's HTTP budget (oneClick passes 300s).
func TestCapTimeout(t *testing.T) {
	for seconds, want := range map[int]time.Duration{
		300: 10 * time.Second,
		60:  10 * time.Second,
		10:  10 * time.Second,
		4:   4 * time.Second,
		0:   10 * time.Second,
		-1:  10 * time.Second,
	} {
		if got := capTimeout(seconds); got != want {
			t.Errorf("capTimeout(%d) = %s, want %s", seconds, got, want)
		}
	}
}

// What arrived before a transfer broke off is still real.
func TestTransferKeepsPartialResults(t *testing.T) {
	lns, port := listenLoopback(t, "127.0.0.1")
	records := zoneRecords(t)
	startTCPServer(t, lns[0], func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = records[:7] // SOA first, no closing SOA
		_ = w.WriteMsg(m)
		_ = w.Close()
	})

	tr := &transferer{
		lookupNS: fixedNS("ns1.example.test."),
		lookupIP: fixedIPs(map[string][]string{"ns1.example.test": {"127.0.0.1"}}),
		port:     port,
		timeout:  time.Second,
	}
	res, err := tr.transfer(testZone)
	if err != nil {
		t.Fatalf("transfer: %v", err)
	}
	want := []string{"api.example.test", "mail.example.test", "ns1.example.test", "www.example.test"}
	if !reflect.DeepEqual(res.Names, want) {
		t.Fatalf("Names = %v, want %v", res.Names, want)
	}
	if len(res.Open) != 1 || res.Records != 7 {
		t.Fatalf("Open = %v, Records = %d; want the name server counted as open with 7 records", res.Open, res.Records)
	}
}

func TestTransferNSLookupFailures(t *testing.T) {
	never := func(context.Context, string) ([]string, error) {
		t.Error("no address lookup expected when there is no name server")
		return nil, nil
	}

	// No NS records at this name: nothing to do, not an error.
	tr := &transferer{
		lookupNS: func(context.Context, string) ([]string, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "app.example.test", IsNotFound: true}
		},
		lookupIP: never, port: "53", timeout: time.Second,
	}
	res, err := tr.transfer("app.example.test")
	if err != nil || len(res.NameServers) != 0 || len(res.Names) != 0 {
		t.Fatalf("got %+v, %v; want an empty result and no error", res, err)
	}

	// The resolver itself failing is an error worth reporting.
	tr.lookupNS = func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{Err: "i/o timeout", Name: testZone, IsTimeout: true}
	}
	if _, err := tr.transfer(testZone); err == nil {
		t.Fatal("a failing NS lookup must be reported as an error")
	} else if !errors.As(err, new(*net.DNSError)) {
		t.Fatalf("the cause should be kept, got %v", err)
	}

	if _, err := tr.transfer("  "); err == nil {
		t.Fatal("an empty zone name must be rejected")
	}
}

func TestPickAddrs(t *testing.T) {
	got := pickAddrs([]string{"2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2", "192.0.2.3"})
	if want := []string{"192.0.2.1", "192.0.2.2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("pickAddrs = %v, want %v (IPv4 first, at most %d)", got, want, maxAddrsPerNS)
	}
	got = pickAddrs([]string{"2001:db8::1", "192.0.2.1"})
	if want := []string{"192.0.2.1", "2001:db8::1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("pickAddrs = %v, want %v", got, want)
	}
}

func TestInZoneName(t *testing.T) {
	for name, want := range map[string]string{
		"www.example.com.":                    "www.example.com",
		"WWW.Example.COM":                     "www.example.com",
		"a.b.example.com.":                    "a.b.example.com",
		"example.com.":                        "", // the apex is not a subdomain
		"evil-example.com.":                   "", // string suffix, but not on a label boundary
		"www.evil-example.com.":               "",
		"example.com.attacker.test.":          "",
		"notexample.com.":                     "",
		"*.dev.example.com.":                  "dev.example.com",
		"*.example.com.":                      "",
		"_dmarc.example.com.":                 "",
		"_sip._tcp.voip.example.com.":         "voip.example.com",
		"selector._domainkey.example.com":     "",
		"selector._domainkey.dev.example.com": "dev.example.com",
		"":                                    "",
	} {
		if got := inZoneName(name, "example.com"); got != want {
			t.Errorf("inZoneName(%q) = %q, want %q", name, got, want)
		}
	}
}
