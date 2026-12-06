package main

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// fakeDNS serves a tiny zone on 127.0.0.1 (UDP) for resolver tests.
func fakeDNS(t *testing.T, handler func(q dns.Question, m *dns.Msg)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		handler(r.Question[0], m)
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestResolverChainDanglingAndServfail(t *testing.T) {
	addr := fakeDNS(t, func(q dns.Question, m *dns.Msg) {
		name := strings.ToLower(q.Name)
		switch {
		case name == "www.example.test." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer,
				rr(t, "www.example.test. 60 IN CNAME edge.example.test."),
				rr(t, "edge.example.test. 60 IN CNAME d111.cloudfront.net."),
				rr(t, "d111.cloudfront.net. 60 IN A 13.32.0.10"))
		case name == "www.example.test." && q.Qtype == dns.TypeAAAA:
			m.Answer = append(m.Answer, rr(t, "www.example.test. 60 IN CNAME edge.example.test."))
		case name == "old.example.test.":
			// The alias exists, its target does not: NXDOMAIN with the CNAME
			// in the answer section.
			m.Rcode = dns.RcodeNameError
			m.Answer = append(m.Answer, rr(t, "old.example.test. 60 IN CNAME gone.azurewebsites.net."))
		case name == "quiet.example.test." && q.Qtype == dns.TypeA:
			// Resolvers that answer NOERROR for the alias only.
			m.Answer = append(m.Answer, rr(t, "quiet.example.test. 60 IN CNAME missing.github.io."))
		case name == "missing.github.io.":
			m.Rcode = dns.RcodeNameError
		case name == "lame.example.test.":
			m.Rcode = dns.RcodeServerFailure
		case name == "v6.example.test." && q.Qtype == dns.TypeAAAA:
			m.Answer = append(m.Answer, rr(t, "v6.example.test. 60 IN AAAA 2001:db8::7"))
		case name == "v6.example.test.":
		case name == "example.test." && q.Qtype == dns.TypeNS:
			m.Answer = append(m.Answer, rr(t, "example.test. 60 IN NS ns1.dnshost.test."))
		case name == "example.test." && q.Qtype == dns.TypeMX:
			m.Answer = append(m.Answer, rr(t, "example.test. 60 IN MX 10 mail.example.test."))
		case name == "example.test." && q.Qtype == dns.TypeTXT:
			m.Answer = append(m.Answer, rr(t, `example.test. 60 IN TXT "v=spf1 ip4:198.51.100.7 ip4:203.0.113.0/24 ip4:10.0.0.0/8 include:_spf.x.test -all"`))
		case q.Qtype == dns.TypeSOA || q.Qtype == dns.TypeCAA || strings.HasPrefix(name, "_dmarc."):
		default:
			m.Rcode = dns.RcodeNameError
		}
	})
	r := newDNSResolver(addr)

	got := map[string]hostDNS{}
	for _, d := range r.resolveAll([]string{"www.example.test", "old.example.test", "quiet.example.test", "lame.example.test", "v6.example.test", "nope.example.test", "WWW.example.test:8443"}, 4) {
		got[d.Host] = d
	}
	if len(got) != 6 {
		t.Fatalf("hosts = %d, want 6 (duplicates and ports collapse)", len(got))
	}
	www := got["www.example.test"]
	if strings.Join(www.Chain, ",") != "edge.example.test,d111.cloudfront.net" || www.CNAME != "d111.cloudfront.net" ||
		strings.Join(www.IPs, ",") != "13.32.0.10" || www.CDN != "CloudFront" {
		t.Errorf("www = %+v", www)
	}
	if d := got["old.example.test"]; !d.Dangling || d.NXDOMAIN || d.CNAME != "gone.azurewebsites.net" {
		t.Errorf("old (NXDOMAIN + CNAME) = %+v, want dangling", d)
	}
	if d := got["quiet.example.test"]; !d.Dangling || d.CNAME != "missing.github.io" {
		t.Errorf("quiet (NOERROR alias, dead target) = %+v, want dangling", d)
	}
	if d := got["lame.example.test"]; !d.ServFail || d.NXDOMAIN {
		t.Errorf("lame = %+v, want servfail", d)
	}
	if d := got["v6.example.test"]; strings.Join(d.IPs, ",") != "2001:db8::7" {
		t.Errorf("v6 = %+v, want the AAAA address", d)
	}
	if d := got["nope.example.test"]; !d.NXDOMAIN || d.Dangling {
		t.Errorf("nope = %+v, want NXDOMAIN", d)
	}

	lines, info, err := r.rootDNSRecords([]string{"example.test"})
	if err != nil {
		t.Fatalf("zone records: %v", err)
	}
	zi := info["example.test"]
	if strings.Join(zi.NS, ",") != "ns1.dnshost.test" || strings.Join(zi.MX, ",") != "mail.example.test" ||
		strings.Join(zi.SPFIPs, ",") != "198.51.100.7,203.0.113.0" {
		t.Errorf("zone info = %+v", zi)
	}
	if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "example.test MX 10 mail.example.test") || !strings.Contains(joined, "v=spf1") {
		t.Errorf("zone lines = %v", lines)
	}

	if !r.nameExists("www.example.test") || r.nameExists("nope.example.test") {
		t.Error("nameExists wrong")
	}
}

func TestCDNClassification(t *testing.T) {
	for _, c := range []struct {
		ips, chain []string
		want       string
	}{
		{[]string{"104.18.36.214", "172.64.151.42"}, nil, "Cloudflare"},
		{[]string{"104.18.36.214", "198.51.100.7"}, nil, ""}, // one own address: not (only) behind the CDN
		{[]string{"198.51.100.7"}, []string{"x.edgekey.net"}, "Akamai"},
		{[]string{"198.51.100.7"}, []string{"lb-1.eu-west-1.elb.amazonaws.com"}, ""},
		{[]string{"151.101.1.6"}, nil, "Fastly"},
		{nil, nil, ""},
		{[]string{"2606:4700::6812:24d6"}, nil, "Cloudflare"},
	} {
		if got := cdnOf(c.ips, c.chain); got != c.want {
			t.Errorf("cdnOf(%v, %v) = %q, want %q", c.ips, c.chain, got, c.want)
		}
	}
	if cdnOfName("notcloudfront.net") != "" {
		t.Error("suffix must match on a label boundary")
	}
}
