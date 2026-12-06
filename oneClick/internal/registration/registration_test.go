package registration

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const rdapExample = `{
  "objectClassName": "domain",
  "handle": "2336799_DOMAIN_COM-VRSN",
  "ldhName": "EXAMPLE.COM",
  "status": ["client delete prohibited", "client transfer prohibited", "client delete prohibited"],
  "entities": [
    {
      "objectClassName": "entity",
      "roles": ["registrar"],
      "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
      "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, Inc."]]],
      "entities": [
        {
          "roles": ["abuse"],
          "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", ""],
            ["tel", {"type": "voice"}, "uri", "tel:+1.5555550100"],
            ["email", {}, "text", "Abuse@Registrar.example"]]]
        }
      ]
    },
    {
      "roles": ["registrant"],
      "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Domain Administrator"],
        ["org", {}, "text", ["Example Corp", "IT"]], ["email", {}, "text", "hostmaster@example.com"]]]
    },
    {
      "roles": ["technical"],
      "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"], ["email", {}, "text", "hostmaster@example.com"]]]
    }
  ],
  "events": [
    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
    {"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"},
    {"eventAction": "last changed", "eventDate": "2025-08-14T07:01:39Z"},
    {"eventAction": "last update of RDAP database", "eventDate": "2026-01-01T00:00:00Z"}
  ],
  "nameservers": [
    {"objectClassName": "nameserver", "ldhName": "A.IANA-SERVERS.NET"},
    {"objectClassName": "nameserver", "ldhName": "b.iana-servers.net."}
  ]
}`

func setVar[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// noWhois makes any whois query fail the test.
func noWhois(t *testing.T) {
	t.Helper()
	setVar(t, &DialWhois, func(ctx context.Context, server string) (net.Conn, error) {
		t.Errorf("unexpected whois query to %s", server)
		return nil, errors.New("whois disabled in this test")
	})
}

func TestLookupRDAP(t *testing.T) {
	var gotPath, gotAccept string
	mux := http.NewServeMux()
	// The bootstrap service redirects to the registry, as rdap.org does.
	mux.HandleFunc("/domain/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/registry/v1"+r.URL.Path, http.StatusFound)
	})
	mux.HandleFunc("/registry/v1/domain/", func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAccept = r.URL.Path, r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/rdap+json")
		io.WriteString(w, rdapExample)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	setVar(t, &RDAPURL, srv.URL+"/domain/")
	noWhois(t)

	got, err := Lookup(context.Background(), " Example.COM. ")
	if err != nil {
		t.Fatal(err)
	}
	want := Info{
		Domain:      "example.com",
		Registrar:   "Example Registrar, Inc.",
		Registrant:  "Example Corp",
		Created:     "1995-08-14T04:00:00Z",
		Expires:     "2026-08-13T04:00:00Z",
		Updated:     "2025-08-14T07:01:39Z",
		NameServers: []string{"a.iana-servers.net", "b.iana-servers.net"},
		Emails:      []string{"abuse@registrar.example", "hostmaster@example.com"},
		Status:      []string{"client delete prohibited", "client transfer prohibited"},
		Source:      "rdap",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if gotPath != "/registry/v1/domain/example.com" {
		t.Errorf("registry saw path %q", gotPath)
	}
	if !strings.Contains(gotAccept, "application/rdap+json") {
		t.Errorf("Accept = %q", gotAccept)
	}

	wantLines := []string{
		"domain: example.com",
		"registrar: Example Registrar, Inc.",
		"registrant: Example Corp",
		"created: 1995-08-14T04:00:00Z",
		"expires: 2026-08-13T04:00:00Z",
		"updated: 2025-08-14T07:01:39Z",
		"name servers: a.iana-servers.net, b.iana-servers.net",
		"emails: abuse@registrar.example, hostmaster@example.com",
		"status: client delete prohibited, client transfer prohibited",
		"source: rdap",
	}
	if lines := got.Lines(); !reflect.DeepEqual(lines, wantLines) {
		t.Errorf("Lines() = %q\nwant %q", lines, wantLines)
	}
}

func TestParseRDAPRedactedRegistrant(t *testing.T) {
	info, err := parseRDAP("example.org", []byte(`{"objectClassName":"domain","entities":[
		{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","REDACTED FOR PRIVACY"],["org",{},"text","Data Protected"]]]},
		{"roles":["registrar"],"vcardArray":["vcard",[["org",{},"text","Org Only Registrar"]]]}],
		"nameservers":[{"ldhName":"ns1.example.org"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if info.Registrant != "" {
		t.Errorf("Registrant = %q, want empty for a redacted entity", info.Registrant)
	}
	if info.Registrar != "Org Only Registrar" {
		t.Errorf("Registrar = %q", info.Registrar)
	}
	if lines := info.Lines(); !reflect.DeepEqual(lines, []string{"domain: example.org", "registrar: Org Only Registrar", "name servers: ns1.example.org", "source: rdap"}) {
		t.Errorf("Lines() = %q", lines)
	}

	if _, err := parseRDAP("example.org", []byte(`{"errorCode":404,"title":"Not Found"}`)); err == nil {
		t.Error("an RDAP error object must not be accepted as registration data")
	}
	if _, err := parseRDAP("example.org", []byte(`<html>`)); err == nil {
		t.Error("invalid JSON must be an error")
	}
}

// whoisNet is a set of fake whois servers reachable through DialWhois.
type whoisNet struct {
	t       *testing.T
	mu      sync.Mutex
	servers map[string]string // server name -> listener address
	queries []string          // "server <- query"
}

func newWhoisNet(t *testing.T) *whoisNet {
	n := &whoisNet{t: t, servers: map[string]string{}}
	setVar(t, &DialWhois, func(ctx context.Context, server string) (net.Conn, error) {
		n.mu.Lock()
		addr, ok := n.servers[server]
		n.mu.Unlock()
		if !ok {
			return nil, fmt.Errorf("no such whois server %q", server)
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
	return n
}

// serve starts a whois server called name that answers with reply(query).
func (n *whoisNet) serve(name string, reply func(query string) string) {
	n.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { ln.Close() })
	n.mu.Lock()
	n.servers[name] = ln.Addr().String()
	n.mu.Unlock()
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
				query := strings.TrimRight(line, "\r\n")
				n.mu.Lock()
				n.queries = append(n.queries, name+" <- "+query)
				n.mu.Unlock()
				_, _ = io.WriteString(c, reply(query))
			}(c)
		}
	}()
}

func (n *whoisNet) asked() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.queries...)
}

const ianaCom = `% IANA WHOIS server
% for more information on IANA, visit http://www.iana.org
% This query returned 1 object

refer:        whois.registry.test

domain:       COM

organisation: Example Global Registry Services
contact:      administrative
e-mail:       info@registry.test

whois:        whois.other.test
status:       ACTIVE
created:      1985-01-01
`

const registryReply = `   Domain Name: EXAMPLE.COM
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.registrar.test
   Registrar URL: http://www.registrar.test
   Updated Date: 2025-08-14T07:01:39Z
   Creation Date: 1995-08-14T04:00:00Z
   Registry Expiry Date: 2026-08-13T04:00:00Z
   Registrar: Example Registrar, Inc.
   Registrar IANA ID: 376
   Registrar Abuse Contact Email: abuse@registrar.test
   Registrar Abuse Contact Phone: +1.5555550100
   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
   Name Server: A.IANA-SERVERS.NET
   Name Server: B.IANA-SERVERS.NET
   DNSSEC: signedDelegation
>>> Last update of whois database: 2026-01-01T00:00:00Z <<<

NOTICE: The expiration date displayed in this record is the date the
registrar's sponsorship of the domain name registration in the registry is
currently set to expire. Contact: legal@registry.test
`

const registrarReply = `Domain Name: example.com
Registrar WHOIS Server: whois.registrar.test
Updated Date: 2025-08-14T07:01:39+0000
Creation Date: 1995-08-14T04:00:00+0000
Registrar Registration Expiration Date: 2026-08-13T00:00:00+0000
Registrar: Example Registrar, Inc.
Domain Status: clientUpdateProhibited (https://www.icann.org/epp#clientUpdateProhibited)
Registrant Name: REDACTED FOR PRIVACY
Registrant Organization: Example Corp
Registrant Street: REDACTED FOR PRIVACY
Registrant Email: Hostmaster@Example.com
Admin Email: hostmaster@example.com
Name Server: a.iana-servers.net
Name Server: c.iana-servers.net
>>> Last update of WHOIS database: 2026-01-01T00:00:00+0000 <<<
`

func TestLookupWhoisFallback(t *testing.T) {
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"errorCode":404}`, http.StatusNotFound)
	}))
	defer rdap.Close()
	setVar(t, &RDAPURL, rdap.URL+"/domain/")
	setVar(t, &IANAWhois, "whois.iana.test")

	n := newWhoisNet(t)
	n.serve("whois.iana.test", func(string) string { return ianaCom })
	n.serve("whois.registry.test", func(string) string { return registryReply })
	n.serve("whois.registrar.test", func(string) string { return registrarReply })

	got, err := Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := Info{
		Domain:      "example.com",
		Registrar:   "Example Registrar, Inc.",
		Registrant:  "Example Corp",
		Created:     "1995-08-14T04:00:00Z",
		Expires:     "2026-08-13T04:00:00Z",
		Updated:     "2025-08-14T07:01:39Z",
		NameServers: []string{"a.iana-servers.net", "b.iana-servers.net", "c.iana-servers.net"},
		Emails:      []string{"abuse@registrar.test", "hostmaster@example.com"},
		Status:      []string{"clientDeleteProhibited", "clientTransferProhibited", "clientUpdateProhibited"},
		Source:      "whois",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	wantQueries := []string{
		"whois.iana.test <- com",
		"whois.registry.test <- example.com",
		"whois.registrar.test <- example.com",
	}
	if q := n.asked(); !reflect.DeepEqual(q, wantQueries) {
		t.Errorf("whois queries = %q\nwant %q", q, wantQueries)
	}
}

func TestLookupWhoisRegistrarReferralFailureIsIgnored(t *testing.T) {
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"notice":"nothing useful"}`) // 200 without data -> fallback
	}))
	defer rdap.Close()
	setVar(t, &RDAPURL, rdap.URL+"/domain/")
	setVar(t, &IANAWhois, "whois.iana.test")

	n := newWhoisNet(t)
	// Only "whois:" this time, and the registrar's server does not exist.
	n.serve("whois.iana.test", func(string) string { return "domain: COM\nwhois:  whois.registry.test\n" })
	n.serve("whois.registry.test", func(string) string { return registryReply })

	got, err := Lookup(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "whois" || got.Registrar != "Example Registrar, Inc." || got.Registrant != "" {
		t.Errorf("got %+v", got)
	}
	if !reflect.DeepEqual(got.Emails, []string{"abuse@registrar.test"}) {
		t.Errorf("Emails = %v (the legal notice after >>> must not be read)", got.Emails)
	}
}

func TestLookupNotRegistered(t *testing.T) {
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer rdap.Close()
	setVar(t, &RDAPURL, rdap.URL+"/domain/")
	setVar(t, &IANAWhois, "whois.iana.test")

	n := newWhoisNet(t)
	n.serve("whois.iana.test", func(string) string { return ianaCom })
	n.serve("whois.registry.test", func(q string) string {
		return fmt.Sprintf("No match for domain %q.\r\n>>> Last update of whois database: 2026-01-01T00:00:00Z <<<\r\n", strings.ToUpper(q))
	})

	got, err := Lookup(context.Background(), "unregistered-example.com")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want one wrapping ErrNotFound", err)
	}
	if got.Domain != "unregistered-example.com" || got.Source != "" {
		t.Errorf("got %+v", got)
	}
}

func TestLookupErrors(t *testing.T) {
	noWhois(t)
	for _, bad := range []string{"", "localhost", "exa mple.com", "http://example.com", "example.com/path", "-bad-.com"} {
		if _, err := Lookup(context.Background(), bad); err == nil {
			t.Errorf("Lookup(%q): expected an error", bad)
		}
	}
}

func TestLookupBothSourcesDown(t *testing.T) {
	rdap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer rdap.Close()
	setVar(t, &RDAPURL, rdap.URL+"/domain/")
	setVar(t, &IANAWhois, "whois.iana.test")
	newWhoisNet(t) // no server registered: every dial fails

	_, err := Lookup(context.Background(), "example.com")
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want a plain failure", err)
	}
	if !strings.Contains(err.Error(), "rdap") || !strings.Contains(err.Error(), "whois") {
		t.Errorf("error should name both sources: %v", err)
	}
}

func TestWhoisQuestion(t *testing.T) {
	tests := []struct{ server, want string }{
		{"whois.verisign-grs.com", "domain example.com"},
		{"WHOIS.DENIC.DE", "-T dn,ace example.com"},
		{"whois.jprs.jp", "example.com/e"},
		{"whois.nic.io", "example.com"},
	}
	for _, tc := range tests {
		if got := whoisQuestion(tc.server, "example.com"); got != tc.want {
			t.Errorf("whoisQuestion(%s) = %q, want %q", tc.server, got, tc.want)
		}
	}
}

func TestReferralAcceptsOnlyHostNames(t *testing.T) {
	tests := []struct{ line, want string }{
		{"Registrar WHOIS Server: whois.markmonitor.com", "whois.markmonitor.com"},
		{"   Registrar WHOIS Server:   WHOIS.Example.NET.  ", "whois.example.net"},
		{"Registrar WHOIS Server: http://whois.example.net/query", "whois.example.net"},
		{"Registrar WHOIS Server: rwhois://rwhois.example.net:4321", "rwhois.example.net"},
		{"Registrar WHOIS Server: whois.example.net:4343", "whois.example.net"},
		{"Registrar WHOIS Server:", ""},
		{"Registrar WHOIS Server: 127.0.0.1", ""},
		{"Registrar WHOIS Server: localhost", ""},
		{"Registrar WHOIS Server: bad_host!.example", ""},
		{"Registrar URL: whois.example.net", ""},
	}
	for _, tc := range tests {
		if got := referral(tc.line, "registrar whois server"); got != tc.want {
			t.Errorf("referral(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestParseWhoisLayouts(t *testing.T) {
	nominet := `
    Domain name:
        example.co.uk

    Registrant:
        Example Ltd

    Registrar:
        Example Registrar Inc. [Tag = EXAMPLE]
        URL: https://www.registrar.test

    Relevant dates:
        Registered on: 14-Feb-1999
        Expiry date:  13-Feb-2027
        Last updated:  12-Jan-2025

    Registration status:
        Registered until expiry date.

    Name servers:
        ns1.example.co.uk   192.0.2.1
        NS2.example.co.uk   2001:db8::1

    WHOIS lookup made at 12:00:00 01-Jan-2026
`
	got := parseWhois(nominet)
	want := Info{
		Registrar:   "Example Registrar Inc. [Tag = EXAMPLE]",
		Registrant:  "Example Ltd",
		Created:     "14-Feb-1999",
		Expires:     "13-Feb-2027",
		Updated:     "12-Jan-2025",
		NameServers: []string{"ns1.example.co.uk", "ns2.example.co.uk"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("nominet layout:\ngot  %+v\nwant %+v", got, want)
	}

	// Sub-fields under a block header, and an indented registry layout in
	// which an empty field must not swallow the next line.
	be := "Registrar:\n\tName:\t Example Registrar\n\tWebsite: http://www.registrar.test\n\nNameservers:\n\tns1.example.be\n\tns2.example.be\n"
	got = parseWhois(be)
	if got.Registrar != "Example Registrar" || !reflect.DeepEqual(got.NameServers, []string{"ns1.example.be", "ns2.example.be"}) {
		t.Errorf("sub-field layout: got %+v", got)
	}
	flat := "   Registrant Organization:\n   Registrant State/Province: CA\n   Registrar: R1\n   nserver: ns1.example.ru.\n   state: REGISTERED, DELEGATED\n   paid-till: 2027-01-01\n"
	got = parseWhois(flat)
	if got.Registrant != "" || got.Registrar != "R1" || got.Expires != "2027-01-01" ||
		!reflect.DeepEqual(got.NameServers, []string{"ns1.example.ru"}) || !reflect.DeepEqual(got.Status, []string{"REGISTERED, DELEGATED"}) {
		t.Errorf("flat layout: got %+v", got)
	}
}
