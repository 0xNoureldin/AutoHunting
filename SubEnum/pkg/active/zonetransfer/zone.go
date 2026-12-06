// Package zonetransfer asks a zone's name servers for a full zone transfer
// (AXFR). A name server that allows it hands over every record of the zone.
package zonetransfer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
	"github.com/miekg/dns"
)

const (
	// maxTimeout caps the per-name-server dial/read timeout. The caller's
	// timeout is the tool's HTTP budget (oneClick passes 300s); a name
	// server that silently drops TCP/53 -- most of them do -- must not
	// stall the run for that long.
	maxTimeout = 10 * time.Second
	// maxAddrsPerNS is how many addresses of one name server are tried.
	maxAddrsPerNS = 2
	// maxRecords is a safety limit on the size of a transfer.
	maxRecords = 100000
	// maxTransferDuration bounds one transfer as a whole: the read timeout
	// alone would let a server trickle one record every few seconds.
	maxTransferDuration = 2 * time.Minute
)

// Result is the outcome of one zone-transfer attempt on a zone.
type Result struct {
	// Names lists the host names found in the zone: lowercase, without the
	// trailing dot, sorted and deduplicated; the zone apex itself is left
	// out. Empty when no name server allowed the transfer.
	Names []string
	// Records is how many resource records the transfers returned.
	Records int
	// NameServers lists the zone's name servers, all of which were tried.
	NameServers []string
	// Open lists the name servers that answered the AXFR.
	Open []string
}

// Transfer tries a zone transfer of domain once on every one of its name
// servers (in parallel, up to two addresses each) and returns the names of
// every record the open ones handed over. timeoutSeconds is the dial/read
// timeout per name server, capped at 10 seconds.
//
// The error is non-nil only when the name servers could not be looked up;
// a zone without NS records of its own, or whose name servers all refuse
// the transfer, yields an empty Result.
func Transfer(domain string, timeoutSeconds int) (*Result, error) {
	t := &transferer{
		lookupNS: systemLookupNS,
		lookupIP: systemLookupIP,
		port:     "53",
		timeout:  capTimeout(timeoutSeconds),
		maxTotal: maxTransferDuration,
	}
	return t.transfer(domain)
}

// capTimeout turns the caller's timeout (seconds) into the per-name-server
// timeout: at most maxTimeout, and maxTimeout when unset.
func capTimeout(seconds int) time.Duration {
	d := time.Duration(seconds) * time.Second
	if d <= 0 || d > maxTimeout {
		return maxTimeout
	}
	return d
}

// transferer carries what tests replace: how name servers and their
// addresses are looked up, and the port they are contacted on.
type transferer struct {
	lookupNS func(ctx context.Context, zone string) ([]string, error)
	lookupIP func(ctx context.Context, host string) ([]string, error)
	port     string
	timeout  time.Duration
	maxTotal time.Duration
}

func systemLookupNS(ctx context.Context, zone string) ([]string, error) {
	nss, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(nss))
	for _, ns := range nss {
		out = append(out, ns.Host)
	}
	return out, nil
}

func systemLookupIP(ctx context.Context, host string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out, nil
}

// nsOutcome is what one name server answered.
type nsOutcome struct {
	open    bool
	names   []string
	records int
}

func (t *transferer) transfer(domain string) (*Result, error) {
	zone := normalizeName(domain)
	res := &Result{}
	if zone == "" {
		return res, fmt.Errorf("invalid zone %q", domain)
	}

	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	nss, err := t.lookupNS(ctx, zone)
	cancel()
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			// No NS records at this name (a subdomain inside its parent's
			// zone, typically): nothing to transfer, and not a failure.
			return res, nil
		}
		return res, fmt.Errorf("NS lookup for %s failed: %w", zone, err)
	}

	seen := make(map[string]struct{}, len(nss))
	for _, ns := range nss {
		ns = normalizeName(ns)
		if ns == "" {
			continue
		}
		if _, dup := seen[ns]; dup {
			continue
		}
		seen[ns] = struct{}{}
		res.NameServers = append(res.NameServers, ns)
	}
	sort.Strings(res.NameServers)

	outcomes := make([]nsOutcome, len(res.NameServers))
	var wg sync.WaitGroup
	for i, ns := range res.NameServers {
		wg.Add(1)
		go func(i int, ns string) {
			defer wg.Done()
			outcomes[i] = t.tryNameServer(zone, ns)
		}(i, ns)
	}
	wg.Wait()

	names := make(map[string]struct{})
	for i, o := range outcomes {
		if !o.open {
			continue
		}
		res.Open = append(res.Open, res.NameServers[i])
		res.Records += o.records
		for _, n := range o.names {
			names[n] = struct{}{}
		}
	}
	res.Names = make([]string, 0, len(names))
	for n := range names {
		res.Names = append(res.Names, n)
	}
	sort.Strings(res.Names)
	return res, nil
}

// tryNameServer attempts the transfer on up to maxAddrsPerNS addresses of
// ns, IPv4 first, stopping at the first one that answers it.
func (t *transferer) tryNameServer(zone, ns string) nsOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	ips, err := t.lookupIP(ctx, ns)
	cancel()
	if err != nil || len(ips) == 0 {
		return nsOutcome{}
	}

	for _, ip := range pickAddrs(ips) {
		names, records, err := t.axfr(zone, net.JoinHostPort(ip, t.port))
		if records == 0 {
			// Refused, not authoritative, connection dropped...: the
			// normal answer of a correctly configured server.
			continue
		}
		if err != nil {
			// Whatever arrived before the transfer broke is still real.
			logify.Errorf("Zone transfer of %s from %s (%s) was cut short after %d record(s), keeping them: %v", zone, ns, ip, records, err)
		}
		return nsOutcome{open: true, names: names, records: records}
	}
	return nsOutcome{}
}

// pickAddrs returns the addresses of a name server that are tried: at most
// maxAddrsPerNS, IPv4 first -- an IPv6 address is unreachable from many
// hosts, and each unreachable address costs a full dial timeout.
func pickAddrs(ips []string) []string {
	out := append([]string(nil), ips...)
	sort.SliceStable(out, func(i, j int) bool {
		return isIPv4(out[i]) && !isIPv4(out[j])
	})
	if len(out) > maxAddrsPerNS {
		out = out[:maxAddrsPerNS]
	}
	return out
}

func isIPv4(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() != nil
}

// axfr runs one zone transfer against addr. It returns the in-zone names of
// the records received and how many records that was; on an error mid-way
// both describe what arrived before it.
func (t *transferer) axfr(zone, addr string) (names []string, records int, err error) {
	conn, err := net.DialTimeout("tcp", addr, t.timeout)
	if err != nil {
		return nil, 0, err
	}
	// Covers sending the query; every read sets its own deadline.
	_ = conn.SetWriteDeadline(time.Now().Add(t.timeout))

	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(zone))

	tr := &dns.Transfer{
		Conn:         &dns.Conn{Conn: conn},
		DialTimeout:  t.timeout,
		ReadTimeout:  t.timeout,
		WriteTimeout: t.timeout,
	}
	ch, err := tr.In(m, addr)
	if err != nil {
		conn.Close()
		return nil, 0, err
	}
	// The reader goroutine behind ch only ends when the channel is read to
	// its end: on every way out, close the connection (which makes its next
	// read fail) and drain what it still has to say.
	defer func() {
		conn.Close()
		for range ch {
		}
	}()

	total := t.maxTotal
	if total <= 0 {
		total = maxTransferDuration
	}
	watchdog := time.AfterFunc(total, func() { conn.Close() })
	defer watchdog.Stop()

	seen := make(map[string]struct{})
	add := func(name string) {
		name = inZoneName(name, zone)
		if name == "" {
			return
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}

	for env := range ch {
		if env.Error != nil {
			return names, records, env.Error
		}
		for _, rr := range env.RR {
			records++
			if records > maxRecords {
				return names, records, fmt.Errorf("safety limit reached: %d records", maxRecords)
			}
			add(rr.Header().Name)
			// Records that point at another name: the target is a host
			// too, and often one that has no record of its own in this
			// transfer (a delegated or split-horizon name, say).
			switch v := rr.(type) {
			case *dns.CNAME:
				add(v.Target)
			case *dns.MX:
				add(v.Mx)
			case *dns.NS:
				add(v.Ns)
			case *dns.SRV:
				add(v.Target)
			case *dns.PTR:
				add(v.Ptr)
			}
		}
	}
	return names, records, nil
}

// normalizeName lowercases a DNS name and strips whitespace and the
// trailing dot.
func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// inZoneName turns a record's owner or target name into a host name under
// zone, or "" when it is the zone apex or lies outside the zone.
//
// The suffix check is made on a label boundary: "evil-example.com" ends
// with "example.com" but is not under it. Wildcard and service labels, and
// whatever is in front of them, are dropped: "*.dev.example.com",
// "_sip._tcp.dev.example.com" and "selector._domainkey.dev.example.com" all
// show that dev.example.com exists, and none of them is a host name.
func inZoneName(name, zone string) string {
	name = normalizeName(name)
	labels := strings.Split(name, ".")
	for i := len(labels) - 1; i >= 0; i-- {
		if labels[i] == "*" || strings.HasPrefix(labels[i], "_") {
			name = strings.Join(labels[i+1:], ".")
			break
		}
	}
	if name == "" || name == zone || !strings.HasSuffix(name, "."+zone) {
		return ""
	}
	return name
}
