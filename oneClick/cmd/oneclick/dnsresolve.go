package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// dnsLookupTimeout bounds every single DNS lookup made by the resolution
// and takeover stages.
const dnsLookupTimeout = 5 * time.Second

// dnsConcurrencyFloor: DNS lookups are cheap, so resolving thousands of
// hosts one pipeline-concurrency slot at a time would be needlessly slow.
const dnsConcurrencyFloor = 50

// hostDNS is what DNS says about one host.
type hostDNS struct {
	Host string
	// CNAME is the host's canonical name when it differs from the host
	// itself (the end of the CNAME chain), "" otherwise.
	CNAME string
	IPs   []string
	// NXDOMAIN is true when the name doesn't exist at all.
	NXDOMAIN bool
}

// resolveAll resolves every host (a "host:port" entry is resolved by its
// host part; duplicates collapse) with the system resolver.
func resolveAll(hosts []string, concurrency int) []hostDNS {
	seen := map[string]struct{}{}
	var uniq []string
	for _, h := range hosts {
		h = stripPort(strings.ToLower(strings.TrimSpace(h)))
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		uniq = append(uniq, h)
	}
	if concurrency < dnsConcurrencyFloor {
		concurrency = dnsConcurrencyFloor
	}

	out := make([]hostDNS, len(uniq))
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for i, h := range uniq {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, h string) {
			defer func() { <-sem; wg.Done() }()
			out[i] = resolveHost(h)
		}(i, h)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func resolveHost(h string) hostDNS {
	r := hostDNS{Host: h}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	if cname, err := net.DefaultResolver.LookupCNAME(ctx, h); err == nil {
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		if cname != "" && cname != h {
			r.CNAME = cname
		}
	} else if isNotFound(err) {
		r.NXDOMAIN = true
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel2()
	if ips, err := net.DefaultResolver.LookupHost(ctx2, h); err == nil {
		sort.Strings(ips)
		r.IPs = ips
		r.NXDOMAIN = false
	} else if isNotFound(err) && r.CNAME == "" {
		r.NXDOMAIN = true
	}
	return r
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// dnsOutputs renders the resolution results into the lines of
// resolved.txt, ips.txt, cnames.txt and unresolved.txt.
func dnsOutputs(res []hostDNS) (resolved, ips, cnames, unresolved []string) {
	ipSet := map[string]struct{}{}
	for _, r := range res {
		if len(r.IPs) == 0 {
			reason := "no A/AAAA record"
			if r.NXDOMAIN {
				reason = "NXDOMAIN"
			}
			if r.CNAME != "" {
				reason += ", CNAME -> " + r.CNAME
			}
			unresolved = append(unresolved, fmt.Sprintf("%s  [%s]", r.Host, reason))
		} else {
			line := r.Host + "  " + strings.Join(r.IPs, ",")
			if r.CNAME != "" {
				line += "  [CNAME " + r.CNAME + "]"
			}
			resolved = append(resolved, line)
			for _, ip := range r.IPs {
				ipSet[ip] = struct{}{}
			}
		}
		if r.CNAME != "" {
			cnames = append(cnames, r.Host+" -> "+r.CNAME)
		}
	}
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return
}

// rootDNSRecords collects the zone-level records of each root domain:
// NS, MX, TXT (SPF, site-verification tokens -- which often name SaaS
// vendors in use) and the DMARC policy. Mail/SaaS records regularly reveal
// third-party services and related domains worth adding to the hunt.
func rootDNSRecords(roots []string) (out []string, lookupErr error) {
	failed, total := 0, 0
	note := func(err error) {
		total++
		if err != nil && !isNotFound(err) {
			failed++
			lookupErr = err
		}
	}
	for _, root := range roots {
		ctx, cancel := context.WithTimeout(context.Background(), 4*dnsLookupTimeout)
		out = append(out, "# "+root)
		ns, err := net.DefaultResolver.LookupNS(ctx, root)
		if err == nil && len(ns) == 0 || err != nil && isNotFound(err) {
			// Every registered domain has NS records: "none" means the
			// resolver can't answer these record types, not that there
			// are no records to find.
			err = fmt.Errorf("no NS records returned for %s -- the resolver may not answer NS/MX/TXT queries", root)
		}
		note(err)
		for _, n := range ns {
			out = append(out, fmt.Sprintf("%s NS %s", root, strings.TrimSuffix(n.Host, ".")))
		}
		mx, err := net.DefaultResolver.LookupMX(ctx, root)
		note(err)
		for _, m := range mx {
			out = append(out, fmt.Sprintf("%s MX %d %s", root, m.Pref, strings.TrimSuffix(m.Host, ".")))
		}
		txt, err := net.DefaultResolver.LookupTXT(ctx, root)
		note(err)
		for _, t := range txt {
			out = append(out, fmt.Sprintf("%s TXT %q", root, t))
		}
		dmarc, err := net.DefaultResolver.LookupTXT(ctx, "_dmarc."+root)
		note(err)
		for _, t := range dmarc {
			out = append(out, fmt.Sprintf("_dmarc.%s TXT %q", root, t))
		}
		cancel()
	}
	if failed > 0 {
		lookupErr = fmt.Errorf("%d/%d record lookup(s) failed: %v", failed, total, lookupErr)
	} else {
		lookupErr = nil
	}
	return out, lookupErr
}
