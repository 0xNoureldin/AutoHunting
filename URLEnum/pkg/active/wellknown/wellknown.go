// Package wellknown collects the URLs a site publishes about itself:
// robots.txt (Allow/Disallow paths -- often the exact admin/internal paths a
// site wants hidden -- and Sitemap lines) and sitemap.xml (including nested
// sitemap indexes). It costs a handful of requests per host, so it runs on
// every live host, not just with -active.
package wellknown

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/xml"
	"golang.org/x/net/publicsuffix"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxBody            = 10 << 20 // per fetched file
	maxSitemapsPerHost = 25
	maxURLsPerHost     = 20000
)

// Result splits what was found by where it came from, so the caller can
// report robots.txt and sitemap.xml separately.
type Result struct {
	Robots  []string
	Sitemap []string
}

// Enumerate fetches robots.txt and sitemaps for seed ("scheme://host[:port]/").
// client must be a netx target client (netx.Client), so the requests follow
// the target policy.
func Enumerate(ctx context.Context, client *http.Client, seed string) (Result, error) {
	var res Result
	base, err := url.Parse(seed)
	if err != nil {
		return res, err
	}
	base.Path, base.RawQuery, base.Fragment = "/", "", ""

	sitemaps := []string{base.ResolveReference(&url.URL{Path: "/sitemap.xml"}).String()}
	seenSitemap := map[string]bool{}

	robotsURL := base.ResolveReference(&url.URL{Path: "/robots.txt"}).String()
	if body, ok := fetch(ctx, client, robotsURL); ok && looksLikeRobots(body) {
		res.Robots = append(res.Robots, robotsURL)
		paths, maps := ParseRobots(body)
		for _, p := range paths {
			if u := resolve(base, p); u != "" {
				res.Robots = append(res.Robots, u)
			}
		}
		sitemaps = append(maps, sitemaps...)
	}

	for i := 0; i < len(sitemaps) && len(seenSitemap) < maxSitemapsPerHost && len(res.Sitemap) < maxURLsPerHost; i++ {
		sm := sitemaps[i]
		if seenSitemap[sm] || !sameHost(base, sm) {
			continue
		}
		seenSitemap[sm] = true
		body, ok := fetch(ctx, client, sm)
		if !ok {
			continue
		}
		locs, children := ParseSitemap(body)
		if len(locs) > 0 || len(children) > 0 {
			res.Sitemap = append(res.Sitemap, sm)
		}
		for _, l := range locs {
			if len(res.Sitemap) >= maxURLsPerHost {
				break
			}
			res.Sitemap = append(res.Sitemap, l)
		}
		sitemaps = append(sitemaps, children...)
	}
	return res, ctx.Err()
}

func fetch(ctx context.Context, client *http.Client, u string) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false
	}
	// No User-Agent is set here: these are target requests, and the netx
	// client the runner passes in applies the one target policy
	// (AUTOHUNTING_UA, or a current browser User-Agent by default).
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var r io.Reader = io.LimitReader(resp.Body, maxBody)
	if strings.HasSuffix(strings.ToLower(req.URL.Path), ".gz") {
		if gz, err := gzip.NewReader(r); err == nil {
			defer gz.Close()
			r = io.LimitReader(gz, maxBody)
		}
	}
	b, err := io.ReadAll(r)
	return b, err == nil && len(b) > 0
}

// looksLikeRobots rejects soft-404 HTML pages served with status 200.
func looksLikeRobots(b []byte) bool {
	head := strings.ToLower(string(b[:min(len(b), 512)]))
	return !strings.Contains(head, "<html") && !strings.Contains(head, "<!doctype")
}

// ParseRobots returns the Allow/Disallow paths (wildcards cut at the first
// '*' or '$', which a literal URL can't contain) and the Sitemap URLs.
func ParseRobots(b []byte) (paths, sitemaps []string) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "allow", "disallow":
			if i := strings.IndexAny(v, "*$"); i >= 0 {
				v = v[:i]
			}
			if v == "" || v == "/" || seen[v] {
				continue
			}
			seen[v] = true
			paths = append(paths, v)
		case "sitemap":
			if v != "" {
				sitemaps = append(sitemaps, v)
			}
		}
	}
	return paths, sitemaps
}

// ParseSitemap returns page URLs (<urlset><url><loc>) and child sitemaps
// (<sitemapindex><sitemap><loc>). Falls back to treating a plain-text
// sitemap as one URL per line.
func ParseSitemap(b []byte) (locs, children []string) {
	var doc struct {
		XMLName xml.Name
		URLs    []struct {
			Loc string `xml:"loc"`
		} `xml:"url"`
		Sitemaps []struct {
			Loc string `xml:"loc"`
		} `xml:"sitemap"`
	}
	if err := xml.Unmarshal(b, &doc); err == nil {
		for _, u := range doc.URLs {
			if l := strings.TrimSpace(u.Loc); l != "" {
				locs = append(locs, l)
			}
		}
		for _, s := range doc.Sitemaps {
			if l := strings.TrimSpace(s.Loc); l != "" {
				children = append(children, l)
			}
		}
		return locs, children
	}
	head := strings.ToLower(string(b[:min(len(b), 512)]))
	if strings.Contains(head, "<html") || strings.Contains(head, "<!doctype") {
		return nil, nil
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
			locs = append(locs, l)
		}
	}
	return locs, nil
}

func resolve(base *url.URL, p string) string {
	ref, err := url.Parse(p)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

// sameHost allows sitemaps on the seed's own host or a sibling host under
// the same parent domain (sitemaps are often served from a cdn./static.
// subdomain), never an unrelated site.
func sameHost(base *url.URL, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return lastLabels(u.Hostname()) == lastLabels(base.Hostname())
}

// lastLabels returns the registrable domain of h ("example.co.uk" for
// "cdn.example.co.uk"), or h itself when it has none (an IP, a bare TLD).
func lastLabels(h string) string {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if d, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
		return d
	}
	return h
}
