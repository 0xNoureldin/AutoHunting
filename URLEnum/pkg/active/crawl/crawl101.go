// Package crawl follows links from a seed with colly and returns the URLs
// it sees.
//
// Two different questions decide what happens to a link:
//
//   - Is it recorded? Yes if its host is in scope (Options.Scope; by default
//     every host sharing the seed's registrable domain). A link from
//     www.example.com to app.example.com is a finding even though the crawl
//     never goes there.
//   - Is it visited? Only if it is on the seed's own host (or the host the
//     seed URL itself redirects to -- example.com -> www.example.com). That
//     keeps one crawl bounded to one site; the other in-scope hosts are
//     seeds of their own.
//
// All requests go through netx, so the target policy (User-Agent, extra
// headers, per-host rate limit, proxy, resolve overrides, exclusion list)
// applies to the crawl as to every other active method.
package crawl

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
	"github.com/gocolly/colly/v2"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
	"github.com/noureldinSAF/AutoHunting/netx"
)

type Options struct {
	MaxDepth    int
	Parallelism int
	Timeout     time.Duration
	AllowQuery  bool // keep query params

	// Scope reports whether URLs on host (a bare hostname) are recorded.
	// nil means "same registrable domain as the seed". Scope never widens
	// what is visited: only the seed's host is crawled.
	Scope func(host string) bool
}

// normalizeURL normalizes a URL by removing fragments and trailing slashes.
// It keeps query params if allowQuery is true.
func normalizeURL(u *url.URL, allowQuery bool) string {
	if u == nil {
		return ""
	}

	uu := *u
	uu.Fragment = ""

	path := uu.Path
	if path != "/" && strings.HasSuffix(path, "/") {
		path = strings.TrimSuffix(path, "/")
	}
	uu.Path = path

	normalized := uu.Scheme + "://" + uu.Host + uu.Path
	if allowQuery && uu.RawQuery != "" {
		normalized += "?" + uu.RawQuery
	}
	return normalized
}

// defaultMaxDepth is how many links deep a crawl goes from its seed (the
// seed page is depth 1).
const defaultMaxDepth = 4

func defaultOptions(opts *Options) Options {
	if opts == nil {
		return Options{
			MaxDepth:    defaultMaxDepth,
			Parallelism: 4,
			Timeout:     15 * time.Second,
			AllowQuery:  true,
		}
	}

	o := *opts
	if o.MaxDepth <= 0 {
		o.MaxDepth = defaultMaxDepth
	}
	if o.Parallelism <= 0 {
		o.Parallelism = 4
	}
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	return o
}

// Enumerate crawls starting from `start` and returns a unique list of
// normalized in-scope URLs visited or discovered, including -- for every
// form -- its action with the names of its fields as a query string.
func Enumerate(ctx context.Context, start string, opts *Options) ([]string, error) {
	o := defaultOptions(opts)

	if strings.TrimSpace(start) == "" {
		return nil, errors.New("start URL is empty")
	}
	if !strings.HasPrefix(start, "http://") && !strings.HasPrefix(start, "https://") {
		start = "https://" + start
	}

	startURL, err := url.Parse(start)
	if err != nil {
		return nil, fmt.Errorf("parse start url: %w", err)
	}
	if startURL.Scheme == "" || startURL.Hostname() == "" {
		return nil, fmt.Errorf("invalid start url: %q", start)
	}

	seedHost := utils.CleanHost(startURL.Hostname())
	inScope := o.Scope
	if inScope == nil {
		inScope = utils.SameRegistrableDomain(seedHost)
	}
	logify.Infof("Starting crawl enumeration for %s", start)

	c := colly.NewCollector(
		colly.MaxDepth(o.MaxDepth),
		colly.Async(true),
	)

	c.UserAgent = netx.UserAgent()
	c.SetRequestTimeout(o.Timeout)
	// Target traffic: netx's transport (certificate errors ignored -- the
	// staging/internal hosts worth crawling very often serve self-signed or
	// mismatched certificates -- plus proxy and resolve overrides) wrapped
	// with the target policy.
	c.WithTransport(netx.Wrap(netx.Transport()))

	_ = c.Limit(&colly.LimitRule{
		DomainGlob:  "*",
		Parallelism: o.Parallelism,
	})

	var (
		mu   sync.Mutex
		seen = make(map[string]struct{})
		out  = make([]string, 0, 256)

		// visitHosts is the seed host plus, at most, the host the seed URL
		// redirected to.
		visitHosts = map[string]struct{}{seedHost: {}}
	)

	canVisit := func(host string) bool {
		mu.Lock()
		defer mu.Unlock()
		_, ok := visitHosts[utils.CleanHost(host)]
		return ok
	}

	// emit records u if it is in scope.
	emit := func(u *url.URL) {
		if u == nil || u.Host == "" {
			return
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return
		}
		if !inScope(u.Hostname()) {
			return
		}
		normalized := normalizeURL(u, o.AllowQuery)
		if normalized == "" {
			return
		}

		mu.Lock()
		if _, exists := seen[normalized]; !exists {
			seen[normalized] = struct{}{}
			out = append(out, normalized)
		}
		mu.Unlock()
	}

	// Redirects: an out-of-scope target is never requested; an in-scope one
	// is recorded, and followed only where the crawl may go.
	c.SetRedirectHandler(func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		host := req.URL.Hostname()
		if !inScope(host) {
			return http.ErrUseLastResponse
		}
		emit(req.URL)
		if canVisit(host) {
			return nil
		}
		// The seed URL itself redirecting to another in-scope host
		// (example.com -> www.example.com, http://host -> https://www.host):
		// that host is where this site lives, so crawl it.
		if len(via) > 0 && via[0].URL.String() == startURL.String() {
			mu.Lock()
			visitHosts[utils.CleanHost(host)] = struct{}{}
			mu.Unlock()
			return nil
		}
		return http.ErrUseLastResponse
	})

	c.OnRequest(func(r *colly.Request) {
		// Respect ctx cancellation
		select {
		case <-ctx.Done():
			r.Abort()
			return
		default:
		}
		emit(r.URL)
	})

	c.OnHTML(`a[href], link[href], script[src], iframe[src], form[action]`, func(e *colly.HTMLElement) {
		// Respect ctx cancellation
		select {
		case <-ctx.Done():
			return
		default:
		}

		var raw string
		switch {
		case e.Attr("href") != "":
			raw = e.Attr("href")
		case e.Attr("src") != "":
			raw = e.Attr("src")
		case e.Attr("action") != "":
			raw = e.Attr("action")
		}
		if raw == "" {
			return
		}

		abs := e.Request.AbsoluteURL(raw)
		if abs == "" {
			return
		}

		u, err := url.Parse(abs)
		if err != nil {
			return
		}
		if u.Scheme == "" || u.Hostname() == "" {
			return
		}

		// Record every in-scope link; follow only those on the seed's host.
		emit(u)
		if canVisit(u.Hostname()) {
			// Through the request, not the collector: that is what carries
			// the depth, so MaxDepth actually bounds the crawl.
			_ = e.Request.Visit(u.String())
		}
	})

	// Forms: the names of a form's fields are inputs the application reads,
	// and they appear in no link. Record them as the action URL with the
	// names as (empty) query parameters -- never submitted, only reported.
	c.OnHTML(`form`, func(e *colly.HTMLElement) {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// A form without an action submits to the page it is on.
		action := e.Request.URL.String()
		if a := strings.TrimSpace(e.Attr("action")); a != "" {
			if action = e.Request.AbsoluteURL(a); action == "" {
				return
			}
		}
		var names []string
		e.ForEach(`input[name], select[name], textarea[name]`, func(_ int, field *colly.HTMLElement) {
			names = append(names, field.Attr("name"))
		})
		if len(names) == 0 {
			return
		}
		if u, err := url.Parse(utils.WithParamNames(action, names)); err == nil {
			emit(u)
		}
	})

	c.OnError(func(_ *colly.Response, _ error) {
		// Keep silent here; caller can log if needed.
	})

	if err := c.Visit(startURL.String()); err != nil {
		return nil, fmt.Errorf("visit start: %w", err)
	}

	c.Wait()

	mu.Lock()
	defer mu.Unlock()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, nil
}
