package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

const (
	probeTimeoutCapSeconds = 10
	probeConcurrencyCap    = 50
	probeBodyLimit         = 512 * 1024
	faviconLimit           = 1 << 20
)

// probeResult is one live web service, httpx-style.
type probeResult struct {
	URL           string   `json:"url"`
	Host          string   `json:"host"` // host[:port] as requested
	Port          int      `json:"port"`
	IP            string   `json:"ip,omitempty"`
	CDN           string   `json:"cdn,omitempty"`
	Status        int      `json:"status"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	ContentType   string   `json:"content_type,omitempty"`
	ContentLength int      `json:"content_length"`
	Location      string   `json:"location,omitempty"`
	Tech          []string `json:"tech,omitempty"`
	// Scripts are the absolute URLs of every <script src> on the page (after
	// following up to 3 redirects), so JS analysis has files to work on even
	// without -active crawling.
	Scripts []string `json:"scripts,omitempty"`
	// TLSNames are the certificate's CN and DNS SANs: sibling hostnames the
	// same server answers for.
	TLSNames []string `json:"tls_names,omitempty"`
	// CSPHosts are the hosts named by the Content-Security-Policy header.
	CSPHosts []string `json:"csp_hosts,omitempty"`
	// FaviconHash is the favicon's MurmurHash3 as Shodan/Censys/FOFA index it
	// (search http.favicon.hash:<n> to find every server with the same icon,
	// e.g. an origin hidden behind a CDN).
	FaviconHash string `json:"favicon_hash,omitempty"`
	// BodyHash identifies the page content (hostname occurrences removed),
	// so identical default/parked pages can be grouped.
	BodyHash string `json:"body_hash,omitempty"`
	// Takeover names the service whose "nothing is configured here" page
	// this response is (see takeover.go).
	Takeover   string `json:"takeover,omitempty"`
	TakeoverFP string `json:"takeover_fp,omitempty"`
}

// hostname returns the result's host without the port.
func (p probeResult) hostname() string { return stripPort(p.Host) }

func (p probeResult) line() string {
	parts := []string{p.URL, fmt.Sprintf("[%d]", p.Status)}
	if p.Title != "" {
		parts = append(parts, "["+p.Title+"]")
	}
	if p.Server != "" {
		parts = append(parts, "[server:"+p.Server+"]")
	}
	if len(p.Tech) > 0 {
		parts = append(parts, "[tech:"+strings.Join(p.Tech, ",")+"]")
	}
	parts = append(parts, fmt.Sprintf("[len:%d]", p.ContentLength))
	if p.IP != "" {
		ip := p.IP
		if p.CDN != "" {
			ip += " " + p.CDN
		}
		parts = append(parts, "[ip:"+ip+"]")
	}
	if p.FaviconHash != "" {
		parts = append(parts, "[favicon:"+p.FaviconHash+"]")
	}
	if p.Location != "" {
		parts = append(parts, "[-> "+p.Location+"]")
	}
	return strings.Join(parts, " ")
}

// probeTarget is one host and the port to probe on it. Port 0 means "no
// port information": the default HTTPS and HTTP ports are both tried.
type probeTarget struct {
	Host string
	Port int
}

// probeOptions tunes probeTargets.
type probeOptions struct {
	// Ctx, when set, stops the probe early: no new target is started once
	// it is done (requests already sent finish, within the timeout).
	Ctx context.Context
	// OnDone, when set, is called (from several goroutines) for every
	// target the probe got through, whether it answered or not.
	OnDone         func(probeTarget)
	Concurrency    int
	TimeoutSeconds int
	// Inspect, when set, is given every response body and returns the name
	// of the service whose unclaimed-resource page it is ("" for none).
	Inspect func(host string, body []byte) (service, fingerprint string)
	// Favicons fetches and hashes each service's favicon (one more request).
	Favicons bool
}

// candidateURLs lists the URLs to try for a target, in order. Each group is
// tried until one answers: a port speaks either TLS or plain HTTP, so once
// HTTPS answers there is nothing to gain from sending plain HTTP to it.
// With no port information both default ports are probed, and both are
// kept when both answer -- a site's plain-HTTP side is regularly a
// different app (or an un-redirected copy) than its HTTPS side.
func (t probeTarget) candidateURLs() [][]string {
	h := strings.ToLower(strings.TrimSpace(t.Host))
	switch t.Port {
	case 0:
		return [][]string{{"https://" + h}, {"http://" + h}}
	case 80:
		return [][]string{{"http://" + h}}
	case 443:
		return [][]string{{"https://" + h}}
	default:
		hp := net.JoinHostPort(h, strconv.Itoa(t.Port))
		return [][]string{{"https://" + hp, "http://" + hp}}
	}
}

// probeTargets requests every target and returns one result per web service
// that answered.
func probeTargets(targets []probeTarget, opts probeOptions) []probeResult {
	concurrency := opts.Concurrency
	if concurrency <= 0 || concurrency > probeConcurrencyCap {
		concurrency = probeConcurrencyCap
	}
	timeout := time.Duration(min(max(opts.TimeoutSeconds, 1), probeTimeoutCapSeconds)) * time.Second
	tr := netx.Transport()
	tr.DisableKeepAlives = true
	rt := netx.Wrap(tr)
	client := &http.Client{Timeout: timeout, Transport: rt, CheckRedirect: netx.NoRedirect}
	follow := &http.Client{
		Timeout:   timeout,
		Transport: rt,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	seen := map[probeTarget]struct{}{}
	var (
		mu  sync.Mutex
		out []probeResult
		wg  sync.WaitGroup
		sem = make(chan struct{}, concurrency)
	)
	ctx := opts.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
dispatch:
	for _, t := range targets {
		t.Host = strings.ToLower(strings.TrimSpace(t.Host))
		if t.Host == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break dispatch
		}
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func(t probeTarget) {
			defer func() { <-sem; wg.Done() }()
			for _, group := range t.candidateURLs() {
				for _, u := range group {
					if ctx.Err() != nil {
						return // skipped or interrupted: not done, probed again later
					}
					r, ok := probeOne(ctx, client, follow, u, opts)
					if !ok {
						continue
					}
					// A CDN's own "origin unreachable" page on one of its
					// alternate ports says nothing about the target.
					if r.Status >= 520 && r.Status <= 530 && r.Port != 80 && r.Port != 443 {
						break
					}
					mu.Lock()
					out = append(out, r)
					mu.Unlock()
					break
				}
			}
			// A request cut short by a skip says nothing about the target:
			// it only counts as probed when the probe ran to the end.
			if opts.OnDone != nil && ctx.Err() == nil {
				opts.OnDone(t)
			}
		}(t)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// probeHosts probes each host (or host:port) on its default ports.
func probeHosts(hosts []string, concurrency, timeoutSeconds int) []probeResult {
	var targets []probeTarget
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if host, port, err := net.SplitHostPort(h); err == nil {
			if p, err := strconv.Atoi(port); err == nil {
				targets = append(targets, probeTarget{host, p})
				continue
			}
		}
		targets = append(targets, probeTarget{h, 0})
	}
	return probeTargets(targets, probeOptions{Concurrency: concurrency, TimeoutSeconds: timeoutSeconds})
}

func probeOne(ctx context.Context, client, follow *http.Client, u string, opts probeOptions) (probeResult, bool) {
	remote := ""
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(ci httptrace.GotConnInfo) {
			if ci.Conn != nil {
				remote, _, _ = net.SplitHostPort(ci.Conn.RemoteAddr().String())
			}
		},
	})
	req, err := http.NewRequestWithContext(traced, http.MethodGet, u+"/", nil)
	if err != nil {
		return probeResult{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probeBodyLimit))

	host := req.URL.Hostname()
	r := probeResult{
		URL:           u,
		Host:          req.URL.Host,
		Port:          urlPort(req.URL),
		IP:            remote,
		CDN:           cdnOfIP(remote),
		Status:        resp.StatusCode,
		Title:         extractTitle(body),
		Server:        resp.Header.Get("Server"),
		ContentType:   strings.Split(resp.Header.Get("Content-Type"), ";")[0],
		ContentLength: len(body),
		Location:      resp.Header.Get("Location"),
		Tech:          detectTech(resp.Header, body),
		TLSNames:      certNames(resp.TLS),
		CSPHosts:      cspHosts(resp.Header),
		BodyHash:      bodyHash(body, host),
	}
	if resp.ContentLength > int64(r.ContentLength) {
		r.ContentLength = int(resp.ContentLength)
	}
	if opts.Inspect != nil {
		r.Takeover, r.TakeoverFP = opts.Inspect(host, body)
	}

	page, pageBody := req.URL, body
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && r.Location != "" {
		if freq, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"/", nil); err == nil {
			if fresp, err := follow.Do(freq); err == nil {
				pageBody, _ = io.ReadAll(io.LimitReader(fresp.Body, probeBodyLimit))
				fresp.Body.Close()
				page = fresp.Request.URL
				if r.Title == "" {
					r.Title = extractTitle(pageBody)
				}
				for _, t := range detectTech(fresp.Header, pageBody) {
					if !containsStr(r.Tech, t) {
						r.Tech = append(r.Tech, t)
					}
				}
				sort.Strings(r.Tech)
			}
		}
	}
	r.Scripts = extractScripts(page, pageBody)
	if opts.Favicons && resp.StatusCode < 500 {
		r.FaviconHash = fetchFaviconHash(ctx, follow, page, pageBody)
	}
	return r, true
}

func urlPort(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// certNames returns the leaf certificate's CN and DNS SANs, lowercased and
// without a "*." wildcard prefix.
func certNames(state *tls.ConnectionState) []string {
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]
	names := append([]string{cert.Subject.CommonName}, cert.DNSNames...)
	var out []string
	for _, n := range names {
		n = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*.")
		if n != "" && hostnameRe.MatchString(n) {
			out = append(out, n)
		}
	}
	return uniqueSorted(out)
}

// cspHosts returns the hostnames listed as sources in the response's
// Content-Security-Policy: a site's own API, asset and auth hosts are
// usually all there.
func cspHosts(h http.Header) []string {
	var out []string
	for _, name := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for _, policy := range h.Values(name) {
			for _, tok := range strings.FieldsFunc(policy, func(c rune) bool { return c == ' ' || c == ';' || c == ',' }) {
				tok = strings.ToLower(strings.Trim(tok, `'"`))
				if i := strings.Index(tok, "://"); i >= 0 {
					tok = tok[i+3:]
				}
				if i := strings.IndexAny(tok, "/?#"); i >= 0 {
					tok = tok[:i]
				}
				tok = strings.TrimPrefix(tok, "*.")
				if i := strings.LastIndex(tok, ":"); i >= 0 {
					tok = tok[:i]
				}
				if strings.Contains(tok, ".") && !strings.Contains(tok, "*") && hostnameRe.MatchString(tok) {
					out = append(out, tok)
				}
			}
		}
	}
	return uniqueSorted(out)
}

// bodyHash fingerprints a page with the requested hostname removed, so the
// same default page served for many names hashes the same.
func bodyHash(body []byte, host string) string {
	if len(body) == 0 {
		return ""
	}
	b := bytes.ToLower(body)
	if host != "" {
		b = bytes.ReplaceAll(b, []byte(strings.ToLower(host)), nil)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

var iconLinkRe = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*["']?[^"'>]*icon[^"'>]*["']?[^>]*>`)
var hrefRe = regexp.MustCompile(`(?is)\bhref\s*=\s*["']?([^"'\s>]+)`)

// fetchFaviconHash downloads the page's favicon and returns its hash ("" if
// there is none).
func fetchFaviconHash(ctx context.Context, client *http.Client, page *url.URL, body []byte) string {
	ref := "/favicon.ico"
	if tag := iconLinkRe.Find(body); tag != nil {
		if m := hrefRe.FindSubmatch(tag); m != nil {
			ref = html.UnescapeString(string(m[1]))
		}
	}
	if strings.HasPrefix(ref, "data:") {
		return ""
	}
	rel, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	u := page.ResolveReference(rel)
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, faviconLimit))
	if resp.StatusCode != http.StatusOK || len(data) == 0 || strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		return ""
	}
	return faviconHash(data)
}

// faviconHash is the favicon hash used by Shodan, Censys and FOFA: the
// 32-bit MurmurHash3 of the icon's base64 encoding as Python's
// base64.encodebytes produces it (a newline every 76 characters and at the
// end), printed as a signed integer.
func faviconHash(data []byte) string {
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteByte('\n')
		enc = enc[76:]
	}
	b.WriteString(enc)
	b.WriteByte('\n')
	return strconv.Itoa(int(int32(murmur3_32([]byte(b.String()), 0))))
}

// murmur3_32 is MurmurHash3 (x86, 32-bit).
func murmur3_32(data []byte, seed uint32) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	h := seed
	n := len(data)
	for i := 0; i+4 <= n; i += 4 {
		k := uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16 | uint32(data[i+3])<<24
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
		h = h<<13 | h>>19
		h = h*5 + 0xe6546b64
	}
	var k uint32
	tail := data[n-n%4:]
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
	}
	h ^= uint32(n)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// probeOutputs renders live_hosts.txt (one base URL per line), the
// http_probe.txt detail lines, a status-code histogram and http_probe.json.
func probeOutputs(res []probeResult) (live, detail []string, statusCounts map[int]int, js []byte) {
	statusCounts = map[int]int{}
	for _, r := range res {
		live = append(live, r.URL)
		detail = append(detail, r.line())
		statusCounts[r.Status]++
	}
	js, _ = json.MarshalIndent(res, "", "  ")
	return
}

// faviconGroups renders favicons.txt: every favicon hash with the services
// that use it, most shared first.
func faviconGroups(res []probeResult) []string {
	return groupLines(res, func(r probeResult) string { return r.FaviconHash }, 1, "http.favicon.hash:%s")
}

// pageClusters renders page_clusters.txt: groups of 3+ services that serve
// byte-identical content (default pages, parked domains, a wildcard vhost).
func pageClusters(res []probeResult) []string {
	return groupLines(res, func(r probeResult) string {
		if r.BodyHash == "" {
			return ""
		}
		return fmt.Sprintf("%s status=%d title=%q", r.BodyHash, r.Status, r.Title)
	}, 3, "%s")
}

func groupLines(res []probeResult, key func(probeResult) string, minSize int, format string) []string {
	groups := map[string][]string{}
	for _, r := range res {
		if k := key(r); k != "" {
			groups[k] = append(groups[k], r.URL)
		}
	}
	ks := make([]string, 0, len(groups))
	for k, urls := range groups {
		if len(urls) >= minSize {
			ks = append(ks, k)
		}
	}
	sort.Slice(ks, func(i, j int) bool {
		if len(groups[ks[i]]) != len(groups[ks[j]]) {
			return len(groups[ks[i]]) > len(groups[ks[j]])
		}
		return ks[i] < ks[j]
	})
	var out []string
	for _, k := range ks {
		urls := groups[k]
		shown := urls
		more := ""
		if len(shown) > 25 {
			shown, more = shown[:25], fmt.Sprintf(" (+%d more)", len(urls)-25)
		}
		out = append(out, fmt.Sprintf(format+"  [%d]  %s%s", k, len(urls), strings.Join(shown, " "), more))
	}
	return out
}

var scriptSrcRe = regexp.MustCompile(`(?is)<script[^>]+src\s*=\s*["']([^"']+)["']`)

// extractScripts returns the absolute URL of every <script src> in body.
func extractScripts(base *url.URL, body []byte) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, m := range scriptSrcRe.FindAllSubmatch(body, -1) {
		ref, err := url.Parse(strings.TrimSpace(html.UnescapeString(string(m[1]))))
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		abs.Fragment = ""
		v := abs.String()
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " ")
	if len(t) > 120 {
		t = t[:120] + "..."
	}
	return t
}

// techRule identifies a technology from a response header, a cookie name or
// a body marker. Deliberately a small, high-signal set -- enough to triage
// which hosts run what (WordPress, Jenkins, Grafana, an exposed Spring Boot
// actuator...) without pulling in a full fingerprint database.
type techRule struct {
	name   string
	header [2]string // header name, substring of its value ("" = any)
	cookie string
	body   string
}

var techRules = []techRule{
	{name: "Cloudflare", header: [2]string{"Server", "cloudflare"}},
	{name: "Cloudflare", header: [2]string{"Cf-Ray", ""}},
	{name: "Akamai", header: [2]string{"Server", "AkamaiGHost"}},
	{name: "Akamai", header: [2]string{"X-Akamai-Transformed", ""}},
	{name: "AWS CloudFront", header: [2]string{"Via", "cloudfront"}},
	{name: "AWS CloudFront", header: [2]string{"X-Amz-Cf-Id", ""}},
	{name: "AWS S3", header: [2]string{"Server", "AmazonS3"}},
	{name: "AWS ELB", header: [2]string{"Server", "awselb"}},
	{name: "Fastly", header: [2]string{"X-Served-By", "cache-"}},
	{name: "Varnish", header: [2]string{"Via", "varnish"}},
	{name: "Azure", header: [2]string{"X-Azure-Ref", ""}},
	{name: "Google Cloud", header: [2]string{"Via", "1.1 google"}},
	{name: "Vercel", header: [2]string{"Server", "Vercel"}},
	{name: "Netlify", header: [2]string{"Server", "Netlify"}},
	{name: "Imperva", header: [2]string{"X-Iinfo", ""}},
	{name: "Sucuri", header: [2]string{"X-Sucuri-Id", ""}},
	{name: "nginx", header: [2]string{"Server", "nginx"}},
	{name: "Apache", header: [2]string{"Server", "Apache"}},
	{name: "IIS", header: [2]string{"Server", "Microsoft-IIS"}},
	{name: "Envoy", header: [2]string{"Server", "envoy"}},
	{name: "Caddy", header: [2]string{"Server", "Caddy"}},
	{name: "PHP", header: [2]string{"X-Powered-By", "PHP"}},
	{name: "PHP", cookie: "PHPSESSID"},
	{name: "ASP.NET", header: [2]string{"X-Powered-By", "ASP.NET"}},
	{name: "ASP.NET", header: [2]string{"X-AspNet-Version", ""}},
	{name: "ASP.NET", cookie: "ASP.NET_SessionId"},
	{name: "Express", header: [2]string{"X-Powered-By", "Express"}},
	{name: "Next.js", header: [2]string{"X-Powered-By", "Next.js"}},
	{name: "Next.js", body: "__NEXT_DATA__"},
	{name: "Nuxt.js", body: "__NUXT__"},
	{name: "Java", cookie: "JSESSIONID"},
	{name: "Laravel", cookie: "laravel_session"},
	{name: "Django", cookie: "csrftoken"},
	{name: "Rails", cookie: "_session_id"},
	{name: "WordPress", body: "/wp-content/"},
	{name: "WordPress", body: "/wp-includes/"},
	{name: "Drupal", header: [2]string{"X-Generator", "Drupal"}},
	{name: "Drupal", body: "Drupal.settings"},
	{name: "Joomla", body: "/media/jui/"},
	{name: "Magento", body: "Mage.Cookies"},
	{name: "Shopify", header: [2]string{"X-ShopId", ""}},
	{name: "React", body: "data-reactroot"},
	{name: "Angular", body: "ng-version="},
	{name: "Vue.js", body: "data-v-app"},
	{name: "Jenkins", header: [2]string{"X-Jenkins", ""}},
	{name: "GitLab", body: "gon.gitlab_url"},
	{name: "Grafana", body: "grafana-app"},
	{name: "Kibana", header: [2]string{"Kbn-Name", ""}},
	{name: "Jira", body: "ajs-jira-base-url"},
	{name: "Confluence", body: "ajs-confluence-base-url"},
	{name: "Spring Boot", body: "Whitelabel Error Page"},
	{name: "Swagger UI", body: "swagger-ui"},
	{name: "GraphQL", body: "GraphiQL"},
	{name: "phpMyAdmin", body: "phpMyAdmin"},
	{name: "Keycloak", body: "kc-form-login"},
	{name: "Okta", body: "okta-sign-in"},
	{name: "Directory listing", body: "<title>Index of /"},
}

func detectTech(h http.Header, body []byte) []string {
	b := string(body)
	cookies := strings.Join(h.Values("Set-Cookie"), ";")
	set := map[string]struct{}{}
	for _, r := range techRules {
		hit := false
		switch {
		case r.header[0] != "":
			v := h.Get(r.header[0])
			hit = v != "" && (r.header[1] == "" || strings.Contains(strings.ToLower(v), strings.ToLower(r.header[1])))
		case r.cookie != "":
			hit = strings.Contains(cookies, r.cookie+"=")
		case r.body != "":
			hit = strings.Contains(b, r.body)
		}
		if hit {
			set[r.name] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func formatStatusCounts(m map[int]int) string {
	codes := make([]int, 0, len(m))
	for c := range m {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	parts := make([]string, 0, len(codes))
	for _, c := range codes {
		parts = append(parts, fmt.Sprintf("%d:%d", c, m[c]))
	}
	return strings.Join(parts, " ")
}
