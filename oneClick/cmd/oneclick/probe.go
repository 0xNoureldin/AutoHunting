package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const browserUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

const (
	probeTimeoutCapSeconds = 10
	probeConcurrencyCap    = 50
	probeBodyLimit         = 512 * 1024
)

// probeResult is one live web service, httpx-style.
type probeResult struct {
	URL           string   `json:"url"`
	Host          string   `json:"host"`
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
}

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
	if p.Location != "" {
		parts = append(parts, "[-> "+p.Location+"]")
	}
	return strings.Join(parts, " ")
}

// probeHosts requests every host (or host:port) over HTTPS and HTTP and
// returns one result per scheme that answered. Both schemes are kept when
// both answer: a site's plain-HTTP side is regularly a different app (or
// an un-redirected copy of it) than its HTTPS side.
func probeHosts(hosts []string, concurrency, timeoutSeconds int) []probeResult {
	if concurrency <= 0 || concurrency > probeConcurrencyCap {
		concurrency = probeConcurrencyCap
	}
	timeout := time.Duration(min(max(timeoutSeconds, 1), probeTimeoutCapSeconds)) * time.Second
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:   true,
			MaxIdleConnsPerHost: 1,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	follow := &http.Client{
		Timeout:   timeout,
		Transport: client.Transport,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	seen := map[string]struct{}{}
	var targets []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		for _, scheme := range []string{"https", "http"} {
			u := scheme + "://" + h + "/"
			if _, ok := seen[u]; ok {
				continue
			}
			seen[u] = struct{}{}
			targets = append(targets, u)
		}
	}

	var (
		mu  sync.Mutex
		out []probeResult
		wg  sync.WaitGroup
		sem = make(chan struct{}, concurrency)
	)
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(u string) {
			defer func() { <-sem; wg.Done() }()
			if r, ok := probeOne(client, follow, u); ok {
				mu.Lock()
				out = append(out, r)
				mu.Unlock()
			}
		}(t)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

func probeOne(client, follow *http.Client, u string) (probeResult, bool) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return probeResult{}, false
	}
	req.Header.Set("User-Agent", browserUA)
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probeBodyLimit))

	r := probeResult{
		URL:           strings.TrimSuffix(u, "/"),
		Host:          req.URL.Host,
		Status:        resp.StatusCode,
		Title:         extractTitle(body),
		Server:        resp.Header.Get("Server"),
		ContentType:   strings.Split(resp.Header.Get("Content-Type"), ";")[0],
		ContentLength: len(body),
		Location:      resp.Header.Get("Location"),
		Tech:          detectTech(resp.Header, body),
	}
	if resp.ContentLength > int64(r.ContentLength) {
		r.ContentLength = int(resp.ContentLength)
	}

	page, pageBody := req.URL, body
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && r.Location != "" {
		if freq, err := http.NewRequest(http.MethodGet, u, nil); err == nil {
			freq.Header.Set("User-Agent", browserUA)
			if fresp, err := follow.Do(freq); err == nil {
				pageBody, _ = io.ReadAll(io.LimitReader(fresp.Body, probeBodyLimit))
				fresp.Body.Close()
				page = fresp.Request.URL
			}
		}
	}
	r.Scripts = extractScripts(page, pageBody)
	return r, true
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
