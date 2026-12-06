// Package headless loads each seed in a real browser and records every URL
// the page touches: the requests it makes (not only the responses that came
// back), the parameter names of the bodies it POSTs, the links in the
// rendered DOM, and its forms with the names of their fields.
//
// One Chrome process serves the whole run. Launching a browser per seed
// (what this package used to do) costs a second or more and a few hundred
// megabytes each time; here every seed gets a tab -- in its own isolated
// browser context, so cookies and storage of one target never reach another
// -- and Options.Concurrency bounds how many tabs are open at once.
//
// The browser follows the netx target policy as far as a browser can:
// resolve overrides, proxy and User-Agent through Chrome flags, the extra
// headers and the exclusion list through the DevTools protocol, and the
// per-host rate limit before each navigation.
package headless

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
	"github.com/noureldinSAF/AutoHunting/netx"
)

type Options struct {
	Concurrency    int           // tabs open at once
	Timeout        time.Duration // per target
	Wait           time.Duration // after load
	ChromePath     string
	Headless       bool
	NoSandbox      bool
	DisableGPU     bool
	DisableDevShm  bool
	ExtraAllocator []chromedp.ExecAllocatorOption

	// Scope reports whether URLs on host (a bare hostname) are recorded.
	// nil means "same registrable domain as the seed".
	Scope func(host string) bool
}

func (o Options) withDefaults() Options {
	if o.Concurrency <= 0 {
		o.Concurrency = 3
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Wait <= 0 {
		o.Wait = 8 * time.Second
	}
	// The post-load wait has to fit inside the per-target budget, or every
	// target would end in "deadline exceeded" before its DOM is read.
	if o.Wait > o.Timeout/2 {
		o.Wait = o.Timeout / 2
	}
	if strings.TrimSpace(o.ChromePath) == "" {
		if runtime.GOOS == "windows" {
			o.ChromePath = `C:\Program Files\Google\Chrome\Application\chrome.exe`
		} else {
			o.ChromePath = "/usr/bin/google-chrome"
		}
	}

	if !o.Headless {
		o.Headless = true
	}
	if !o.NoSandbox {
		o.NoSandbox = true
	}
	if !o.DisableGPU {
		o.DisableGPU = true
	}
	if !o.DisableDevShm {
		o.DisableDevShm = true
	}
	return o
}

const (
	// maxRelaunches is how often a browser that died mid-run is started
	// again. With one browser for the whole run, a crash must not cost
	// every remaining seed.
	maxRelaunches = 3

	// domGrace is the extra time allowed to read the DOM of a page whose
	// load ran into the per-target timeout: the document is usually there,
	// with one slow resource keeping the load event from firing.
	domGrace = 5 * time.Second

	// maxDOMLinks bounds what one page's DOM contributes.
	maxDOMLinks = 5000

	// maxPostBody bounds the request body parsed for parameter names.
	maxPostBody = 1 << 20
)

// launches counts Chrome processes started by this package (tests assert
// that a run uses one).
var launches atomic.Int64

// SeedResult is what one seed's tab produced. URLs may be non-empty even
// when Err is set (a page that timed out after it had made requests).
type SeedResult struct {
	Seed string
	URLs []string
	Err  error
}

// EnumerateAll loads every seed in its own tab of one shared browser, at
// most opts.Concurrency tabs at a time, and hands each seed's result to
// onResult as soon as it is ready. onResult is called from several
// goroutines. The returned error is non-nil only when Chrome could not be
// started at all, in which case onResult was never called.
func EnumerateAll(ctx context.Context, seeds []string, opts Options, onResult func(SeedResult)) error {
	if len(seeds) == 0 {
		return nil
	}
	b, err := NewBrowser(ctx, opts)
	if err != nil {
		return err
	}
	defer b.Close()

	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < min(b.opts.Concurrency, len(seeds)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seed := range jobs {
				urls, err := b.Scan(ctx, seed)
				onResult(SeedResult{Seed: seed, URLs: urls, Err: err})
			}
		}()
	}
	for _, seed := range seeds {
		jobs <- seed
	}
	close(jobs)
	wg.Wait()
	return nil
}

// Enumerate scans a single start target and returns unique informational
// in-scope URLs. It starts a browser of its own; use EnumerateAll (or a
// Browser) for more than one target.
func Enumerate(ctx context.Context, start string, opts Options) ([]string, error) {
	b, err := NewBrowser(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	return b.Scan(ctx, start)
}

// Browser is one Chrome process; every Scan opens a tab in it.
type Browser struct {
	opts   Options
	parent context.Context

	mu         sync.Mutex
	ctx        context.Context // chromedp browser context; done when Chrome exits
	cancel     context.CancelFunc
	relaunches int
	closed     bool
}

// NewBrowser starts Chrome. If the configured binary does not exist, a
// working Chrome/Chromium is looked up on PATH and, failing that,
// installed (see ensureChromeAvailable), and the launch is retried with it.
func NewBrowser(ctx context.Context, opts Options) (*Browser, error) {
	opts = opts.withDefaults()
	bctx, cancel, err := launch(ctx, opts)
	if err != nil && isChromeNotFound(err) {
		logify.Errorf("headless: Chrome not found at %q (%v) -- looking for an installed browser, installing one if there is none", opts.ChromePath, err)
		resolvedPath, installErr := ensureChromeAvailable()
		if installErr != nil {
			return nil, fmt.Errorf("%w (auto-install also failed: %v)", err, installErr)
		}
		logify.Infof("headless: using %s", resolvedPath)
		opts.ChromePath = resolvedPath
		bctx, cancel, err = launch(ctx, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("headless: starting Chrome: %w", err)
	}
	return &Browser{opts: opts, parent: ctx, ctx: bctx, cancel: cancel}, nil
}

// Close shuts the browser down.
func (b *Browser) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	b.cancel()
}

// browser returns the live browser context, starting Chrome again if it
// has exited.
func (b *Browser) browser() (context.Context, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, errors.New("headless: browser is closed")
	}
	if b.ctx.Err() == nil {
		return b.ctx, nil
	}
	if err := b.parent.Err(); err != nil {
		return nil, err
	}
	if b.relaunches >= maxRelaunches {
		return nil, fmt.Errorf("headless: Chrome exited %d times during this run, not starting it again", b.relaunches+1)
	}
	b.relaunches++
	b.cancel()
	logify.Errorf("headless: Chrome exited unexpectedly, starting it again (%d/%d)", b.relaunches, maxRelaunches)
	bctx, cancel, err := launch(b.parent, b.opts)
	if err != nil {
		return nil, fmt.Errorf("headless: restarting Chrome: %w", err)
	}
	b.ctx, b.cancel = bctx, cancel
	return b.ctx, nil
}

// launch starts one Chrome process and returns its browser context.
// chromedp bakes the executable path into the allocator, so retrying with
// a different binary needs a new allocator rather than the failed one.
func launch(parent context.Context, opts Options) (context.Context, context.CancelFunc, error) {
	allocOpts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(opts.ChromePath),
		chromedp.Flag("headless", opts.Headless),
		chromedp.Flag("no-sandbox", opts.NoSandbox),
		chromedp.Flag("disable-gpu", opts.DisableGPU),
		chromedp.Flag("disable-dev-shm-usage", opts.DisableDevShm),
		// Self-signed/mismatched certs are common on staging and internal
		// hosts; without this Chrome shows an interstitial and loads nothing.
		chromedp.Flag("ignore-certificate-errors", true),
	)
	// The target policy a browser can take as flags: resolve overrides,
	// proxy, User-Agent.
	for name, value := range netx.ChromeFlags() {
		allocOpts = append(allocOpts, chromedp.Flag(name, value))
	}
	if len(opts.ExtraAllocator) > 0 {
		allocOpts = append(allocOpts, opts.ExtraAllocator...)
	}

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(parent, allocOpts...)
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	cancel := func() {
		cancelBrowser()
		cancelAlloc()
	}
	// Run with no actions starts the process and its first (idle) tab,
	// which keeps the browser alive between seeds.
	if err := chromedp.Run(browserCtx); err != nil {
		cancel()
		return nil, nil, err
	}
	launches.Add(1)
	return browserCtx, cancel, nil
}

// Scan loads seed in a new tab and returns the unique informational
// in-scope URLs it observed. Partial results are returned with the error
// when the page fails or times out.
func (b *Browser) Scan(ctx context.Context, seed string) ([]string, error) {
	startURL := normalizeTarget(seed)
	if startURL == "" {
		return nil, errors.New("empty start")
	}
	u0, err := url.Parse(startURL)
	if err != nil || u0.Host == "" {
		return nil, fmt.Errorf("invalid start url: %q", seed)
	}
	host := utils.CleanHost(u0.Hostname())
	if netx.Excluded(host) {
		return nil, fmt.Errorf("%w: %s", netx.ErrExcluded, host)
	}
	inScope := b.opts.Scope
	if inScope == nil {
		inScope = utils.SameRegistrableDomain(host)
	}

	browserCtx, err := b.browser()
	if err != nil {
		return nil, err
	}

	// A tab of its own, in a browser context of its own.
	tabCtx, cancelTab, err := newIsolatedTab(browserCtx)
	if err != nil {
		return nil, fmt.Errorf("opening a tab: %w", err)
	}
	defer cancelTab()
	stop := context.AfterFunc(ctx, cancelTab) // the caller giving up closes the tab
	defer stop()

	runCtx, cancelRun := context.WithTimeout(tabCtx, b.opts.Timeout)
	defer cancelRun()

	col := &collector{inScope: inScope, seen: map[string]struct{}{}}
	var pending sync.WaitGroup // request bodies being fetched

	chromedp.ListenTarget(runCtx, func(ev any) {
		switch e := ev.(type) {
		case *network.EventRequestWillBeSent:
			if e.Request == nil || e.Request.URL == "" {
				return
			}
			// Requests, not only responses: a request that fails, is
			// blocked, or is still pending when the tab closes names an
			// endpoint all the same.
			col.add(e.Request.URL)
			if !e.Request.HasPostData || !methodHasBody(e.Request.Method) {
				return
			}
			contentType := headerValue(e.Request.Headers, "Content-Type")
			if body, ok := inlinePostData(e.Request); ok {
				col.add(utils.WithParamNames(e.Request.URL, bodyParamNames(contentType, body)))
				return
			}
			// Too large to be included in the event: ask for it, off the
			// event goroutine (a CDP call from inside the listener would
			// deadlock).
			reqURL, id := e.Request.URL, e.RequestID
			pending.Add(1)
			go func() {
				defer pending.Done()
				c := chromedp.FromContext(runCtx)
				if c == nil || c.Target == nil {
					return
				}
				data, err := network.GetRequestPostData(id).Do(cdp.WithExecutor(runCtx, c.Target))
				if err != nil {
					return
				}
				col.add(utils.WithParamNames(reqURL, bodyParamNames(contentType, []byte(data))))
			}()
		case *network.EventResponseReceived:
			if e.Response != nil && e.Response.URL != "" {
				col.add(e.Response.URL)
			}
		}
	})

	half := b.opts.Wait / 2
	tasks := chromedp.Tasks{network.Enable()}
	if headers := netx.ExtraHeaders(); len(headers) > 0 {
		h := network.Headers{}
		for name, value := range headers {
			h[name] = value
		}
		tasks = append(tasks, network.SetExtraHTTPHeaders(h))
	}
	if patterns := excludedURLPatterns(); len(patterns) > 0 {
		// The page's own requests (scripts, XHR, redirects) must not reach
		// an excluded host either.
		tasks = append(tasks, network.SetBlockedURLs(patterns))
	}
	tasks = append(tasks,
		chromedp.ActionFunc(func(ctx context.Context) error { return netx.Wait(ctx, host) }),
		chromedp.Navigate(startURL),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Sleep(half),
		// Scroll to the bottom once: lazy-loaded content and the requests
		// behind it only exist after a scroll.
		chromedp.Evaluate(scrollJS, nil),
		chromedp.Sleep(b.opts.Wait-half),
	)
	runErr := chromedp.Run(runCtx, tasks...)

	// Read the DOM -- also after a load that timed out, on a short grace
	// period of its own.
	domCtx, cancelDOM := context.WithTimeout(tabCtx, domGrace)
	var dom domSnapshot
	if err := chromedp.Run(domCtx, chromedp.Evaluate(collectJS, &dom)); err == nil {
		for _, link := range dom.Links {
			col.add(link)
		}
		for _, f := range dom.Forms {
			col.add(f.Action)
			if len(f.Names) > 0 {
				col.add(utils.WithParamNames(f.Action, f.Names))
			}
		}
	} else if runErr == nil && ctx.Err() == nil {
		runErr = fmt.Errorf("reading the DOM: %w", err)
	}
	cancelDOM()
	pending.Wait()

	out := col.list()
	if runErr != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		return out, runErr
	}
	return out, nil
}

// newIsolatedTab opens a tab in a fresh browser context (Chrome's
// equivalent of an incognito profile: its own cookies, storage and cache),
// so nothing one target sets is ever sent to another. The returned cancel
// closes the tab and disposes of the context.
//
// The context and its target are created by hand rather than with
// chromedp.WithNewBrowserContext: a full Chrome (as opposed to the old
// headless shell) only creates a tab in a new browser context when asked
// for a new window, which chromedp does not do ("Failed to open new tab -
// no browser is open"). If the browser refuses anyway, the tab is opened in
// the shared default context: no isolation, but the scan still runs.
func newIsolatedTab(browserCtx context.Context) (context.Context, context.CancelFunc, error) {
	tabCtx, cancelTab := isolatedTabContext(browserCtx)
	// Attach to the tab now, with the tab's own context. chromedp ties the
	// tab's event loop to the context of the first Run; if that were the
	// per-target timeout context, the tab would go deaf the moment the
	// timeout fired and the DOM could no longer be read.
	if err := chromedp.Run(tabCtx); err != nil {
		cancelTab()
		return nil, nil, err
	}
	return tabCtx, cancelTab, nil
}

func isolatedTabContext(browserCtx context.Context) (context.Context, context.CancelFunc) {
	c := chromedp.FromContext(browserCtx)
	if c == nil || c.Browser == nil {
		return chromedp.NewContext(browserCtx)
	}
	executor := cdp.WithExecutor(browserCtx, c.Browser)
	contextID, err := target.CreateBrowserContext().WithDisposeOnDetach(true).Do(executor)
	if err != nil {
		return chromedp.NewContext(browserCtx)
	}
	dispose := func() {
		// browserCtx may be the reason we are closing; use a short-lived
		// context of our own for the clean-up call.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = target.DisposeBrowserContext(contextID).Do(cdp.WithExecutor(ctx, c.Browser))
	}
	targetID, err := target.CreateTarget("about:blank").WithBrowserContextID(contextID).WithNewWindow(true).Do(executor)
	if err != nil {
		dispose()
		return chromedp.NewContext(browserCtx)
	}
	tabCtx, cancelTab := chromedp.NewContext(browserCtx, chromedp.WithTargetID(targetID))
	var once sync.Once
	return tabCtx, func() {
		once.Do(func() {
			cancelTab()
			dispose()
		})
	}
}

// collector gathers a tab's URLs: normalized, informational, in scope,
// unique.
type collector struct {
	inScope func(host string) bool

	mu   sync.Mutex
	seen map[string]struct{}
	out  []string
}

func (c *collector) add(raw string) {
	u := normalizeCapturedURL(raw)
	if u == "" || !isInformational(u) || !c.inScope(utils.HostOfURL(u)) {
		return
	}
	c.mu.Lock()
	if _, ok := c.seen[u]; !ok {
		c.seen[u] = struct{}{}
		c.out = append(c.out, u)
	}
	c.mu.Unlock()
}

func (c *collector) list() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.out...)
}

const scrollJS = `(() => {
  const h = Math.max(document.body ? document.body.scrollHeight : 0,
                     document.documentElement ? document.documentElement.scrollHeight : 0);
  window.scrollTo(0, h);
  return h;
})()`

// collectJS returns the links and forms of the rendered document. Attributes
// are read with getAttribute and resolved by hand: a form's "action" (or
// "elements") property is shadowed by a field with that name.
var collectJS = fmt.Sprintf(`(() => {
  const out = {links: [], forms: []};
  const abs = (v) => { try { return new URL(v, document.baseURI).href; } catch (e) { return ''; } };
  for (const a of document.querySelectorAll('a[href]')) {
    if (out.links.length >= %d) break;
    const href = abs(a.getAttribute('href'));
    if (href) out.links.push(href);
  }
  for (const f of document.querySelectorAll('form')) {
    const action = abs(f.getAttribute('action') || '');
    if (!action) continue;
    const names = [];
    for (const el of f.querySelectorAll('input[name], select[name], textarea[name]')) {
      names.push(el.getAttribute('name'));
    }
    out.forms.push({action: action, names: names});
  }
  return out;
})()`, maxDOMLinks)

type domSnapshot struct {
	Links []string `json:"links"`
	Forms []struct {
		Action string   `json:"action"`
		Names  []string `json:"names"`
	} `json:"forms"`
}

func methodHasBody(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH":
		return true
	}
	return false
}

func headerValue(h network.Headers, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

// inlinePostData returns the request body carried by the event itself.
// ok is false when the body was left out (too long), in which case it has
// to be requested with Network.getRequestPostData.
func inlinePostData(r *network.Request) (body []byte, ok bool) {
	if len(r.PostDataEntries) == 0 {
		return nil, false
	}
	for _, entry := range r.PostDataEntries {
		if entry == nil || entry.Bytes == "" {
			// A file part or a blob: no bytes in the event.
			continue
		}
		b, err := base64.StdEncoding.DecodeString(entry.Bytes)
		if err != nil {
			return nil, false
		}
		body = append(body, b...)
		if len(body) > maxPostBody {
			break
		}
	}
	return body, len(body) > 0
}

// bodyParamNames returns the parameter NAMES of a request body: the keys of
// a form-encoded body (in order) or the top-level keys of a JSON object
// (sorted). Values are never kept. Other body types give nothing.
func bodyParamNames(contentType string, body []byte) []string {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || len(body) > maxPostBody {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}

	switch {
	case mediaType == "application/x-www-form-urlencoded":
		return formKeys(body)
	case strings.HasSuffix(mediaType, "json"):
		return jsonKeys(body)
	case mediaType == "" || mediaType == "text/plain":
		// fetch() with a string body and no explicit type sends text/plain;
		// in practice that string is JSON or a query string.
		if body[0] == '{' {
			return jsonKeys(body)
		}
		if looksFormEncoded(body) {
			return formKeys(body)
		}
	}
	return nil
}

func jsonKeys(body []byte) []string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func formKeys(body []byte) []string {
	var keys []string
	for _, pair := range strings.Split(string(body), "&") {
		name, _, _ := strings.Cut(pair, "=")
		if unescaped, err := url.QueryUnescape(name); err == nil {
			name = unescaped
		}
		if name = strings.TrimSpace(name); name != "" {
			keys = append(keys, name)
		}
	}
	return keys
}

// looksFormEncoded: "name=value" pairs with plain names, nothing else.
func looksFormEncoded(body []byte) bool {
	if bytes.ContainsAny(body, " \t\r\n<>{}\"") {
		return false
	}
	for _, pair := range bytes.Split(body, []byte("&")) {
		name, _, ok := bytes.Cut(pair, []byte("="))
		if !ok || len(name) == 0 || len(name) > 128 {
			return false
		}
	}
	return true
}

// excludedURLPatterns turns the netx exclusion list into DevTools block
// patterns for the hosts (and single IPs) on it. CIDR ranges cannot be
// expressed as URL patterns; they are still enforced for the seeds
// themselves by netx.Excluded.
func excludedURLPatterns() []string {
	cfg := netx.Settings()
	var patterns []string
	add := func(host string) {
		patterns = append(patterns, "*://"+host+"/*", "*://"+host+":*/*")
	}
	for _, h := range cfg.ExcludeHosts {
		add(h)
		add("*." + h)
	}
	for _, n := range cfg.ExcludeNets {
		if ones, bits := n.Mask.Size(); ones == bits {
			if n.IP.To4() != nil {
				add(n.IP.String())
			} else {
				add("[" + n.IP.String() + "]")
			}
		}
	}
	return patterns
}

func normalizeTarget(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return s
	}
	return "https://" + s
}

func normalizeCapturedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	if u.Path != "/" && strings.HasSuffix(u.Path, "/") {
		u.Path = strings.TrimSuffix(u.Path, "/")
	}
	return u.String()
}

// isInformational defers to the shared URL filter so crawl, headless and
// passive results are all judged the same way (static assets dropped,
// everything else -- including backups, configs and source maps -- kept).
func isInformational(raw string) bool {
	return utils.IsInformationalURL(raw)
}

// =========================
// Chrome auto-install
// =========================

// isChromeNotFound reports whether err is the "Chrome binary doesn't exist
// at the configured path" failure -- os/exec's fork/exec ENOENT, surfacing
// through chromedp as e.g. "fork/exec /usr/bin/google-chrome: no such file
// or directory" -- as opposed to a genuine navigation failure (DNS,
// timeout, TLS, target crashed, ...), which installing a browser can't fix
// and retrying would just waste time.
func isChromeNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
		return true
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Op == "fork/exec" {
		return true
	}
	// Fallback string match: chromedp/the underlying browser library may
	// wrap the original error in ways errors.As can't see through, but
	// the OS-level message text is stable across those wrappers.
	msg := err.Error()
	return strings.Contains(msg, "fork/exec") && strings.Contains(msg, "no such file or directory")
}

// commonChromeBinaryNames are tried, in order, both to detect an
// already-installed browser under a name other than the hardcoded default
// (e.g. a distro that only ships "chromium") and to locate the binary a
// fresh install just produced.
var commonChromeBinaryNames = []string{
	"google-chrome",
	"google-chrome-stable",
	"chromium",
	"chromium-browser",
	"chrome",
}

// findExistingChrome returns the full path of the first Chrome/Chromium
// binary found on PATH under any of commonChromeBinaryNames, or "" if none
// is found. It doesn't check whether the binary actually runs -- see
// findWorkingChrome, which is what ensureChromeAvailable actually uses.
func findExistingChrome() string {
	for _, name := range commonChromeBinaryNames {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

// findWorkingChrome is like findExistingChrome but also verifies each
// candidate actually runs before accepting it, skipping past any that
// don't. This matters in practice: on Ubuntu, "apt-get install chromium"
// installs a transitional package that just wraps "snap install chromium"
// -- in a container without a working snapd (the common case) that
// produces a real, executable /usr/bin/chromium-browser that unconditionally
// fails with "requires the chromium snap to be installed" the moment it's
// run. Just checking PATH would report that as "Chrome is available" and
// leave the original failure to resurface, confusingly, one level down.
func findWorkingChrome() string {
	for _, name := range commonChromeBinaryNames {
		p, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if chromeBinaryWorks(p) {
			return p
		}
	}
	return ""
}

// chromeBinaryWorks reports whether running "<path> --version" succeeds --
// a fast, sandbox/flag-independent smoke test that doesn't need to launch
// an actual browser window or DevTools session.
func chromeBinaryWorks(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, path, "--version").Run() == nil
}

var (
	chromeInstallOnce sync.Once
	chromeResolvedBin string
	chromeInstallErr  error
)

// ensureChromeAvailable finds or installs a Chrome/Chromium build and
// returns its path. It runs the actual detection/install work at most once
// per process (guarded by chromeInstallOnce): every seed/target that hits
// a missing-Chrome error after the first reuses the same cached result
// instead of re-attempting a package install once per URL.
func ensureChromeAvailable() (string, error) {
	chromeInstallOnce.Do(func() {
		if p := findWorkingChrome(); p != "" {
			chromeResolvedBin = p
			return
		}
		if err := installChrome(); err != nil {
			chromeInstallErr = err
			return
		}
		p := findWorkingChrome()
		if p == "" {
			chromeInstallErr = errors.New("a browser package was installed but doesn't run successfully (a snap-only package without a working snapd is a common cause on Ubuntu) -- install Chrome/Chromium manually and set -chrome-path")
			return
		}
		chromeResolvedBin = p
	})
	return chromeResolvedBin, chromeInstallErr
}

// installChrome installs a headless-capable Chromium/Chrome build using
// whatever this system provides, best-effort.
func installChrome() error {
	switch runtime.GOOS {
	case "linux":
		return installChromeLinux()
	case "darwin":
		return installChromeDarwin()
	default:
		return fmt.Errorf("automatic Chrome install isn't supported on %s -- install Chrome/Chromium manually and set -chrome-path", runtime.GOOS)
	}
}

// installChromeLinux tries several strategies, in order, stopping at the
// first that leaves a genuinely working browser on PATH (checked with
// findWorkingChrome after every attempt -- a package manager reporting
// success is not, by itself, good enough; see findWorkingChrome).
//
// Google Chrome's official .deb is tried first when apt-get is present:
// on Ubuntu, apt's own "chromium"/"chromium-browser" packages are just a
// transitional wrapper around "snap install chromium", which silently
// fails in the exact environments (containers, minimal servers) headless
// enumeration usually runs in. Debian and other distros' native chromium
// packages are real binaries, so they're tried as a fallback for whenever
// the direct download isn't reachable (e.g. an egress-restricted network).
func installChromeLinux() error {
	type strategy struct {
		desc string
		run  func() error
	}
	var strategies []strategy

	if _, err := exec.LookPath("apt-get"); err == nil {
		strategies = append(strategies,
			strategy{"Google Chrome's official .deb (dl.google.com)", installChromeDebFromGoogle},
			strategy{"apt-get install chromium", func() error {
				return runAll([]string{"apt-get", "update"}, []string{"apt-get", "install", "-y", "chromium"})
			}},
		)
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		strategies = append(strategies, strategy{"dnf install chromium", func() error {
			return runCmd("dnf", "install", "-y", "chromium")
		}})
	}
	if _, err := exec.LookPath("yum"); err == nil {
		strategies = append(strategies, strategy{"yum install chromium", func() error {
			return runCmd("yum", "install", "-y", "chromium")
		}})
	}
	if _, err := exec.LookPath("pacman"); err == nil {
		strategies = append(strategies, strategy{"pacman -S chromium", func() error {
			return runCmd("pacman", "-Sy", "--noconfirm", "chromium")
		}})
	}
	if _, err := exec.LookPath("apk"); err == nil {
		strategies = append(strategies, strategy{"apk add chromium", func() error {
			return runCmd("apk", "add", "--no-cache", "chromium")
		}})
	}

	if len(strategies) == 0 {
		return errors.New("no supported package manager found (tried apt-get, dnf, yum, pacman, apk) -- install Chrome/Chromium manually and set -chrome-path")
	}

	var attempted []string
	var errs []string
	for _, s := range strategies {
		attempted = append(attempted, s.desc)
		logify.Infof("headless: Chrome not found, attempting to install it via %s", s.desc)
		if err := s.run(); err != nil {
			errs = append(errs, s.desc+": "+err.Error())
			continue
		}
		if findWorkingChrome() != "" {
			return nil
		}
		errs = append(errs, s.desc+": completed but produced no working browser binary")
	}

	return fmt.Errorf("tried %s but none produced a working browser: %s", strings.Join(attempted, ", "), strings.Join(errs, "; "))
}

// installChromeDebFromGoogle downloads Google Chrome's official .deb
// directly and installs it with apt-get (which resolves its dependencies
// from the system's own repos). This is the same approach most CI configs
// use to get a real, non-snap Chrome onto Debian/Ubuntu.
func installChromeDebFromGoogle() error {
	const debURL = "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb"

	var fetch []string
	switch {
	case commandExists("curl"):
		fetch = []string{"curl", "-fsSL", "-o"}
	case commandExists("wget"):
		fetch = []string{"wget", "-q", "-O"}
	default:
		return errors.New("neither curl nor wget is available to download it")
	}

	debPath := filepath.Join(os.TempDir(), "google-chrome-stable_current_amd64.deb")
	defer os.Remove(debPath)

	args := append(append([]string{}, fetch[1:]...), debPath, debURL)
	if err := runCmd(fetch[0], args...); err != nil {
		return fmt.Errorf("downloading %s: %w", debURL, err)
	}
	if err := runCmd("apt-get", "install", "-y", debPath); err != nil {
		return fmt.Errorf("installing %s: %w", debPath, err)
	}
	return nil
}

// installChromeDarwin installs Chrome via Homebrew, the de facto standard
// package manager on macOS.
func installChromeDarwin() error {
	if !commandExists("brew") {
		return errors.New("Homebrew not found -- install Chrome manually (https://www.google.com/chrome/) or install Homebrew, then retry")
	}
	logify.Infof("headless: Chrome not found, attempting to install it via Homebrew")
	return runCmd("brew", "install", "--cask", "google-chrome")
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// runCmd runs name with args to completion, non-interactively, and turns a
// failure into an error that includes the command's own output -- package
// managers put the actually useful diagnostic (missing dependency, network
// failure, disk full, ...) there, not in the exit code alone.
func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w (%s)", strings.Join(append([]string{name}, args...), " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runAll(cmds ...[]string) error {
	for _, c := range cmds {
		if err := runCmd(c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}
