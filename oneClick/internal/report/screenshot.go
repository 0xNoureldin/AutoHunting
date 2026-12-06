package report

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// ShotOptions tunes Screenshots. Zero values select the defaults.
type ShotOptions struct {
	Concurrency   int           // tabs open at the same time (default 4)
	Timeout       time.Duration // per page, navigation to PNG (default 20s)
	Width, Height int           // viewport in pixels (default 1280x800)
}

func (o ShotOptions) withDefaults() ShotOptions {
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	if o.Width <= 0 {
		o.Width = 1280
	}
	if o.Height <= 0 {
		o.Height = 800
	}
	return o
}

// Screenshots renders each URL in one shared headless Chrome and writes a
// PNG of the viewport into dir. It returns url -> file name inside dir for
// the pages that worked.
//
// The browser follows the netx policy: User-Agent, proxy and resolve
// overrides through netx.ChromeFlags, the extra headers through DevTools,
// netx.Wait before every navigation. URLs on an excluded host are skipped,
// and with an exclusion list configured every request the pages make
// (redirects, sub-resources) to an excluded host is blocked as well.
// Only http and https URLs are opened.
//
// A page that fails (unreachable, timeout, download) is left out of the
// result. The error is non-nil only when nothing could be done at all: no
// browser found, the browser does not start, or dir cannot be created.
// Cancelling ctx stops early and returns what was captured so far.
func Screenshots(ctx context.Context, urls []string, dir string, opts ShotOptions) (map[string]string, error) {
	jobs := planShots(urls)
	out := map[string]string{}
	if len(jobs) == 0 {
		return out, nil
	}
	chrome := FindChrome()
	if chrome == "" {
		return nil, errors.New("report: screenshots: no Chrome or Chromium found (install one or set CHROME_PATH)")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("report: screenshots: %w", err)
	}
	opts = opts.withDefaults()

	flags := netx.ChromeFlags()
	if flags["user-agent"] == "" {
		// Same reasoning as netx.DefaultUserAgent: the stock headless
		// User-Agent ("HeadlessChrome") is what WAFs block first.
		flags["user-agent"] = netx.UserAgent()
	}
	allocOpts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chrome),
		chromedp.Headless,
		chromedp.NoSandbox,
		chromedp.IgnoreCertErrors,
		chromedp.WindowSize(opts.Width, opts.Height),
	)
	for _, name := range sortedKeys(flags) {
		allocOpts = append(allocOpts, chromedp.Flag(name, flags[name]))
	}
	if flags["proxy-server"] == "" {
		// netx dials the target directly unless AUTOHUNTING_PROXY is set;
		// without this Chrome would pick up a proxy from the environment
		// or the desktop settings, which also defeats resolve overrides.
		allocOpts = append(allocOpts, chromedp.Flag("no-proxy-server", true))
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, allocOpts...)
	defer cancelAlloc()
	browser, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()
	if err := chromedp.Run(browser); err != nil {
		return nil, fmt.Errorf("report: screenshots: starting %s: %w", chrome, err)
	}
	// Ask Chrome to quit by itself before the deferred cancels kill the
	// process: a kill only reaches the process chromedp started, which is
	// a wrapper script on some installs.
	defer func() {
		closeCtx, cancel := context.WithTimeout(browser, 5*time.Second)
		defer cancel()
		_ = chromedp.Cancel(closeCtx)
	}()

	s := &shooter{browser: browser, opts: opts, headers: network.Headers{}}
	for name, value := range netx.ExtraHeaders() {
		// Host cannot be overridden this way (netx skips it too).
		if !strings.EqualFold(name, "Host") {
			s.headers[name] = value
		}
	}
	cfg := netx.Settings()
	s.block = len(cfg.ExcludeHosts) > 0 || len(cfg.ExcludeNets) > 0

	queue := make(chan shotJob)
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for range min(opts.Concurrency, len(jobs)) {
		wg.Go(func() {
			for job := range queue {
				if ctx.Err() != nil || browser.Err() != nil {
					continue // drain: cancelled, or the browser is gone
				}
				if netx.Wait(ctx, job.host) != nil {
					continue
				}
				png, err := s.capture(job)
				if err != nil {
					continue
				}
				if writeFile(filepath.Join(dir, job.name), png) != nil {
					continue
				}
				mu.Lock()
				out[job.raw] = job.name
				mu.Unlock()
			}
		})
	}
	for _, job := range jobs {
		queue <- job
	}
	close(queue)
	wg.Wait()
	return out, nil
}

type shotJob struct {
	raw  string // the URL as the caller gave it (the key of the result)
	url  string // what the browser opens
	host string
	name string // file name inside the output directory
}

// planShots drops what must not or cannot be opened (duplicates, anything
// that is not an http(s) URL, excluded hosts) and gives every remaining URL
// its file name, in input order so the names do not depend on scheduling.
func planShots(urls []string) []shotJob {
	var jobs []shotJob
	seen := map[string]bool{}
	names := map[string]bool{}
	for _, raw := range urls {
		if seen[raw] {
			continue
		}
		seen[raw] = true
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		host := u.Hostname()
		if (scheme != "http" && scheme != "https") || host == "" || netx.Excluded(host) {
			continue
		}
		name := shotName(u)
		if names[name] {
			// Same host, port and scheme as an earlier URL (another
			// path): keep both instead of overwriting the first.
			name = strings.TrimSuffix(name, ".png") + "_" + shortHash(raw) + ".png"
		}
		names[name] = true
		jobs = append(jobs, shotJob{raw: raw, url: u.String(), host: host, name: name})
	}
	return jobs
}

// shotName is "<host>_<port>_<scheme>.png" with the host reduced to
// characters that are safe in a file name on every platform.
func shotName(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	host := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		}
		return '_'
	}, strings.ToLower(u.Hostname()))
	host = strings.TrimLeft(host, ".") // no hidden files
	if host == "" {
		host = "host"
	}
	if len(host) > 180 { // stay well under the 255-byte file name limit
		host = host[:180] + "_" + shortHash(u.Hostname())
	}
	return host + "_" + port + "_" + scheme + ".png"
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// shooter takes the screenshots in tabs of one browser.
type shooter struct {
	browser context.Context // the chromedp context that owns the browser
	opts    ShotOptions
	headers network.Headers // netx extra headers
	block   bool            // an exclusion list is configured
}

// capture opens job.url in a new tab and returns a PNG of the viewport.
//
// It does not insist on the load event: pages that keep a request open
// forever never fire it but are perfectly rendered. Once the navigation
// has committed, the shot is taken after the load event plus a short pause
// for scripts to paint, or when three quarters of the timeout have passed,
// whichever comes first.
func (s *shooter) capture(job shotJob) ([]byte, error) {
	tab, closeTab := chromedp.NewContext(s.browser)
	defer closeTab()
	ctx, cancel := context.WithTimeout(tab, s.opts.Timeout)
	defer cancel()

	loadDeadline := time.Now().Add(s.opts.Timeout * 3 / 4)
	settle := min(time.Second, s.opts.Timeout/8)

	var (
		navigating atomic.Bool
		loaded     = make(chan struct{})
		// The two below are only touched by the listener, which chromedp
		// calls from a single goroutine.
		committed, fired bool
	)
	chromedp.ListenTarget(ctx, func(ev any) {
		switch ev := ev.(type) {
		case *page.EventLifecycleEvent:
			// "init" marks the new document; load events before it
			// belong to the tab's initial about:blank.
			if ev.Name == "init" && navigating.Load() {
				committed = true
			}
		case *page.EventLoadEventFired:
			if committed && !fired {
				fired = true
				close(loaded)
			}
		case *page.EventJavascriptDialogOpening:
			// alert()/confirm() would freeze the page: dismiss.
			go func() { _ = page.HandleJavaScriptDialog(false).Do(tabExecutor(ctx)) }()
		case *fetch.EventRequestPaused:
			go func() {
				if requestExcluded(ev.Request.URL) {
					_ = fetch.FailRequest(ev.RequestID, network.ErrorReasonBlockedByClient).Do(tabExecutor(ctx))
				} else {
					_ = fetch.ContinueRequest(ev.RequestID).Do(tabExecutor(ctx))
				}
			}()
		}
	})

	actions := []chromedp.Action{chromedp.EmulateViewport(int64(s.opts.Width), int64(s.opts.Height))}
	if len(s.headers) > 0 {
		actions = append(actions, network.SetExtraHTTPHeaders(s.headers))
	}
	if s.block {
		// Pause every request so the exclusion list also holds for
		// redirects and sub-resources.
		actions = append(actions, fetch.Enable())
	}
	var png []byte
	actions = append(actions,
		chromedp.ActionFunc(func(ctx context.Context) error {
			navigating.Store(true)
			_, _, errText, _, err := page.Navigate(job.url).Do(ctx)
			if err != nil {
				return err
			}
			if errText != "" {
				// Connection refused, DNS failure, blocked, download...:
				// there is no page to show.
				return errors.New(errText)
			}
			wait := time.NewTimer(time.Until(loadDeadline))
			defer wait.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-wait.C:
				return nil
			case <-loaded:
			}
			pause := time.NewTimer(settle)
			defer pause.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-pause.C:
				return nil
			}
		}),
		chromedp.CaptureScreenshot(&png),
	)
	if err := chromedp.Run(ctx, actions...); err != nil {
		return nil, err
	}
	if len(png) == 0 {
		return nil, errors.New("empty screenshot")
	}
	return png, nil
}

// tabExecutor returns a context that sends DevTools commands to ctx's tab
// (what chromedp.Run does for its actions, usable from an event listener).
func tabExecutor(ctx context.Context) context.Context {
	return cdp.WithExecutor(ctx, chromedp.FromContext(ctx).Target)
}

// requestExcluded reports whether a request the page wants to make goes to
// a host on the netx exclusion list.
func requestExcluded(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return netx.Excluded(u.Hostname())
}

// FindChrome returns the path of a Chrome or Chromium executable, or ""
// when none is available. It looks at the CHROME_PATH environment variable,
// then PATH, then the usual install locations.
func FindChrome() string {
	if p := strings.TrimSpace(os.Getenv("CHROME_PATH")); p != "" {
		if isExecutable(p) {
			return p
		}
		if lp, err := exec.LookPath(p); err == nil {
			return lp
		}
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	for _, pattern := range installLocations() {
		matches, _ := filepath.Glob(pattern)
		// Newest first when a pattern matches several versions.
		for i := len(matches) - 1; i >= 0; i-- {
			if isExecutable(matches[i]) {
				return matches[i]
			}
		}
	}
	return ""
}

// installLocations is chromeLocations, replaceable in tests.
var installLocations = chromeLocations

// chromeLocations lists glob patterns of the usual install locations.
func chromeLocations() []string {
	home, _ := os.UserHomeDir()
	var locs []string
	switch runtime.GOOS {
	case "darwin":
		apps := []string{
			"Google Chrome.app/Contents/MacOS/Google Chrome",
			"Chromium.app/Contents/MacOS/Chromium",
			"Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
			"Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
			"Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
		}
		for _, app := range apps {
			locs = append(locs, "/Applications/"+app)
		}
		if home != "" {
			for _, app := range apps {
				locs = append(locs, filepath.Join(home, "Applications", app))
			}
			locs = append(locs, filepath.Join(home, "Library/Caches/ms-playwright/chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium"))
		}
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			if base := os.Getenv(env); base != "" {
				locs = append(locs,
					filepath.Join(base, `Google\Chrome\Application\chrome.exe`),
					filepath.Join(base, `Chromium\Application\chrome.exe`),
				)
			}
		}
	default:
		locs = append(locs,
			"/usr/bin/google-chrome",
			"/usr/bin/google-chrome-stable",
			"/usr/bin/chromium",
			"/usr/bin/chromium-browser",
			"/usr/local/bin/chromium",
			"/snap/bin/chromium",
			"/opt/google/chrome/chrome",
			"/usr/lib/chromium/chromium",
			"/usr/lib/chromium-browser/chromium-browser",
			"/opt/pw-browsers/chromium*/chrome-linux*/chrome",
		)
		if home != "" {
			locs = append(locs, filepath.Join(home, ".cache/ms-playwright/chromium-*/chrome-linux*/chrome"))
		}
	}
	return locs
}

// isExecutable reports whether path is a file that can be run.
func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return false
	}
	return runtime.GOOS == "windows" || fi.Mode()&0o111 != 0
}
