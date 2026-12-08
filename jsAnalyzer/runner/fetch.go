package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/netx"
)

const (
	// maxJSBytes caps how much of a single response is read. Real bundles are
	// well under this; anything larger is almost certainly not a script worth
	// regex-scanning (and reading it unbounded risks exhausting memory).
	maxJSBytes = 20 << 20
	// maxMapBytes: source maps carry every original source, so they are
	// several times the size of their bundle.
	maxMapBytes = 64 << 20

	defaultTimeout = 60 * time.Second

	// thirdPartyUserAgent is sent to the archive and to the verification
	// APIs. They are not the target: they get neither the target User-Agent
	// nor the extra target headers.
	thirdPartyUserAgent = "Mozilla/5.0 (compatible; jsAnalyzer)"
)

func effectiveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return defaultTimeout
	}
	return d
}

// newTargetClient returns the client for TARGET traffic (the JS files and
// their source maps). It is built from netx so the toolkit's policy
// applies: User-Agent, extra headers, per-host rate limit, proxy, resolve
// overrides and the exclusion list. The timeout covers the whole exchange,
// body read included.
func newTargetClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: effectiveTimeout(timeout), Transport: netx.Wrap(netx.Transport())}
}

// newPlainClient returns a client for third parties (the archive, the
// verification APIs): Go's default transport, so TLS certificates ARE
// verified and none of the target policy applies.
func newPlainClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{Timeout: effectiveTimeout(timeout), Transport: tr}
}

var (
	clientOnce   sync.Once
	sharedClient *http.Client
)

// getClient returns one target client shared by every GetContent call, so
// connections to the same host are reused instead of a fresh TCP+TLS
// handshake (and a leaked idle transport) per file.
func getClient(opts AnalyzeOptions) *http.Client {
	clientOnce.Do(func() { sharedClient = newTargetClient(opts.Timeout) })
	return sharedClient
}

// statusError is a response with a status outside 2xx.
type statusError struct {
	Code int
	URL  string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("unexpected status %d for %s", e.Code, e.URL)
}

// errHTML: the response is an HTML page, not the file asked for.
var errHTML = errors.New("got an HTML page instead of the file (soft 404?)")

type fetched struct {
	Body   []byte
	Header http.Header
	URL    string // final URL, after redirects
}

// fetchFile GETs rawURL and returns its body (at most limit bytes),
// refusing responses that can't be the file asked for: non-2xx statuses,
// and HTML pages. Archive-sourced JS URLs are frequently dead, and
// single-page apps answer any unknown path with 200 + index.html; scanning
// those error/HTML pages produced "secrets" that came from a generic page,
// not from the script.
func fetchFile(ctx context.Context, client *http.Client, rawURL string, limit int64, userAgent string) (*fetched, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, &statusError{Code: resp.StatusCode, URL: rawURL}
	}
	if isHTMLContentType(resp.Header.Get("Content-Type")) {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("%w: %s", errHTML, rawURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", rawURL, err)
	}
	if looksLikeHTML(body) {
		return nil, fmt.Errorf("%w: %s", errHTML, rawURL)
	}
	f := &fetched{Body: body, Header: resp.Header, URL: rawURL}
	if resp.Request != nil && resp.Request.URL != nil {
		f.URL = resp.Request.URL.String()
	}
	return f, nil
}

// GetContent fetches url from the target and returns its body, refusing
// non-2xx statuses and HTML pages (see fetchFile).
func GetContent(url string, opts AnalyzeOptions) (string, error) {
	f, err := fetchFile(context.Background(), getClient(opts), url, maxJSBytes, "")
	if err != nil {
		return "", err
	}
	return string(f.Body), nil
}

func isHTMLContentType(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml")
}

// looksLikeHTML catches HTML served with a missing or wrong Content-Type.
func looksLikeHTML(body []byte) bool {
	head := body
	if len(head) > 512 {
		head = head[:512]
	}
	t := strings.ToLower(strings.TrimSpace(string(head)))
	return strings.HasPrefix(t, "<!doctype html") || strings.HasPrefix(t, "<html")
}

// ---------------------------------------------------------------------
// Archive fallback
// ---------------------------------------------------------------------

const (
	archiveConcurrency     = 2
	archiveMaxFailures     = 5
	defaultArchiveGap      = time.Second
	defaultArchiveCooldown = 5 * time.Minute
	maxArchiveCooldown     = time.Hour
)

var (
	errArchivePaused = errors.New("archive paused after repeated failures")
	errArchiveBudget = errors.New("archive request budget of this run used up (-archive-max)")
)

// archiveFetcher reads the Wayback copy of files that are dead on the
// target. It is polite to the archive -- at most archiveConcurrency
// requests in flight, started at least pause apart -- and leaves it alone
// for a cool-down after archiveMaxFailures consecutive failures (5
// minutes, then twice as long each time it trips again, at most an hour).
// A short outage or a DNS hiccup no longer switches the archive off for
// the rest of a run that can last many hours.
//
// A failure is the archive not answering properly: a network error, a
// timeout, 429 or 5xx. "No capture of this URL" (404, or a captured error
// page) is an answer, not a failure, and resets the count: a run of files
// that were simply never archived must not switch the archive off for the
// files that were.
type archiveFetcher struct {
	client   *http.Client
	base     string
	pause    time.Duration
	cooldown time.Duration
	max      int
	slots    chan struct{}

	mu          sync.Mutex
	next        time.Time
	failures    int
	trips       int
	pausedUntil time.Time
	used        int
	budgetNoted bool
	now         func() time.Time
}

func newArchiveFetcher(opts AnalyzeOptions) *archiveFetcher {
	base := opts.ArchiveBaseURL
	if base == "" {
		base = DefaultArchiveBaseURL
	}
	pause := opts.ArchivePause
	if pause <= 0 {
		pause = defaultArchiveGap
	}
	cooldown := opts.ArchiveCooldown
	if cooldown <= 0 {
		cooldown = defaultArchiveCooldown
	}
	return &archiveFetcher{
		client:   newPlainClient(opts.Timeout),
		base:     base,
		pause:    pause,
		cooldown: cooldown,
		max:      opts.ArchiveMax,
		slots:    make(chan struct{}, archiveConcurrency),
		now:      time.Now,
	}
}

// isDisabled reports whether the archive is not being asked right now:
// it is cooling down after failures, or the run's budget is used up.
func (a *archiveFetcher) isDisabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unavailableLocked() != nil
}

func (a *archiveFetcher) unavailableLocked() error {
	if a.max > 0 && a.used >= a.max {
		if !a.budgetNoted {
			a.budgetNoted = true
			logify.Infof("archive: the %d archive request(s) allowed for this run are used up; dead files are no longer looked up there", a.max)
		}
		return errArchiveBudget
	}
	if a.now().Before(a.pausedUntil) {
		return errArchivePaused
	}
	return nil
}

// archiveURL is the Wayback URL of rawURL's latest capture, original bytes.
func (a *archiveFetcher) archiveURL(rawURL string) string {
	if i := strings.IndexByte(rawURL, '#'); i >= 0 {
		rawURL = rawURL[:i] // a fragment would become the archive URL's own
	}
	return a.base + rawURL
}

func (a *archiveFetcher) fetch(ctx context.Context, rawURL string, limit int64) (*fetched, error) {
	a.mu.Lock()
	err := a.unavailableLocked()
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case a.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-a.slots }()

	a.mu.Lock()
	if err := a.unavailableLocked(); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	a.used++
	now := time.Now() // pacing runs on the real clock; a.now is the cool-down's
	at := a.next
	if at.Before(now) {
		at = now
	}
	a.next = at.Add(a.pause)
	a.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
	}

	f, err := fetchFile(ctx, a.client, a.archiveURL(rawURL), limit, thirdPartyUserAgent)
	a.record(ctx, err)
	if err != nil {
		return nil, fmt.Errorf("archive: %w", stripURLError(err))
	}
	return f, nil
}

// record keeps the consecutive-failure count and trips the breaker.
func (a *archiveFetcher) record(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return // the run is being interrupted: says nothing about the archive
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !isArchiveFailure(err) {
		a.failures = 0
		a.trips = 0
		return
	}
	a.failures++
	if a.failures >= archiveMaxFailures && !a.now().Before(a.pausedUntil) {
		wait := min(a.cooldown<<min(a.trips, 10), maxArchiveCooldown)
		a.pausedUntil = a.now().Add(wait)
		a.trips++
		a.failures = 0
		logify.Errorf("archive: %d consecutive failures (last: %v); leaving the archive alone for %s",
			archiveMaxFailures, stripURLError(err), wait)
	}
}

// isArchiveFailure: the archive did not answer properly (as opposed to
// answering "no such capture").
func isArchiveFailure(err error) bool {
	if err == nil || errors.Is(err, errHTML) {
		return false
	}
	var se *statusError
	if errors.As(err, &se) {
		return se.Code == http.StatusTooManyRequests || se.Code >= 500
	}
	return true
}

// stripURLError drops the "Get <url>:" wrapper of a client error, keeping
// the cause; the caller already says which URL it was.
func stripURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}
