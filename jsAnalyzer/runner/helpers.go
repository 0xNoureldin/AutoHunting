package runner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/netx"
)

const (
	defaultFlushEvery    = 100
	defaultFlushInterval = 60 * time.Second
	// sourceMapConcurrency bounds how many source maps are held in memory.
	sourceMapConcurrency = 2
)

// Scanner fetches and analyses JS files. One Scanner serves a whole run:
// it owns the HTTP clients, the archive fallback state, the verification
// cache and the secret patterns.
type Scanner struct {
	opts     AnalyzeOptions
	patterns *PatternSet
	target   *http.Client    // target traffic, through netx
	archive  *archiveFetcher // nil without -archive
	verifier *verifier       // nil without -verify
	beauty   *beautifier
	mapSlots chan struct{}
}

// NewScanner prepares a run. It fails when the extra patterns file cannot
// be loaded.
func NewScanner(opts AnalyzeOptions, concurrency int) (*Scanner, error) {
	if concurrency <= 0 {
		concurrency = 1
	}
	s := &Scanner{
		opts:   opts,
		target: newTargetClient(opts.Timeout),
		// Twice the workers: every worker can beautify while as many runs
		// that timed out are still finishing. Beyond that, files are
		// analysed unbeautified instead of adding goroutines.
		beauty:   newBeautifier(2 * concurrency),
		mapSlots: make(chan struct{}, sourceMapConcurrency),
	}
	if opts.PatternsFile == "" {
		s.patterns = defaultPatternSet()
	} else {
		ps, err := NewPatternSet(opts.PatternsFile)
		if err != nil {
			return nil, err
		}
		s.patterns = ps
	}
	if opts.Archive {
		s.archive = newArchiveFetcher(opts)
	}
	if opts.Verify {
		s.verifier = newVerifier(opts)
	}
	return s, nil
}

// Patterns returns the secret patterns of this run.
func (s *Scanner) Patterns() *PatternSet { return s.patterns }

// fetch reads rawURL from the target and, when that fails and -archive is
// on, from the archive. It returns where the content came from.
func (s *Scanner) fetch(ctx context.Context, rawURL string, limit int64) (*fetched, string, error) {
	f, err := fetchFile(ctx, s.target, rawURL, limit, "")
	if err == nil {
		return f, SourceLive, nil
	}
	// No archive for a host that is out of scope, nor once interrupted.
	if s.archive == nil || ctx.Err() != nil || errors.Is(err, netx.ErrExcluded) {
		return nil, "", err
	}
	af, aerr := s.archive.fetch(ctx, rawURL, limit)
	if aerr != nil {
		return nil, "", &fetchError{Live: err, Archive: aerr}
	}
	af.URL = rawURL // relative references resolve against the original URL
	return af, SourceArchive, nil
}

// ScanURL fetches and analyses one URL: a JS file (any extension -- .js,
// .mjs, none) or, when the path ends in ".map", a source map.
func (s *Scanner) ScanURL(ctx context.Context, rawURL string) (ScanResult, error) {
	isMap := isSourceMapURL(rawURL)
	limit := int64(maxJSBytes)
	if isMap {
		limit = maxMapBytes
	}
	f, source, err := s.fetch(ctx, rawURL, limit)
	if err != nil {
		return ScanResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return ScanResult{}, err
	}

	acc := newAccumulator()
	if isMap {
		sm, err := parseSourceMap(f.Body)
		if err != nil {
			return ScanResult{}, err
		}
		select {
		case s.mapSlots <- struct{}{}:
		case <-ctx.Done():
			return ScanResult{}, ctx.Err()
		}
		acc.addSourceMap(sm, s.opts, s.patterns)
		<-s.mapSlots
	} else {
		body := string(f.Body)
		pretty := s.beauty.beautify(ctx, body, beautifyWait(s.opts.Timeout))
		acc.addText(pretty, s.opts, s.patterns, source, "")
		if s.opts.SourceMaps {
			s.addSourceMapOf(ctx, acc, rawURL, body, f, source)
		}
	}

	res := acc.result()
	res.URL = rawURL
	res.Source = source
	if s.verifier != nil {
		for _, m := range res.SecretMatches {
			m.Verified = s.verifier.verify(ctx, m.Value)
		}
	}
	return res, nil
}

// addSourceMapOf finds, fetches and analyses the source map of a JS file.
//
// The map is the one named by the file's sourceMappingURL comment (or
// SourceMap header); without one, "<url>.map" is tried on the target. The
// archive is asked for a map only when the file names it -- guessing there
// would double the archive requests for nothing.
func (s *Scanner) addSourceMapOf(ctx context.Context, acc *accumulator, jsURL, body string, f *fetched, source string) {
	ref := sourceMapReference(body, f)

	select {
	case s.mapSlots <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-s.mapSlots }()

	var data []byte
	if strings.HasPrefix(ref, "data:") {
		d, ok := inlineSourceMap(ref)
		if !ok {
			return
		}
		data = d
	} else {
		explicit := ref != ""
		var mapURL string
		var ok bool
		switch {
		case explicit:
			mapURL, ok = resolveSourceMapURL(jsURL, ref)
		case source == SourceLive:
			mapURL, ok = guessSourceMapURL(jsURL)
		}
		if !ok {
			return
		}
		if source == SourceLive {
			mf, err := fetchFile(ctx, s.target, mapURL, maxMapBytes, "")
			if err == nil {
				data = mf.Body
			} else if errors.Is(err, netx.ErrExcluded) {
				return
			}
		}
		if data == nil && explicit && s.archive != nil && ctx.Err() == nil {
			if mf, err := s.archive.fetch(ctx, mapURL, maxMapBytes); err == nil {
				data = mf.Body
			}
		}
		if data == nil {
			return
		}
	}
	sm, err := parseSourceMap(data)
	if err != nil {
		return
	}
	acc.addSourceMap(sm, s.opts, s.patterns)
}

// MultiError carries the per-URL failures of a run.
type MultiError struct{ Errs []error }

func (m MultiError) Error() string {
	if len(m.Errs) == 1 {
		return m.Errs[0].Error()
	}
	return fmt.Sprintf("%d URLs failed; first: %v", len(m.Errs), m.Errs[0])
}

// progress holds the results of a run while it is in flight and writes
// them to the output file as it goes.
type progress struct {
	opts  AnalyzeOptions
	every int
	total int

	mu        sync.Mutex
	results   []ScanResult
	ok        []bool
	errs      []error
	failed    []failedURL
	completed int
	dirty     bool // results not yet written

	writeMu  sync.Mutex
	writeErr error
}

func newProgress(total int, opts AnalyzeOptions) *progress {
	every := opts.FlushEvery
	if every <= 0 {
		every = defaultFlushEvery
	}
	return &progress{opts: opts, every: every, total: total, results: make([]ScanResult, total), ok: make([]bool, total)}
}

// snapshot returns the successful results so far, in input order, and
// the failures.
func (p *progress) snapshot() ([]ScanResult, []failedURL, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ScanResult, 0, len(p.results))
	for i := range p.results {
		if p.ok[i] {
			out = append(out, p.results[i])
		}
	}
	p.dirty = false
	return out, slices.Clone(p.failed), p.completed
}

// flush writes what is done so far (atomically: temp file + rename).
func (p *progress) flush(final bool) error {
	if p.opts.Output == "" && p.opts.FailedOutput == "" {
		return nil
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	results, failed, completed := p.snapshot()
	var err error
	if p.opts.FailedOutput != "" {
		err = WriteFileAtomic(p.opts.FailedOutput, encodeFailed(failed))
	}
	if err == nil && p.opts.Output != "" {
		var data []byte
		data, err = EncodeOutput(results, p.opts)
		if err == nil {
			err = WriteFileAtomic(p.opts.Output, data)
		}
	}
	if err != nil {
		if p.writeErr == nil {
			logify.Errorf("Error writing results: %v", err)
		}
		p.writeErr = err
		return err
	}
	p.writeErr = nil
	if !final {
		logify.Infof("Progress: %d/%d URL(s) done, partial results written to %s", completed, p.total, p.opts.Output)
	}
	return nil
}

// done records the outcome of URL i and writes partial results every
// p.every completed URLs. failed, when set, is a URL that could not be
// analyzed (not one an interrupt stopped).
func (p *progress) done(i int, res ScanResult, err error, failed *failedURL) {
	p.mu.Lock()
	if err != nil {
		p.errs = append(p.errs, err)
		if failed != nil && p.opts.FailedOutput != "" {
			p.failed = append(p.failed, *failed)
			p.dirty = true
		}
	} else {
		p.results[i] = res
		p.ok[i] = true
		p.dirty = true
	}
	p.completed++
	flush := p.dirty && p.completed%p.every == 0
	p.mu.Unlock()
	if flush {
		_ = p.flush(false)
	}
}

func (p *progress) isDirty() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dirty
}

// startTicker writes partial results every interval while there is
// something new; the returned function stops it.
func (p *progress) startTicker() (stop func()) {
	if p.opts.Output == "" && p.opts.FailedOutput == "" {
		return func() {}
	}
	interval := p.opts.FlushInterval
	if interval <= 0 {
		interval = defaultFlushInterval
	}
	quit := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				if p.isDirty() {
					_ = p.flush(false)
				}
			}
		}
	}()
	return func() { close(quit); <-finished }
}

// Scan analyses urls with at most concurrency in flight and returns the
// successful results in input order. With opts.Output set it writes
// partial results while running and the final results at the end, so an
// interrupt (cancel ctx) does not lose the work done. The error is a
// *WriteError when the output could not be written, else a MultiError
// when some URLs failed.
func (s *Scanner) Scan(ctx context.Context, urls []string, concurrency int) ([]ScanResult, error) {
	urls = sanitizeURLs(urls)
	if len(urls) == 0 {
		// Still leave a valid (empty) output file for whoever reads it.
		if s.opts.Output != "" {
			if data, err := EncodeOutput(nil, s.opts); err != nil {
				return []ScanResult{}, &WriteError{Path: s.opts.Output, Err: err}
			} else if err := WriteFileAtomic(s.opts.Output, data); err != nil {
				return []ScanResult{}, &WriteError{Path: s.opts.Output, Err: err}
			}
		}
		return []ScanResult{}, fmt.Errorf("no URLs provided")
	}
	if concurrency <= 0 {
		concurrency = 1
	}

	p := newProgress(len(urls), s.opts)
	stopTicker := p.startTicker()

	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
dispatch:
	for i, u := range urls {
		// Take the slot BEFORE starting the goroutine: at most concurrency
		// goroutines exist, instead of one parked goroutine per URL.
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
		go func(i int, u string) {
			defer wg.Done()
			defer func() { <-sem }()
			res, err := s.ScanURL(ctx, u)
			var failed *failedURL
			switch {
			case err == nil:
				logify.Infof("%s [%s]: subdomains=%d cloud=%d endpoints=%d params=%d npm=%d secrets=%d source_files=%d",
					u, res.Source, len(res.Subdomains), len(res.CloudBuckets), len(res.Endpoints),
					len(res.Parameters), len(res.NpmPackages), len(res.SecretMatches), len(res.SourceFiles))
			case ctx.Err() != nil:
				err = fmt.Errorf("interrupted while scanning %s: %w", u, ctx.Err())
			default:
				failed = &failedURL{URL: u, Kind: FailureKind(err), Err: err.Error()}
				logify.Errorf("Failed to scan %s: %v", u, err)
				err = fmt.Errorf("error scanning %s: %w", u, err)
			}
			p.done(i, res, err, failed)
		}(i, u)
	}
	wg.Wait()
	stopTicker()

	final, _, _ := p.snapshot()
	if s.opts.Output != "" || s.opts.FailedOutput != "" {
		if err := p.flush(true); err != nil {
			return final, &WriteError{Path: s.opts.Output, Err: err}
		}
	}
	if len(p.errs) > 0 {
		return final, MultiError{Errs: p.errs} // partial results + error
	}
	return final, nil
}

// ScanJSURLs analyses urls (see Scanner.Scan).
func ScanJSURLs(urls []string, concurrency int, opts AnalyzeOptions) ([]ScanResult, error) {
	return ScanJSURLsContext(context.Background(), urls, concurrency, opts)
}

// ScanJSURLsContext is ScanJSURLs with a context: cancelling it stops the
// run; the results completed so far are written and returned.
func ScanJSURLsContext(ctx context.Context, urls []string, concurrency int, opts AnalyzeOptions) ([]ScanResult, error) {
	s, err := NewScanner(opts, concurrency)
	if err != nil {
		return []ScanResult{}, err
	}
	return s.Scan(ctx, urls, concurrency)
}

// ScanJSURL fetches and analyses one URL.
func ScanJSURL(url string, opts AnalyzeOptions) (ScanResult, error) {
	s, err := NewScanner(opts, 1)
	if err != nil {
		return ScanResult{}, err
	}
	return s.ScanURL(context.Background(), url)
}

// ReadInputFromFile reads one entry per line, trimming whitespace and
// dropping blank lines and "#"-prefixed comments. A trailing newline --
// the normal case for any file written by a text editor or by this
// codebase's own writeLines-style helpers -- would otherwise produce a
// spurious empty final entry (strings.Split on "a\n" returns ["a", ""]),
// which the caller would otherwise scan as an extra, invalid URL.
func ReadInputFromFile(file string) ([]string, error) {
	fileData, err := os.ReadFile(file)
	if err != nil {
		return []string{}, err
	}

	lines := strings.Split(string(fileData), "\n")
	cleaned := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		cleaned = append(cleaned, l)
	}
	return cleaned, nil
}

func WriteOutputToFile(file string, data []string) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	defer f.Close()

	writer := bufio.NewWriter(f)
	for _, line := range data {
		if _, err := writer.WriteString(line + "\n"); err != nil {
			return err
		}
	}

	return writer.Flush()
}

func ExtractDomainsFromString(input string) []string {
	return strings.Split(input, ",")
}

func sanitizeURLs(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))

	for _, u := range in {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		// Optional: skip non-http(s)
		if !(strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

// Only returns options with just the listed extractions enabled.
func Only(list string) AnalyzeOptions {
	// all false by default
	var o AnalyzeOptions
	for _, item := range strings.Split(list, ",") {
		switch strings.ToLower(strings.TrimSpace(item)) {
		case "subdomains":
			o.Subdomains = true
		case "cloud":
			o.Cloud = true
		case "endpoints":
			o.Endpoints = true
		case "params":
			o.Params = true
		case "npm":
			o.Npm = true
		case "secrets":
			o.Secrets = true
		}
	}
	return o
}

// WithOnly returns o with the extractions replaced by those in list (see
// Only); every other option is kept.
func (o AnalyzeOptions) WithOnly(list string) AnalyzeOptions {
	sel := Only(list)
	o.Subdomains, o.Cloud, o.Endpoints = sel.Subdomains, sel.Cloud, sel.Endpoints
	o.Params, o.Npm, o.Secrets = sel.Params, sel.Npm, sel.Secrets
	return o
}
