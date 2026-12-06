package runner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"subenum/pkg/active/zonetransfer"
	"subenum/pkg/client"
	"subenum/pkg/netx"
	"subenum/pkg/scraper"
	"subenum/pkg/scraper/sources"
)

/* ---------------- test doubles ---------------- */

// funcSource is a passive source whose behaviour is a function.
type funcSource struct {
	name   string
	keyed  bool
	search func(query string, c *http.Client) ([]string, error)
	calls  *atomic.Int32
}

func (s funcSource) Name() string         { return s.name }
func (s funcSource) RequiresAPIKey() bool { return s.keyed }
func (s funcSource) Search(q string, c *http.Client) ([]string, error) {
	if s.calls != nil {
		s.calls.Add(1)
	}
	return s.search(q, c)
}

// staticSource returns the same names whatever it is asked.
func staticSource(name string, names ...string) funcSource {
	return funcSource{name: name, search: func(string, *http.Client) ([]string, error) { return names, nil }}
}

// useSources makes Run use srcs (and no API keys) instead of the real
// third-party sources and the user's config.yaml.
func useSources(t *testing.T, srcs ...scraper.Source) {
	t.Helper()
	origKeys, origResolve, origDelay := loadAPIKeys, resolveSources, sourceRetryDelay
	loadAPIKeys = func() (map[string][]string, error) { return map[string][]string{}, nil }
	resolveSources = func(map[string][]string) ([]scraper.Source, []sources.SkippedSource) { return srcs, nil }
	sourceRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() {
		loadAPIKeys, resolveSources, sourceRetryDelay = origKeys, origResolve, origDelay
		registerSecrets(nil)
	})
}

// useDNS points DNS probing at a local fake resolver answering with handler.
func useDNS(t *testing.T, handler func(w dns.ResponseWriter, r *dns.Msg)) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind a fake DNS server: %v", err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(handler)}
	go func() { _ = server.ActivateAndServe() }()
	orig := client.DefaultResolvers
	client.DefaultResolvers = []string{"udp:" + pc.LocalAddr().String()}
	t.Cleanup(func() {
		client.DefaultResolvers = orig
		_ = server.Shutdown()
	})
}

// dnsTable answers A queries from a table of name -> IPv4 (lowercase, no
// trailing dot); every other name is NXDOMAIN. Queried names are recorded.
type dnsTable struct {
	mu      sync.Mutex
	hosts   map[string]string
	queried map[string]int
}

func newDNSTable(hosts map[string]string) *dnsTable {
	return &dnsTable{hosts: hosts, queried: map[string]int{}}
}

func (d *dnsTable) handle(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	d.mu.Lock()
	if q.Qtype == dns.TypeA {
		d.queried[name]++
	}
	ip, ok := d.hosts[name]
	d.mu.Unlock()
	switch {
	case !ok:
		m.Rcode = dns.RcodeNameError
	case q.Qtype == dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)})
	}
	_ = w.WriteMsg(m)
}

func (d *dnsTable) wasQueried(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queried[name] > 0
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return strings.Fields(string(data))
}

func readStats(t *testing.T, path string) map[string]*SourceStat {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var file StatsFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("stats file is not valid JSON: %v\n%s", err, data)
	}
	if file.Tool != "subenum" {
		t.Fatalf("stats tool = %q, want subenum", file.Tool)
	}
	out := map[string]*SourceStat{}
	for _, e := range file.Entries {
		if e.Stage != "subdomains" {
			t.Errorf("entry %s has stage %q, want subdomains", e.Source, e.Stage)
		}
		out[e.Source] = e
	}
	return out
}

/* ---------------- small pieces ---------------- */

func TestShouldSkipNoLongerDropsPlayat(t *testing.T) {
	// "playat" was a leftover filter from an old target: it silently
	// dropped real subdomains of any domain containing those letters.
	for _, host := range []string{"playat.example.com", "api.playatlas.com", "www.example.com"} {
		if shouldSkip(host) {
			t.Errorf("shouldSkip(%q) = true, want false", host)
		}
	}
	if !shouldSkip("adm••.example.com") {
		t.Error("masked names (••) must still be skipped")
	}

	useSources(t, staticSource("fake", "playat.example.test", "shop.playat.example.test", "se••et.example.test"))
	out := filepath.Join(t.TempDir(), "out.txt")
	if err := Run(&Options{Query: "example.test", Timeout: 5, Concurrency: 1, OutputFile: out}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := readLines(t, out), []string{"playat.example.test", "shop.playat.example.test"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("output = %v, want %v", got, want)
	}
}

func TestSourceDeadline(t *testing.T) {
	for seconds, want := range map[int]time.Duration{
		60:  3 * time.Minute,
		10:  30 * time.Second,
		300: 15 * time.Minute, // 3 x 300s = 15 min: exactly the cap
		301: 15 * time.Minute,
		900: 15 * time.Minute,
		0:   15 * time.Minute,
		-5:  15 * time.Minute,
	} {
		if got := sourceDeadline(seconds); got != want {
			t.Errorf("sourceDeadline(%d) = %s, want %s", seconds, got, want)
		}
	}
}

// The stats file is read by oneClick: its field names must not change.
func TestStatsSchemaUnchanged(t *testing.T) {
	c := newStatsCollector()
	c.record("x", "active", 3, 2, 1, 1500*time.Millisecond, errors.New("boom"))
	c.skip("y", "passive", "why")
	path := filepath.Join(t.TempDir(), "stats.json")
	if err := writeStatsFile(path, c.finalize()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var raw struct {
		Tool    string                   `json:"tool"`
		Entries []map[string]interface{} `json:"entries"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"x": {"duration_ms", "error", "failed", "new", "queries", "raw", "source", "stage", "status", "type", "valid"},
		"y": {"duration_ms", "failed", "new", "queries", "raw", "reason", "source", "stage", "status", "type", "valid"},
	}
	for _, e := range raw.Entries {
		var keys []string
		for k := range e {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		name, _ := e["source"].(string)
		if !reflect.DeepEqual(keys, want[name]) {
			t.Errorf("entry %s has fields %v, want %v", name, keys, want[name])
		}
	}
	if raw.Tool != "subenum" || len(raw.Entries) != 2 {
		t.Fatalf("unexpected stats file: %s", data)
	}
}

/* ---------------- source deadline and body cap ---------------- */

// A source that keeps paginating (or whose API hangs) is cut off by the
// run's hard deadline: the request in flight is cancelled, every later one
// fails at once, and what it had collected is kept.
func TestSearchWithDiagnosticsEnforcesDeadline(t *testing.T) {
	var served atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if served.Add(1) == 1 {
			fmt.Fprint(w, "page 1")
			return
		}
		// Every later page hangs until the client gives up.
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	var attempts atomic.Int32
	src := funcSource{name: "slow", search: func(_ string, c *http.Client) ([]string, error) {
		var names []string
		var lastErr error
		// A badly behaved source: it ignores errors and keeps going.
		for page := 0; page < 50; page++ {
			attempts.Add(1)
			resp, err := c.Get(srv.URL)
			if err != nil {
				lastErr = err
				continue
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			names = append(names, fmt.Sprintf("p%d.example.test", page))
		}
		return names, lastErr
	}}

	// The client's own per-request timeout is far away: only the source
	// deadline can end this.
	httpClient := &http.Client{Timeout: time.Minute}
	start := time.Now()
	names, err := searchWithDiagnostics(src, "example.test", httpClient, 300*time.Millisecond)
	elapsed := time.Since(start)

	if !errors.Is(err, errSourceDeadline) {
		t.Fatalf("err = %v, want the source deadline error", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("took %s with a 300ms deadline", elapsed)
	}
	if !reflect.DeepEqual(names, []string{"p0.example.test"}) {
		t.Fatalf("names = %v, want the page fetched before the deadline", names)
	}
	if attempts.Load() != 50 {
		t.Fatalf("the source made %d attempts, want all 50 (the later ones failing at once)", attempts.Load())
	}
	if n := served.Load(); n != 2 {
		t.Fatalf("%d requests reached the server, want 2: after the deadline no request may be sent", n)
	}
	if isTransient(err) {
		t.Fatal("a source that used up its whole deadline must not be retried")
	}
}

// The deadline also holds for a source the transport can't reach: one that
// doesn't use the client it is given, or is stuck in its own loop.
func TestSearchWithDiagnosticsAbandonsStuckSource(t *testing.T) {
	origGrace := sourceAbandonGrace
	sourceAbandonGrace = 100 * time.Millisecond
	defer func() { sourceAbandonGrace = origGrace }()

	stuck := make(chan struct{})
	defer close(stuck)
	src := funcSource{name: "stuck", search: func(string, *http.Client) ([]string, error) {
		<-stuck
		return []string{"late.example.test"}, nil
	}}

	start := time.Now()
	names, err := searchWithDiagnostics(src, "example.test", http.DefaultClient, 100*time.Millisecond)
	if !errors.Is(err, errSourceDeadline) || !strings.Contains(err.Error(), "abandoned") {
		t.Fatalf("err = %v, want an 'abandoned' source deadline error", err)
	}
	if len(names) != 0 {
		t.Fatalf("names = %v, want none from an abandoned source", names)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("took %s", elapsed)
	}
}

// Wrapping the transport must not disable http.Client.Timeout.
func TestSearchWithDiagnosticsKeepsClientTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	src := funcSource{name: "hang", search: func(_ string, c *http.Client) ([]string, error) {
		resp, err := c.Get(srv.URL)
		if err != nil {
			return nil, err
		}
		resp.Body.Close()
		return nil, nil
	}}
	start := time.Now()
	_, err := searchWithDiagnostics(src, "example.test", &http.Client{Timeout: 200 * time.Millisecond}, time.Minute)
	if err == nil || errors.Is(err, errSourceDeadline) {
		t.Fatalf("err = %v, want the client's own timeout error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("took %s with a 200ms client timeout", elapsed)
	}
	if !isTransient(err) {
		t.Fatalf("a per-request timeout is worth a retry: %v", err)
	}
}

type chunkReader struct {
	chunks [][]byte
	closed bool
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[0])
	if n == len(r.chunks[0]) {
		r.chunks = r.chunks[1:]
	} else {
		r.chunks[0] = r.chunks[0][n:]
	}
	return n, nil
}
func (r *chunkReader) Close() error { r.closed = true; return nil }

func TestSourceBodyCap(t *testing.T) {
	read := func(limit int64, chunks ...string) (string, *chunkReader, error) {
		var bs [][]byte
		for _, c := range chunks {
			bs = append(bs, []byte(c))
		}
		inner := &chunkReader{chunks: bs}
		released := 0
		b := &sourceBody{rc: inner, left: limit, capped: limit > 0, release: func() { released++ }}
		data, err := io.ReadAll(b)
		b.Close()
		b.Close()
		if released != 1 {
			t.Errorf("release called %d times, want exactly once", released)
		}
		return string(data), inner, err
	}

	if got, inner, err := read(10, "hello", "world"); got != "helloworld" || err != nil || !inner.closed {
		t.Errorf("a body of exactly the cap: got %q, %v; want it whole, no error", got, err)
	}
	if got, _, err := read(10, "hello", "world", "!"); got != "helloworld" || !errors.Is(err, errBodyTooLarge) {
		t.Errorf("a body one byte over the cap: got %q, %v; want the first 10 bytes and errBodyTooLarge", got, err)
	}
	if got, _, err := read(4, "hello world"); got != "hell" || !errors.Is(err, errBodyTooLarge) {
		t.Errorf("got %q, %v", got, err)
	}
	if got, _, err := read(0, "no cap at all"); got != "no cap at all" || err != nil {
		t.Errorf("uncapped: got %q, %v", got, err)
	}
}

// Through the real wrapper: a response of more than 64 MiB is cut off.
func TestSearchWithDiagnosticsCapsResponseBody(t *testing.T) {
	if testing.Short() {
		t.Skip("streams 64 MiB over loopback")
	}
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 70; i++ { // 70 MiB, no Content-Length
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	var got int64
	src := funcSource{name: "huge", search: func(_ string, c *http.Client) ([]string, error) {
		resp, err := c.Get(srv.URL)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		n, err := io.Copy(io.Discard, resp.Body)
		got = n
		return nil, err
	}}
	_, err := searchWithDiagnostics(src, "example.test", &http.Client{Timeout: time.Minute}, time.Minute)
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("err = %v, want errBodyTooLarge", err)
	}
	if got != maxSourceBody {
		t.Fatalf("the source read %d bytes, want exactly the cap of %d", got, maxSourceBody)
	}
	if isTransient(err) {
		t.Fatal("an oversized response is not worth a retry")
	}
}

/* ---------------- never lose results ---------------- */

// A failing permutation step used to return from Run before the output
// file was written: every passive result was lost.
func TestRunKeepsResultsWhenMutationsFail(t *testing.T) {
	for name, mutator := range map[string]func([]string, int, bool) ([]string, error){
		"error": func([]string, int, bool) ([]string, error) { return nil, errors.New("alterx: no valid input") },
		"panic": func([]string, int, bool) ([]string, error) { panic("index out of range [3] with length 3") },
	} {
		t.Run(name, func(t *testing.T) {
			useSources(t, staticSource("fake", "api.example.test", "www.example.test"))
			orig := runMutator
			runMutator = mutator
			defer func() { runMutator = orig }()

			dir := t.TempDir()
			out, stats := filepath.Join(dir, "out.txt"), filepath.Join(dir, "stats.json")
			err := Run(&Options{Query: "example.test", Timeout: 5, Concurrency: 2, Mutations: true, OutputFile: out, StatsFile: stats})
			if err != nil {
				t.Fatalf("Run returned %v: a failing method must not fail the run", err)
			}
			if got, want := readLines(t, out), []string{"api.example.test", "www.example.test"}; !reflect.DeepEqual(got, want) {
				t.Fatalf("output = %v, want the passive results %v", got, want)
			}
			entries := readStats(t, stats)
			if e := entries["mutations"]; e == nil || e.Status != StatusError || e.Failed != 1 || e.Error == "" {
				t.Fatalf("mutations entry = %+v, want status error with the failure recorded", e)
			}
			if e := entries["fake"]; e == nil || e.Status != StatusOK || e.New != 2 {
				t.Fatalf("fake source entry = %+v, want ok with 2 new", e)
			}
		})
	}
}

// The output file is rewritten after each step, so a later step (here: the
// passive phase of the second domain) already finds the earlier results on
// disk -- and so would whoever inspects the file after a crash or a kill.
func TestRunWritesOutputIncrementally(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")

	var mu sync.Mutex // guards what the fake source and the DNS handler record
	var seenDuringSecondQuery, seenDuringBruteForce []string
	var tmpFilesSeen []string
	src := funcSource{name: "fake", search: func(q string, _ *http.Client) ([]string, error) {
		if q == "second.test" {
			data, _ := os.ReadFile(out)
			mu.Lock()
			seenDuringSecondQuery = strings.Fields(string(data))
			mu.Unlock()
		}
		return []string{"www." + q, "api." + q}, nil
	}}
	useSources(t, src)

	table := newDNSTable(map[string]string{"dev.first.test": "192.0.2.1", "dev.second.test": "192.0.2.2"})
	var once sync.Once
	useDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		// The first DNS query of the run is the brute-force of first.test:
		// its passive results must already be in the file.
		once.Do(func() {
			mu.Lock()
			defer mu.Unlock()
			data, _ := os.ReadFile(out)
			seenDuringBruteForce = strings.Fields(string(data))
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if e.Name() != "out.txt" && e.Name() != "words.txt" {
					tmpFilesSeen = append(tmpFilesSeen, e.Name())
				}
			}
		})
		table.handle(w, r)
	})

	words := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(words, []byte("dev\nnope\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := Run(&Options{Query: "first.test,second.test", Timeout: 2, Concurrency: 2, Wordlist: words, OutputFile: out}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"api.first.test", "www.first.test"}; !reflect.DeepEqual(seenDuringBruteForce, want) {
		t.Fatalf("file during the brute-force of first.test = %v, want %v", seenDuringBruteForce, want)
	}
	if want := []string{"api.first.test", "dev.first.test", "www.first.test"}; !reflect.DeepEqual(seenDuringSecondQuery, want) {
		t.Fatalf("file during the passive phase of second.test = %v, want %v", seenDuringSecondQuery, want)
	}
	want := []string{"api.first.test", "api.second.test", "dev.first.test", "dev.second.test", "www.first.test", "www.second.test"}
	if got := readLines(t, out); !reflect.DeepEqual(got, want) {
		t.Fatalf("final output = %v, want %v", got, want)
	}
	if len(tmpFilesSeen) != 0 {
		t.Fatalf("temp files left in the output directory mid-run: %v", tmpFilesSeen)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("output directory holds %v, want only out.txt and words.txt", names)
	}
}

func TestWriteLinesAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")

	if err := os.WriteFile(path, []byte("old content\nmore old content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeLinesAtomic(path, []string{"a.example.test", "b.example.test"}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "a.example.test\nb.example.test\n" {
		t.Fatalf("content = %q", data)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want the replaced file's 0600 kept", fi.Mode().Perm())
	}

	// A new file gets ordinary permissions, like os.Create.
	fresh := filepath.Join(dir, "fresh.txt")
	if err := writeLinesAtomic(fresh, nil); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(fresh); err != nil || fi.Size() != 0 || fi.Mode().Perm()&0o600 != 0o600 {
		t.Fatalf("fresh file: %v, %v", fi, err)
	}

	// Writing through a symlink updates its target and keeps the link.
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := writeLinesAtomic(link, []string{"via-link.example.test"}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a regular file")
	}
	if data, _ := os.ReadFile(path); string(data) != "via-link.example.test\n" {
		t.Fatalf("symlink target content = %q", data)
	}

	// Something that is not a regular file is written to, not replaced.
	if fi, err := os.Stat(os.DevNull); err == nil && !fi.Mode().IsRegular() {
		if err := writeLinesAtomic(os.DevNull, []string{"x"}); err != nil {
			t.Fatalf("writing to %s: %v", os.DevNull, err)
		}
		if fi, _ := os.Stat(os.DevNull); fi.Mode().IsRegular() {
			t.Fatalf("%s was replaced by a regular file", os.DevNull)
		}
	}

	// A failure leaves no temp file behind and reports the error.
	if err := writeLinesAtomic(filepath.Join(dir, "missing-dir", "out.txt"), []string{"x"}); err == nil {
		t.Fatal("writing into a missing directory must fail")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// Run returns an error -- which main turns into a non-zero exit status --
// for what makes the whole run unusable, and only for that.
func TestRunReturnsErrorOnlyForFatalConditions(t *testing.T) {
	dir := t.TempDir()
	failing := funcSource{name: "broken", search: func(string, *http.Client) ([]string, error) {
		return nil, errors.New("HTTP 401 unauthorized")
	}}

	t.Run("a failing source is not fatal", func(t *testing.T) {
		useSources(t, failing, staticSource("fake", "www.example.test"))
		if err := Run(&Options{Query: "example.test", Timeout: 5, Concurrency: 1}); err != nil {
			t.Fatalf("Run = %v, want nil", err)
		}
	})
	t.Run("every source failing is not fatal either", func(t *testing.T) {
		useSources(t, failing)
		if err := Run(&Options{Query: "example.test", Timeout: 5, Concurrency: 1}); err != nil {
			t.Fatalf("Run = %v, want nil", err)
		}
	})
	t.Run("no input", func(t *testing.T) {
		useSources(t, staticSource("fake"))
		if err := Run(&Options{Timeout: 5}); err == nil {
			t.Fatal("Run without -d or -i must fail")
		}
		if err := Run(&Options{Query: " , ,", Timeout: 5}); err == nil {
			t.Fatal("Run with only empty domains must fail")
		}
	})
	t.Run("unreadable input file", func(t *testing.T) {
		useSources(t, staticSource("fake"))
		if err := Run(&Options{InputFile: filepath.Join(dir, "no-such-domains.txt"), Timeout: 5}); err == nil {
			t.Fatal("Run with a missing -i file must fail")
		}
	})
	t.Run("unreadable wordlist", func(t *testing.T) {
		useSources(t, staticSource("fake"))
		if err := Run(&Options{Query: "example.test", Wordlist: filepath.Join(dir, "no-such-words.txt"), Timeout: 5}); err == nil {
			t.Fatal("Run with a missing -w file must fail")
		}
	})
	t.Run("unreadable config", func(t *testing.T) {
		useSources(t, staticSource("fake"))
		loadAPIKeys = func() (map[string][]string, error) {
			return nil, errors.New("yaml: line 2: cannot unmarshal !!str `SECRETk...` into []string")
		}
		err := Run(&Options{Query: "example.test", Timeout: 5})
		if err == nil {
			t.Fatal("Run with a broken config must fail")
		}
		if strings.Contains(err.Error(), "SECRETk") {
			t.Fatalf("the error quotes part of a key: %v", err)
		}
	})
	t.Run("output file cannot be written", func(t *testing.T) {
		useSources(t, staticSource("fake", "www.example.test"))
		stats := filepath.Join(dir, "stats.json")
		err := Run(&Options{Query: "example.test", Timeout: 5, Concurrency: 1, OutputFile: filepath.Join(dir, "missing-dir", "out.txt"), StatsFile: stats})
		if err == nil {
			t.Fatal("Run must fail when the output file can't be written")
		}
		// The stats are still written: they are what tells the caller what
		// did run.
		if e := readStats(t, stats)["fake"]; e == nil || e.New != 1 {
			t.Fatalf("stats entry = %+v", e)
		}
	})
}

// Methods that are switched off still get an entry, saying why.
func TestRunRecordsDisabledMethodsAsSkipped(t *testing.T) {
	useSources(t, staticSource("fake", "www.example.test"))
	stats := filepath.Join(t.TempDir(), "stats.json")
	if err := Run(&Options{Query: "example.test", Timeout: 5, Concurrency: 1, StatsFile: stats}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	entries := readStats(t, stats)
	for name, want := range map[string]struct{ typ, reason string }{
		"zonetransfer":         {"active", "disabled (needs -active)"},
		"bruteforce":           {"active", "disabled (needs -w wordlist)"},
		"mutations":            {"active", "disabled (needs -mutations)"},
		"recursive-bruteforce": {"active", "disabled (needs -recursive)"},
		"recursive-passive":    {"passive", "disabled (needs -recursive)"},
		"wildcard-http":        {"active", "disabled (needs -w, -mutations or -recursive)"},
	} {
		e := entries[name]
		if e == nil || e.Status != StatusSkipped || e.Type != want.typ || e.Reason != want.reason {
			t.Errorf("entry %s = %+v, want skipped/%s with reason %q", name, e, want.typ, want.reason)
		}
	}
}

/* ---------------- zone transfer ---------------- */

func TestRunZoneTransferSinglePass(t *testing.T) {
	orig := transferZone
	defer func() { transferZone = orig }()

	var calls []string
	var timeouts []int
	transferZone = func(domain string, timeout int) (*zonetransfer.Result, error) {
		calls = append(calls, domain)
		timeouts = append(timeouts, timeout)
		switch domain {
		case "open.test":
			return &zonetransfer.Result{
				Names:       []string{"a.open.test", "b.open.test", "x.elsewhere.test", "www.open.test"},
				Records:     12,
				NameServers: []string{"ns1.open.test", "ns2.open.test"},
				Open:        []string{"ns1.open.test"},
			}, nil
		case "broken.test":
			return &zonetransfer.Result{}, errors.New("NS lookup for broken.test failed: i/o timeout")
		}
		return &zonetransfer.Result{NameServers: []string{"ns1.closed.test"}}, nil
	}

	set := newDomainSet(false)
	set.Add("www.open.test")
	stats := newStatsCollector()
	opts := &Options{Timeout: 300}

	if added := runZoneTransfer("open.test", opts, set, stats); added != 2 {
		t.Fatalf("added = %d, want 2 (a and b; www was known, x.elsewhere.test is out of scope)", added)
	}
	if added := runZoneTransfer("closed.test", opts, set, stats); added != 0 {
		t.Fatalf("closed.test added %d", added)
	}
	if added := runZoneTransfer("broken.test", opts, set, stats); added != 0 {
		t.Fatalf("broken.test added %d", added)
	}

	if !reflect.DeepEqual(calls, []string{"open.test", "closed.test", "broken.test"}) {
		t.Fatalf("transfers = %v, want exactly one per domain", calls)
	}
	// The tool's timeout is passed as is; zonetransfer caps it (see
	// TestCapTimeout there).
	if !reflect.DeepEqual(timeouts, []int{300, 300, 300}) {
		t.Fatalf("timeouts = %v", timeouts)
	}
	if got := set.Slice(); !reflect.DeepEqual(got, []string{"a.open.test", "b.open.test", "www.open.test"}) {
		t.Fatalf("set = %v", got)
	}
	e := stats.finalize()[0]
	if e.Source != "zonetransfer" || e.Queries != 3 || e.Failed != 1 || e.Raw != 4 || e.Valid != 3 || e.New != 2 || e.Status != StatusPartial {
		t.Fatalf("zonetransfer entry = %+v", e)
	}
}

/* ---------------- wildcard zones: HTTP validation ---------------- */

// A zone with a wildcard record: DNS brute-force can't tell real hosts
// from made-up ones there, so the candidates are checked over HTTP. The
// requests go through netx (here: its proxy setting, which also keeps the
// test off the network).
func TestRunValidatesWildcardCandidatesOverHTTP(t *testing.T) {
	useSources(t, staticSource("fake", "www.wild.test"))

	// *.wild.test -> 198.51.100.9; own.wild.test has an address of its own.
	useDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		if q.Qtype == dns.TypeA && strings.HasSuffix(name, ".wild.test") && strings.Count(name, ".") == 2 {
			ip := "198.51.100.9"
			if name == "own.wild.test" {
				ip = "192.0.2.77"
			}
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)})
		} else if !strings.HasSuffix(name, "wild.test") {
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})

	var mu sync.Mutex
	requested := map[string]int{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "no tunnel", http.StatusBadGateway)
			return
		}
		host := strings.ToLower(r.Host)
		mu.Lock()
		requested[host]++
		mu.Unlock()
		if host == "admin.wild.test" {
			fmt.Fprint(w, "<html><head><title>Admin</title></head><body>the real admin application</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><head><title>Default page</title></head><body>nothing configured for %s</body></html>", host)
	}))
	defer proxy.Close()
	t.Cleanup(func() { netx.Reload() })
	for _, name := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(name, "")
	}
	t.Setenv("AUTOHUNTING_PROXY", proxy.URL)
	netx.Reload()

	dir := t.TempDir()
	words := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(words, []byte("admin\nown\nfoo\nbar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, stats := filepath.Join(dir, "out.txt"), filepath.Join(dir, "stats.json")
	if err := Run(&Options{Query: "wild.test", Timeout: 2, Concurrency: 2, Wordlist: words, OutputFile: out, StatsFile: stats}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got, want := readLines(t, out), []string{"admin.wild.test", "own.wild.test", "www.wild.test"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("output = %v, want %v (admin confirmed over HTTP, own by DNS, foo/bar are just the wildcard)", got, want)
	}
	entries := readStats(t, stats)
	if e := entries["wildcard-http"]; e == nil || e.Type != "active" || e.Raw != 3 || e.Valid != 1 || e.New != 1 || e.Status != StatusOK {
		t.Fatalf("wildcard-http entry = %+v, want raw=3 (admin, foo, bar) valid=1 new=1", e)
	}
	if e := entries["bruteforce"]; e == nil || e.Raw != 4 || e.Valid != 1 || e.New != 1 {
		t.Fatalf("bruteforce entry = %+v, want raw=4 valid=1 (own) new=1", e)
	}
	mu.Lock()
	defer mu.Unlock()
	if requested["own.wild.test"] != 0 || requested["www.wild.test"] != 0 {
		t.Fatalf("only wildcard-only candidates are requested over HTTP, got %v", requested)
	}
	for _, h := range []string{"admin.wild.test", "foo.wild.test", "bar.wild.test"} {
		if requested[h] != 1 {
			t.Fatalf("%s requested %d time(s), want once: %v", h, requested[h], requested)
		}
	}
}

/* ---------------- recursive enumeration ---------------- */

func TestPickRecursiveParents(t *testing.T) {
	known := []string{
		"example.com", // a root: never a parent
		"www.example.com",
		"api.example.com", "v1.api.example.com", "v2.api.example.com", "a.v2.api.example.com",
		"x.corp.example.com", "y.corp.example.com", // corp.example.com itself is not known: implied parent
		"dev.example.com", "staging-2.example.com", "eu-west-1.example.com", "k8s.example.com",
		"marketing.example.com",
		"shop.other.org", "a.shop.other.org",
		"evil.example.net", // not under any root: ignored
		"internal.example.net",
	}
	got := pickRecursiveParents(known, []string{"example.com", "other.org"}, 50)

	var names []string
	byName := map[string]recursiveParent{}
	for _, p := range got {
		names = append(names, p.Name)
		byName[p.Name] = p
	}
	want := []string{
		"api.example.com",       // 3 names below it, keyword
		"corp.example.com",      // 2 below, keyword, implied by its children
		"shop.other.org",        // 1 below; shallower than the next one
		"v2.api.example.com",    // 1 below
		"dev.example.com",       // keyword only
		"eu-west-1.example.com", // keyword as a part of the label
		"k8s.example.com",
		"staging-2.example.com",
	}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("parents = %v\nwant      %v", names, want)
	}
	if p := byName["api.example.com"]; p.Children != 3 || !p.Keyword {
		t.Errorf("api.example.com = %+v, want 3 children and the keyword flag", p)
	}
	if p := byName["corp.example.com"]; p.Children != 2 {
		t.Errorf("corp.example.com = %+v, want 2 children", p)
	}
	for _, unwanted := range []string{"example.com", "other.org", "www.example.com", "marketing.example.com", "example.net", "internal.example.net", "com", "org"} {
		if _, ok := byName[unwanted]; ok {
			t.Errorf("%s must not be picked", unwanted)
		}
	}

	if got := pickRecursiveParents(known, []string{"example.com", "other.org"}, 3); len(got) != 3 || got[0].Name != "api.example.com" || got[1].Name != "corp.example.com" {
		t.Errorf("max=3 picked %v, want the top 3", got)
	}
	if got := pickRecursiveParents(known, []string{"example.com"}, 0); len(got) != 0 {
		t.Errorf("max=0 picked %v", got)
	}
}

func TestHasRecursiveKeyword(t *testing.T) {
	for host, want := range map[string]bool{
		"dev.example.com":          true,
		"dev2.example.com":         true,
		"api-internal.example.com": true,
		"k8s.example.com":          true,
		"us-east-1.example.com":    true,
		"corp.example.com":         true,
		"www.example.com":          false,
		"devotion.example.com":     false, // contains "dev", is not "dev"
		"marketing.example.com":    false,
		"example.dev":              false, // only the leftmost label counts
	} {
		if got := hasRecursiveKeyword(host); got != want {
			t.Errorf("hasRecursiveKeyword(%q) = %v, want %v", host, got, want)
		}
	}
	if n := len(builtinRecursiveWords); n < 120 || n > 220 {
		t.Errorf("built-in recursive wordlist has %d words, want about 150", n)
	}
	seen := map[string]bool{}
	for _, w := range builtinRecursiveWords {
		if seen[w] {
			t.Errorf("built-in recursive wordlist repeats %q", w)
		}
		seen[w] = true
	}
}

// recursiveFixture runs Run with -recursive against fake sources and DNS.
type recursiveFixture struct {
	keylessQueries []string
	keyedQueries   []string
	mu             sync.Mutex
	dns            *dnsTable
}

func newRecursiveFixture(t *testing.T) *recursiveFixture {
	f := &recursiveFixture{}
	keyless := funcSource{name: "free", search: func(q string, _ *http.Client) ([]string, error) {
		f.mu.Lock()
		f.keylessQueries = append(f.keylessQueries, q)
		f.mu.Unlock()
		switch q {
		case "example.test":
			return []string{"www.example.test", "api.example.test", "v1.api.example.test", "dev.example.test", "about.example.test"}, nil
		case "api.example.test":
			// One name under the parent, one beside it, one elsewhere.
			return []string{"zeta9.api.example.test", "billing.example.test", "api.example.org"}, nil
		}
		return nil, nil
	}}
	keyed := funcSource{name: "paid", keyed: true, search: func(q string, _ *http.Client) ([]string, error) {
		f.mu.Lock()
		f.keyedQueries = append(f.keyedQueries, q)
		f.mu.Unlock()
		return nil, nil
	}}
	useSources(t, keyless, keyed)

	f.dns = newDNSTable(map[string]string{
		"admin.api.example.test":   "192.0.2.10", // in the built-in list
		"staging.dev.example.test": "192.0.2.11", // in the built-in list
		"zzz.api.example.test":     "192.0.2.12", // only in the custom wordlist below
		"v1.api.example.test":      "192.0.2.13", // already known: not probed again
		"admin.about.example.test": "192.0.2.14", // about.example.test is not an interesting parent
	})
	useDNS(t, f.dns.handle)
	return f
}

func TestRunRecursiveWithBuiltinWords(t *testing.T) {
	f := newRecursiveFixture(t)
	dir := t.TempDir()
	out, stats := filepath.Join(dir, "out.txt"), filepath.Join(dir, "stats.json")

	if err := Run(&Options{Query: "example.test", Timeout: 2, Concurrency: 8, Recursive: true, OutputFile: out, StatsFile: stats}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	want := []string{
		"about.example.test",
		"admin.api.example.test", // recursive brute-force below api (it has a child)
		"api.example.test",
		"dev.example.test",
		"staging.dev.example.test", // recursive brute-force below dev (a keyword)
		"v1.api.example.test",
		"www.example.test",
		"zeta9.api.example.test", // recursive passive below api
	}
	if got := readLines(t, out); !reflect.DeepEqual(got, want) {
		t.Fatalf("output = %v\nwant     %v", got, want)
	}

	// Passive: the keyless source is asked about the parents, the keyed one
	// only about the root.
	f.mu.Lock()
	keyless := append([]string(nil), f.keylessQueries...)
	keyed := append([]string(nil), f.keyedQueries...)
	f.mu.Unlock()
	sort.Strings(keyless)
	if want := []string{"api.example.test", "dev.example.test", "example.test"}; !reflect.DeepEqual(keyless, want) {
		t.Fatalf("keyless source queried for %v, want %v", keyless, want)
	}
	if !reflect.DeepEqual(keyed, []string{"example.test"}) {
		t.Fatalf("keyed source queried for %v: recursion must only use sources that need no API key", keyed)
	}

	// Brute-force: only below the interesting parents, never names already
	// known.
	if !f.dns.wasQueried("admin.api.example.test") || !f.dns.wasQueried("www.dev.example.test") {
		t.Fatal("the built-in words were not tried below api and dev")
	}
	for _, name := range []string{"admin.about.example.test", "admin.www.example.test", "admin.example.test", "v1.api.example.test"} {
		if f.dns.wasQueried(name) {
			t.Errorf("%s was probed: not below an interesting parent, or already known", name)
		}
	}

	entries := readStats(t, stats)
	n := len(builtinRecursiveWords)
	// api: every built-in word except v1 (known); dev: all of them.
	if e := entries["recursive-bruteforce"]; e == nil || e.Type != "active" || e.Status != StatusOK || e.Queries != 2 || e.Raw != 2*n-1 || e.Valid != 2 || e.New != 2 {
		t.Fatalf("recursive-bruteforce entry = %+v, want 2 parents, raw=%d, valid=2, new=2", e, 2*n-1)
	}
	if e := entries["recursive-passive"]; e == nil || e.Type != "passive" || e.Status != StatusOK || e.Queries != 2 || e.Raw != 3 || e.Valid != 1 || e.New != 1 {
		t.Fatalf("recursive-passive entry = %+v, want 2 parents, raw=3, valid=1, new=1", e)
	}
	// The per-source entries only count the main run.
	if e := entries["free"]; e == nil || e.Queries != 1 {
		t.Fatalf("free source entry = %+v, want 1 query (the root)", e)
	}
}

func TestRunRecursiveHonoursWordlistAndLimits(t *testing.T) {
	f := newRecursiveFixture(t)
	dir := t.TempDir()
	out, stats := filepath.Join(dir, "out.txt"), filepath.Join(dir, "stats.json")
	words := filepath.Join(dir, "words.txt")
	// "zzz" is not in the built-in list; "admin" is beyond -recursive-words.
	if err := os.WriteFile(words, []byte("zzz\nqqq\nadmin\nstaging\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := &Options{Query: "example.test", Timeout: 2, Concurrency: 8, Wordlist: words, Recursive: true, RecursiveWords: 2, RecursiveMax: 1, OutputFile: out, StatsFile: stats}
	if err := Run(opts); err != nil {
		t.Fatalf("Run: %v", err)
	}

	got := readLines(t, out)
	if !contains(got, "zzz.api.example.test") {
		t.Fatalf("output = %v, want zzz.api.example.test (first words of the -w wordlist below the top parent)", got)
	}
	for _, unwanted := range []string{"admin.api.example.test", "staging.dev.example.test"} {
		if contains(got, unwanted) {
			t.Fatalf("output contains %s: beyond -recursive-words 2 / -recursive-max 1", unwanted)
		}
	}
	if f.dns.wasQueried("admin.api.example.test") {
		t.Fatal("admin.api.example.test was probed although -recursive-words is 2")
	}
	if f.dns.wasQueried("zzz.dev.example.test") {
		t.Fatal("dev.example.test was enumerated although -recursive-max is 1")
	}
	entries := readStats(t, stats)
	if e := entries["recursive-bruteforce"]; e == nil || e.Queries != 1 || e.Raw != 2 || e.Valid != 1 || e.New != 1 {
		t.Fatalf("recursive-bruteforce entry = %+v, want 1 parent, raw=2, valid=1, new=1", e)
	}
	if e := entries["recursive-passive"]; e == nil || e.Queries != 1 {
		t.Fatalf("recursive-passive entry = %+v, want 1 parent", e)
	}
}

func TestRunRecursiveWithoutParents(t *testing.T) {
	useSources(t, staticSource("fake", "www.example.test", "about.example.test"))
	stats := filepath.Join(t.TempDir(), "stats.json")
	if err := Run(&Options{Query: "example.test", Timeout: 2, Concurrency: 2, Recursive: true, StatsFile: stats}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	entries := readStats(t, stats)
	for _, name := range []string{"recursive-bruteforce", "recursive-passive"} {
		if e := entries[name]; e == nil || e.Status != StatusSkipped || !strings.Contains(e.Reason, "no subdomain") {
			t.Errorf("entry %s = %+v, want skipped: nothing to recurse into", name, e)
		}
	}
	if e := entries["wildcard-http"]; e == nil || e.Status != StatusSkipped || e.Reason != "no candidate matched a wildcard DNS record" {
		t.Errorf("wildcard-http entry = %+v", e)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
