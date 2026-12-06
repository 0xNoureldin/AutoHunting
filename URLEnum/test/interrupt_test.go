package test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
)

// scriptedSource answers each query from a script: an error, URLs, or both.
type scriptedSource struct {
	mu    sync.Mutex
	asked []string
	reply func(query string) ([]string, error)
}

func (s *scriptedSource) Name() string        { return "scripted" }
func (s *scriptedSource) RequireAPIKey() bool { return false }
func (s *scriptedSource) Search(_ context.Context, q string, _ *http.Client) ([]string, error) {
	s.mu.Lock()
	s.asked = append(s.asked, q)
	s.mu.Unlock()
	return s.reply(q)
}

func subdomainsOf(root string, n int) []string {
	out := []string{root}
	for i := 0; i < n; i++ {
		out = append(out, string(rune('a'+i))+"."+root)
	}
	return out
}

func TestPassiveSourceIsGivenUpOnAfterConsecutiveFailures(t *testing.T) {
	src := &scriptedSource{reply: func(string) ([]string, error) { return nil, errors.New("HTTP 403") }}
	queries := subdomainsOf("example.com", 20) // 1 root + 20 children
	var seen int
	raw, added, queried, failed, err := runPassiveSource(src, "T", 1, 0, queries, time.Second,
		func(string) bool { return true }, func() int { return 0 }, nil,
		func(int, int, error) { seen++ })

	// The root query, then the fallback until the breaker trips.
	if got := len(src.asked); got != 1+passiveBreaker {
		t.Errorf("%d queries were sent, want %d (root + %d before giving up)", got, 1+passiveBreaker, passiveBreaker)
	}
	if raw != 0 || added != 0 {
		t.Errorf("raw=%d added=%d, want 0/0", raw, added)
	}
	if queried != 21 || failed != 21 {
		t.Errorf("queried=%d failed=%d, want 21/21 (unsent queries count as failed)", queried, failed)
	}
	if seen != 21 {
		t.Errorf("onQuery was called %d times, want 21", seen)
	}
	if err == nil || !strings.Contains(err.Error(), "gave up after") || !strings.Contains(err.Error(), "HTTP 403") {
		t.Errorf("error = %v, want it to say the source was given up on and why", err)
	}
}

func TestPassiveBreakerTrippedOnRootsSkipsTheFallback(t *testing.T) {
	src := &scriptedSource{reply: func(string) ([]string, error) { return nil, errors.New("down") }}
	var queries []string
	for _, root := range []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test"} {
		queries = append(queries, root, "www."+root)
	}
	runPassiveSource(src, "T", 1, 0, queries, time.Second, func(string) bool { return true }, func() int { return 0 }, nil, nil)
	if got := len(src.asked); got != passiveBreaker {
		t.Errorf("%d queries were sent, want %d: no subdomain fallback once the source is given up on", got, passiveBreaker)
	}
}

func TestPassiveBreakerIgnoresFailuresThatStillReturnURLs(t *testing.T) {
	// A slow archive that times out part-way still returns what it had:
	// that is a productive source, not a dead one.
	i := 0
	src := &scriptedSource{reply: func(q string) ([]string, error) {
		i++
		if i%3 == 0 {
			return []string{"https://" + q + "/found"}, errors.New("deadline exceeded")
		}
		return nil, errors.New("deadline exceeded")
	}}
	queries := subdomainsOf("example.com", 20)
	raw, _, queried, _, _ := runPassiveSource(src, "T", 1, 0, queries, time.Second,
		func(string) bool { return true }, func() int { return 0 }, nil, nil)
	if len(src.asked) != 21 || queried != 21 {
		t.Errorf("%d queries sent (queried=%d), want all 21", len(src.asked), queried)
	}
	if raw != 7 {
		t.Errorf("raw = %d, want 7", raw)
	}
}

func TestInterruptedStatsReportRunningAndUnreachedMethods(t *testing.T) {
	c := newStatsCollector(nil)
	c.plan("robots.txt", "active")
	c.plan("crawl", "active")
	c.plan("fuzz", "active")

	c.record("urlscan", "passive", 1, 0, 40, 12, time.Second, nil) // finished
	c.skip("virustotal", "passive", "no API key")

	slow := &passiveTally{}
	slow.query(476, 300, errors.New("index timed out"))
	slow.query(0, 0, nil)
	c.track("commoncrawl", "passive", slow.snapshot)

	dead := &passiveTally{}
	dead.query(0, 0, errors.New("HTTP 403"))
	c.track("webarchive", "passive", dead.snapshot)

	done := c.track("robots.txt", "active", func() liveCount { return liveCount{queries: 3, raw: 9, added: 9} })
	done() // finished and recorded before the stop
	c.record("robots.txt", "active", 3, 0, 9, 9, time.Second, nil)

	got := map[string]*SourceStat{}
	for _, s := range c.interrupted() {
		got[s.Source] = s
	}
	check := func(name, status string, raw int, errPart string) {
		t.Helper()
		s, ok := got[name]
		if !ok {
			t.Errorf("%s is missing from the report", name)
			return
		}
		if s.Status != status || s.Raw != raw || !strings.Contains(s.Error, errPart) {
			t.Errorf("%s = status %q raw %d error %q, want status %q raw %d error containing %q", name, s.Status, s.Raw, s.Error, status, raw, errPart)
		}
	}
	check("urlscan", statusOK, 40, "")
	check("virustotal", statusSkipped, 0, "")
	check("robots.txt", statusOK, 9, "")
	check("commoncrawl", statusPartial, 476, errStoppedEarly)
	check("commoncrawl", statusPartial, 476, "index timed out")
	check("webarchive", statusError, 0, errStoppedEarly)
	check("crawl", statusError, 0, errNotReached)
	check("fuzz", statusError, 0, errNotReached)
	if got["commoncrawl"].Queries != 2 || got["commoncrawl"].Failed != 1 || got["commoncrawl"].New != 300 {
		t.Errorf("commoncrawl counts = %+v", got["commoncrawl"])
	}
}

func TestWriteInterruptedWritesURLsAndStats(t *testing.T) {
	dir := t.TempDir()
	set := utils.NewURLSet()
	set.Add("https://example.com/a")
	set.Add("https://example.com/b")
	out := &outputWriter{path: filepath.Join(dir, "urls.txt"), set: set}
	c := newStatsCollector(nil)
	c.plan("sitemap.xml", "active")
	tally := &passiveTally{}
	tally.query(2, 2, nil)
	c.track("webarchive", "passive", tally.snapshot)

	opts := &Options{Output: out.path, StatsFile: filepath.Join(dir, "stats.json")}
	writeInterrupted(out, c, opts, nil)

	data, err := os.ReadFile(out.path)
	if err != nil || strings.Count(string(data), "\n") != 2 {
		t.Fatalf("output = %q, %v; want the 2 URLs", data, err)
	}
	raw, err := os.ReadFile(opts.StatsFile)
	if err != nil {
		t.Fatalf("stats file: %v", err)
	}
	var f struct {
		Tool    string
		Entries []SourceStat
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("stats file is not JSON: %v", err)
	}
	status := map[string]string{}
	for _, e := range f.Entries {
		status[e.Source] = e.Status
	}
	if f.Tool != "urlenum" || status["webarchive"] != statusPartial || status["sitemap.xml"] != statusError {
		t.Errorf("stats = tool %q, %v; want webarchive partial and sitemap.xml error", f.Tool, status)
	}
	if _, err := os.Stat(opts.StatsFile + ".tmp"); err == nil {
		t.Error("the temporary stats file was left behind")
	}
}
