package runner

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInterruptedStatsReportRunningAndUnreachedSteps(t *testing.T) {
	c := newStatsCollector()
	c.plan("zonetransfer", "active")
	c.plan("bruteforce", "active")
	c.plan("mutations", "active")

	// Two root domains. Every source was started for both.
	for _, src := range []string{"crtsh", "slowsource", "deadsource"} {
		c.begin(src, "passive")
	}
	c.record("crtsh", "passive", 10, 8, 8, time.Second, nil)
	c.record("slowsource", "passive", 5, 5, 2, time.Second, nil)
	c.record("deadsource", "passive", 0, 0, 0, time.Second, errors.New("HTTP 403"))
	for _, src := range []string{"crtsh", "slowsource", "deadsource"} {
		c.begin(src, "passive")
	}
	c.record("crtsh", "passive", 4, 4, 4, time.Second, nil) // finished both
	c.skip("shodan", "passive", "no API key")

	// The zone transfer finished, the brute-force is running.
	c.begin("zonetransfer", "active")
	c.record("zonetransfer", "active", 0, 0, 0, time.Second, nil)
	c.begin("bruteforce", "active")

	got := map[string]*SourceStat{}
	for _, s := range c.interrupted() {
		got[s.Source] = s
	}
	check := func(name, status string, valid int, errPart string) {
		t.Helper()
		s, ok := got[name]
		if !ok {
			t.Errorf("%s is missing from the report", name)
			return
		}
		if s.Status != status || s.Valid != valid || !strings.Contains(s.Error, errPart) {
			t.Errorf("%s = status %q valid %d error %q, want status %q valid %d error containing %q", name, s.Status, s.Valid, s.Error, status, valid, errPart)
		}
	}
	check("crtsh", StatusOK, 12, "")
	check("shodan", StatusSkipped, 0, "")
	check("zonetransfer", StatusEmpty, 0, "")
	check("slowsource", StatusPartial, 5, errStoppedEarly)
	check("deadsource", StatusError, 0, errStoppedEarly)
	check("deadsource", StatusError, 0, "HTTP 403")
	check("bruteforce", StatusError, 0, errStoppedEarly)
	check("mutations", StatusError, 0, errNotReached)
	if s := got["slowsource"]; s.Queries != 2 || s.Failed != 1 {
		t.Errorf("slowsource queries/failed = %d/%d, want 2/1", s.Queries, s.Failed)
	}
}

func TestWriteInterruptedWritesNamesAndStats(t *testing.T) {
	dir := t.TempDir()
	set := newDomainSet(false)
	set.Add("a.example.com")
	set.Add("b.example.com")
	opts := &Options{OutputFile: filepath.Join(dir, "subs.txt"), StatsFile: filepath.Join(dir, "stats.json")}
	out := newOutputWriter(opts.OutputFile, set)
	c := newStatsCollector()
	c.plan("mutations", "active")
	c.begin("crtsh", "passive")

	writeInterrupted(out, c, opts)

	data, err := os.ReadFile(opts.OutputFile)
	if err != nil || strings.Count(string(data), "\n") != 2 {
		t.Fatalf("output = %q, %v; want the 2 names", data, err)
	}
	raw, err := os.ReadFile(opts.StatsFile)
	if err != nil {
		t.Fatalf("stats file: %v", err)
	}
	var f StatsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("stats file is not JSON: %v", err)
	}
	status := map[string]string{}
	for _, e := range f.Entries {
		status[e.Source] = e.Status
	}
	if f.Tool != "subenum" || status["crtsh"] != StatusError || status["mutations"] != StatusError {
		t.Errorf("stats = tool %q, %v; want crtsh and mutations as error", f.Tool, status)
	}
	if _, err := os.Stat(opts.StatsFile + ".tmp"); err == nil {
		t.Error("the temporary stats file was left behind")
	}
}
