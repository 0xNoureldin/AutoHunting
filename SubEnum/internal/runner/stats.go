package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
)

// Status values recorded for each source/method. They're shared (as plain
// strings) with URLEnum and oneClick, which reads every tool's stats file
// to build one combined per-source report for the whole run.
const (
	StatusOK      = "ok"      // ran, and contributed at least one valid result
	StatusEmpty   = "empty"   // ran without error, but returned nothing usable
	StatusPartial = "partial" // some queries failed, others returned results
	StatusError   = "error"   // every query failed
	StatusSkipped = "skipped" // never ran (e.g. no API key configured)
)

// SourceStat is one source's (or active method's) totals across every query
// of a run.
type SourceStat struct {
	Stage      string `json:"stage"`
	Source     string `json:"source"`
	Type       string `json:"type"` // passive | active
	Status     string `json:"status"`
	Queries    int    `json:"queries"`
	Failed     int    `json:"failed"`
	Raw        int    `json:"raw"`   // everything the source returned
	Valid      int    `json:"valid"` // valid, in-scope results
	New        int    `json:"new"`   // results no earlier source had already found
	Error      string `json:"error,omitempty"`
	Reason     string `json:"reason,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// StatsFile is the on-disk shape oneClick reads.
type StatsFile struct {
	Tool    string        `json:"tool"`
	Entries []*SourceStat `json:"entries"`
}

type statsCollector struct {
	mu      sync.Mutex
	entries map[string]*SourceStat
	order   []string

	// pending counts, per source or method, the queries that were started
	// and have not recorded their outcome yet; planned lists the methods
	// this run is going to reach. Both only matter when the run is stopped
	// early: see interrupted.
	pending      map[string]*pendingOp
	pendingOrder []string
	planned      []pendingOp
}

type pendingOp struct {
	name, typ string
	n         int
}

func newStatsCollector() *statsCollector {
	return &statsCollector{entries: map[string]*SourceStat{}, pending: map[string]*pendingOp{}}
}

// begin notes that a query of name has started; the record call that
// follows completes it.
func (c *statsCollector) begin(name, typ string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.pending[name]
	if !ok {
		p = &pendingOp{name: name, typ: typ}
		c.pending[name] = p
		c.pendingOrder = append(c.pendingOrder, name)
	}
	p.n++
}

// plan announces a method this run will reach later, so a run that is
// stopped before it gets there lists it as not reached instead of leaving
// it out of the report.
func (c *statsCollector) plan(name, typ string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.planned = append(c.planned, pendingOp{name: name, typ: typ})
}

const (
	errStoppedEarly = "the run was stopped before this finished"
	errNotReached   = "not reached: the run was stopped first"
)

// interrupted is finalize for a run that is being stopped: a source or
// method that was still running is recorded as stopped (with whatever it
// had already recorded for earlier queries), and what was planned but
// never started as not reached. Without this a stopped run reports
// nothing about exactly the sources that made it slow.
func (c *statsCollector) interrupted() []*SourceStat {
	c.mu.Lock()
	stopped := map[string]struct{}{}
	for _, name := range c.pendingOrder {
		p := c.pending[name]
		if p.n <= 0 {
			continue
		}
		s := c.get(name, p.typ)
		if s.Status == StatusSkipped {
			continue
		}
		s.Queries += p.n
		s.Failed += p.n
		if s.Error == "" {
			s.Error = errStoppedEarly
		} else {
			s.Error = truncate(errStoppedEarly+"; last error: "+s.Error, 260)
		}
		p.n = 0
		stopped[name] = struct{}{}
	}
	for _, m := range c.planned {
		if _, ok := c.entries[m.name]; ok {
			continue
		}
		s := c.get(m.name, m.typ)
		s.Error = errNotReached
		stopped[m.name] = struct{}{}
	}
	c.planned = nil
	c.mu.Unlock()

	out := c.finalize()
	for _, s := range out {
		if _, ok := stopped[s.Source]; !ok || s.Status == StatusSkipped {
			continue
		}
		// Never "ok" or "empty": it did not get to finish.
		if s.Valid > 0 {
			s.Status = StatusPartial
		} else {
			s.Status = StatusError
		}
	}
	return out
}

func (c *statsCollector) get(name, typ string) *SourceStat {
	s, ok := c.entries[name]
	if !ok {
		s = &SourceStat{Stage: "subdomains", Source: name, Type: typ}
		c.entries[name] = s
		c.order = append(c.order, name)
	}
	return s
}

// record adds one query's outcome for a source.
func (c *statsCollector) record(name, typ string, raw, valid, added int, dur time.Duration, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(name, typ)
	if p, ok := c.pending[name]; ok && p.n > 0 {
		p.n--
	}
	s.Queries++
	s.Raw += raw
	s.Valid += valid
	s.New += added
	s.DurationMs += dur.Milliseconds()
	if err != nil {
		s.Failed++
		// Redact before truncating: a key cut in half by the truncation
		// would no longer match, and its first half would be stored.
		s.Error = truncate(oneLine(redactErr(err)), 200)
	}
}

// has reports whether an entry (recorded or skipped) exists for name.
func (c *statsCollector) has(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.entries[name]
	return ok
}

func (c *statsCollector) skip(name, typ, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(name, typ)
	s.Status = StatusSkipped
	s.Reason = reason
}

// finalize derives each entry's status from its totals and returns the
// entries sorted: productive sources first (most valid results), then
// empty, failed and skipped ones -- the ones worth retesting.
func (c *statsCollector) finalize() []*SourceStat {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*SourceStat, 0, len(c.entries))
	for _, name := range c.order {
		s := c.entries[name]
		if s.Status != StatusSkipped {
			switch {
			case s.Queries > 0 && s.Failed == s.Queries && s.Valid == 0:
				s.Status = StatusError
			case s.Failed > 0:
				s.Status = StatusPartial
			case s.Valid == 0:
				s.Status = StatusEmpty
			default:
				s.Status = StatusOK
			}
		}
		out = append(out, s)
	}
	rank := map[string]int{StatusOK: 0, StatusPartial: 1, StatusEmpty: 2, StatusError: 3, StatusSkipped: 4}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Status] != rank[out[j].Status] {
			return rank[out[i].Status] < rank[out[j].Status]
		}
		if out[i].Valid != out[j].Valid {
			return out[i].Valid > out[j].Valid
		}
		return out[i].Source < out[j].Source
	})
	return out
}

// logSummary prints one line per source/method, so the log alone shows
// which sources produced results and which came back empty or broken.
func logSummary(entries []*SourceStat) {
	logify.Infof("===== Subdomain sources: results per source/method =====")
	var empty, failed []string
	skipped := map[string][]string{}
	var reasons []string
	for _, s := range entries {
		switch s.Status {
		case StatusSkipped:
			if _, ok := skipped[s.Reason]; !ok {
				reasons = append(reasons, s.Reason)
			}
			skipped[s.Reason] = append(skipped[s.Reason], s.Source)
			continue
		case StatusEmpty:
			empty = append(empty, s.Source)
		case StatusError:
			failed = append(failed, s.Source)
		}
		line := fmt.Sprintf("[stats] %-16s %-8s %-7s raw=%-6d valid=%-6d new=%-6d queries=%d failed=%d time=%s",
			s.Source, s.Type, s.Status, s.Raw, s.Valid, s.New, s.Queries, s.Failed,
			(time.Duration(s.DurationMs) * time.Millisecond).Round(time.Millisecond))
		if s.Error != "" {
			line += " last_error=" + s.Error
		}
		if s.Status == StatusOK || s.Status == StatusPartial {
			logify.Infof("%s", line)
		} else {
			logify.Errorf("%s", line)
		}
	}
	if len(empty) > 0 {
		logify.Errorf("[stats] %d source(s) returned 0 results -- retest them: %s", len(empty), strings.Join(empty, ", "))
	}
	if len(failed) > 0 {
		logify.Errorf("[stats] %d source(s) failed on every query: %s", len(failed), strings.Join(failed, ", "))
	}
	for _, reason := range reasons {
		names := skipped[reason]
		logify.Errorf("[stats] %d source(s)/method(s) skipped -- %s: %s", len(names), reason, strings.Join(names, ", "))
	}
}

func writeStatsFile(path string, entries []*SourceStat) error {
	data, err := json.MarshalIndent(StatsFile{Tool: "subenum", Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	// Atomic: a reader (or a kill during the write) sees the previous
	// report or the new one, never half of one.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
