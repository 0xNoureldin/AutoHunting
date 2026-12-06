package test

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
)

// Status values, shared (as plain strings) with SubEnum and oneClick.
const (
	statusOK      = "ok"
	statusEmpty   = "empty"
	statusPartial = "partial"
	statusError   = "error"
	statusSkipped = "skipped"
)

// SourceStat is one source's (or active method's) totals for a run, in the
// same JSON shape SubEnum writes, so oneClick can merge both reports.
type SourceStat struct {
	Stage      string `json:"stage"`
	Source     string `json:"source"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	Queries    int    `json:"queries"`
	Failed     int    `json:"failed"`
	Raw        int    `json:"raw"`
	Valid      int    `json:"valid"`
	New        int    `json:"new"`
	Error      string `json:"error,omitempty"`
	Reason     string `json:"reason,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

type statsCollector struct {
	mu      sync.Mutex
	entries map[string]*SourceStat
	order   []string
	// red removes API keys from error texts before they are stored (and
	// from there logged and written to the stats file). nil still blanks
	// credential-named query parameters.
	red *utils.Redactor
}

func newStatsCollector(red *utils.Redactor) *statsCollector {
	return &statsCollector{entries: map[string]*SourceStat{}, red: red}
}

func (c *statsCollector) get(name, typ string) *SourceStat {
	s, ok := c.entries[name]
	if !ok {
		s = &SourceStat{Stage: "urls", Source: name, Type: typ}
		c.entries[name] = s
		c.order = append(c.order, name)
	}
	return s
}

// record adds totals for a source/method. raw counts every URL it returned
// (before filtering/dedupe), which is also what "valid" means here: URLEnum
// doesn't scope-filter per source.
func (c *statsCollector) record(name, typ string, queries, failed, raw, added int, dur time.Duration, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(name, typ)
	s.Queries += queries
	s.Failed += failed
	s.Raw += raw
	s.Valid += raw
	s.New += added
	s.DurationMs += dur.Milliseconds()
	if err != nil {
		// Redact before truncating: a cut-off key would no longer match.
		s.Error = truncate(strings.Join(strings.Fields(c.red.Error(err)), " "), 200)
	}
}

func (c *statsCollector) skip(name, typ, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(name, typ)
	s.Status = statusSkipped
	s.Reason = reason
}

func (c *statsCollector) finalize() []*SourceStat {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*SourceStat, 0, len(c.entries))
	for _, name := range c.order {
		s := c.entries[name]
		if s.Status != statusSkipped {
			switch {
			case s.Queries > 0 && s.Failed >= s.Queries && s.Raw == 0:
				s.Status = statusError
			case s.Failed > 0:
				s.Status = statusPartial
			case s.Raw == 0:
				s.Status = statusEmpty
			default:
				s.Status = statusOK
			}
		}
		out = append(out, s)
	}
	rank := map[string]int{statusOK: 0, statusPartial: 1, statusEmpty: 2, statusError: 3, statusSkipped: 4}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Status] != rank[out[j].Status] {
			return rank[out[i].Status] < rank[out[j].Status]
		}
		return out[i].Raw > out[j].Raw
	})
	return out
}

func logSummary(entries []*SourceStat) {
	logify.Infof("===== URL sources: results per source/method =====")
	var problems []string
	for _, s := range entries {
		line := fmt.Sprintf("[stats] %-12s %-8s %-7s raw=%-7d new=%-7d queries=%d failed=%d time=%s",
			s.Source, s.Type, s.Status, s.Raw, s.New, s.Queries, s.Failed,
			(time.Duration(s.DurationMs) * time.Millisecond).Round(time.Millisecond))
		switch s.Status {
		case statusSkipped:
			logify.Errorf("%s reason=%s", line, s.Reason)
		case statusEmpty, statusError:
			if s.Error != "" {
				line += " last_error=" + s.Error
			}
			logify.Errorf("%s", line)
			problems = append(problems, s.Source)
		default:
			if s.Error != "" {
				line += " last_error=" + s.Error
			}
			logify.Infof("%s", line)
		}
	}
	if len(problems) > 0 {
		logify.Errorf("[stats] %d URL source(s)/method(s) returned 0 results -- retest them: %s", len(problems), strings.Join(problems, ", "))
	}
}

func writeStatsFile(path string, entries []*SourceStat) error {
	data, err := json.MarshalIndent(struct {
		Tool    string        `json:"tool"`
		Entries []*SourceStat `json:"entries"`
	}{"urlenum", entries}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
