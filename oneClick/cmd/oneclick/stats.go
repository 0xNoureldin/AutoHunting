package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Per-source/per-method result counts for the whole run.
//
// Every technique that can find something reports how much it found:
// SubEnum and URLEnum write one entry per passive source / active method
// (-stats <file>), and oneClick adds one entry per stage it runs itself
// (DNS resolution, takeover check, HTTP probe, 403 probe, vhost, port scan,
// JS analysis, URL intel...). They're merged into source_stats.txt (a
// table) and source_stats.json, and printed at the end of the run, so a
// source that silently returned nothing -- a dead API, an expired key, a
// rate limit, a network block -- stands out immediately for retesting
// instead of quietly shrinking the attack surface.

const (
	statOK      = "ok"
	statEmpty   = "empty"
	statPartial = "partial"
	statError   = "error"
	statSkipped = "skipped"
	// statNone: a check (takeover, 403, secrets...) that ran fine and found
	// nothing -- the normal outcome for a vulnerability check, so unlike
	// "empty" it is not flagged for retesting.
	statNone = "none"
)

type sourceStat struct {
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

type statsFile struct {
	Tool    string        `json:"tool"`
	Entries []*sourceStat `json:"entries"`
}

// stageStats holds oneClick's own per-stage entries, persisted to
// stats/oneclick.json after every stage so a resumed run still reports the
// counts of stages it skipped.
type stageStats struct {
	path    string
	entries []*sourceStat
}

func loadStageStats(dir string) *stageStats {
	s := &stageStats{path: filepath.Join(dir, "oneclick.json")}
	if f, err := readStatsFile(s.path); err == nil {
		s.entries = f.Entries
	}
	return s
}

// set records (or replaces) one stage/method's result. found is how many
// results it produced; err (may be nil) is the reason it failed, if it did.
func (s *stageStats) set(stage, source string, found int, dur time.Duration, err error) {
	e := &sourceStat{Stage: stage, Source: source, Type: "oneclick", Queries: 1, Raw: found, Valid: found, New: found, DurationMs: dur.Milliseconds()}
	switch {
	case err != nil:
		e.Failed = 1
		e.Error = err.Error()
		e.Status = statError
		if found > 0 {
			e.Status = statPartial
		}
	case found == 0:
		e.Status = statEmpty
	default:
		e.Status = statOK
	}
	s.put(e)
}

// found records the result of a check where finding nothing is a normal
// outcome (no takeover, no 403, no secret...): 0 results is "none", not
// "empty", so it isn't flagged for retesting.
func (s *stageStats) found(stage, source string, n int, dur time.Duration, err error) {
	s.set(stage, source, n, dur, err)
	if err == nil && n == 0 {
		for _, e := range s.entries {
			if e.Stage == stage && e.Source == source {
				e.Status = statNone
			}
		}
		s.save()
	}
}

func (s *stageStats) skip(stage, source, reason string) {
	s.put(&sourceStat{Stage: stage, Source: source, Type: "oneclick", Status: statSkipped, Reason: reason})
}

func (s *stageStats) put(e *sourceStat) {
	for i, old := range s.entries {
		if old.Stage == e.Stage && old.Source == e.Source {
			s.entries[i] = e
			s.save()
			return
		}
	}
	s.entries = append(s.entries, e)
	s.save()
}

func (s *stageStats) save() {
	data, err := json.MarshalIndent(statsFile{Tool: "oneclick", Entries: s.entries}, "", "  ")
	if err == nil {
		_ = os.WriteFile(s.path, data, 0o644)
	}
}

func readStatsFile(path string) (*statsFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f statsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// stageOrder is the order stages are listed in the report: pipeline order.
var stageOrder = []string{"subdomains", "ranges", "dns", "ports", "http", "403", "takeover", "vhost", "api", "urls", "js", "checks", "intel", "extras"}

// collectStats merges every stats file in dir (in pipeline order).
func collectStats(dir string) []*sourceStat {
	var all []*sourceStat
	for _, name := range []string{"subenum.json", "oneclick.json"} {
		f, err := readStatsFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		all = append(all, f.Entries...)
	}
	// URLEnum runs once for the whole target and once more per follow-up
	// round: one line per source, with the runs added up.
	urlFiles := []string{filepath.Join(dir, "urlenum.json")}
	rounds, _ := filepath.Glob(filepath.Join(dir, "urlenum_round*.json"))
	sort.Strings(rounds)
	var runs [][]*sourceStat
	for _, path := range append(urlFiles, rounds...) {
		if f, err := readStatsFile(path); err == nil {
			runs = append(runs, f.Entries)
		}
	}
	all = append(all, mergeRuns(runs)...)
	rank := map[string]int{}
	for i, s := range stageOrder {
		rank[s] = i
	}
	sort.SliceStable(all, func(i, j int) bool {
		ri, okI := rank[all[i].Stage]
		rj, okJ := rank[all[j].Stage]
		if !okI {
			ri = len(stageOrder)
		}
		if !okJ {
			rj = len(stageOrder)
		}
		return ri < rj
	})
	return all
}

// mergeRuns adds up the entries of several runs of the same tool, one
// entry per (stage, source). A source that was skipped in one run and ran
// in another counts as having run, and so does one a stopped run never
// reached; a source that failed or was cut short in any run is never
// reported better than "partial".
func mergeRuns(runs [][]*sourceStat) []*sourceStat {
	type key struct{ stage, source string }
	idx := map[key]*sourceStat{}
	troubled := map[key]bool{}
	var out []*sourceStat
	for _, entries := range runs {
		for _, e := range entries {
			k := key{e.Stage, e.Source}
			cur, ok := idx[k]
			if !ok {
				c := *e
				idx[k] = &c
				out = append(out, &c)
				troubled[k] = e.Status == statError || e.Status == statPartial
				continue
			}
			switch {
			case e.Status == statSkipped:
				continue // the earlier entry already says more
			case cur.Status == statSkipped, cur.Status == statError && cur.Queries == 0 && cur.Raw == 0:
				// Skipped, or never reached before the run was stopped:
				// the earlier entry says nothing about the source itself.
				*cur = *e
				troubled[k] = e.Status == statError || e.Status == statPartial
				continue
			}
			troubled[k] = troubled[k] || e.Status == statError || e.Status == statPartial
			cur.Queries += e.Queries
			cur.Failed += e.Failed
			cur.Raw += e.Raw
			cur.Valid += e.Valid
			cur.New += e.New
			cur.DurationMs += e.DurationMs
			if e.Error != "" {
				cur.Error = e.Error
			}
			switch {
			case cur.Raw == 0 && troubled[k]:
				cur.Status = statError
			case troubled[k]:
				cur.Status = statPartial
			case cur.Raw == 0:
				cur.Status = statEmpty
			default:
				cur.Status = statOK
			}
		}
	}
	return out
}

// renderStats formats entries as the source_stats.txt report.
func renderStats(entries []*sourceStat) string {
	var b strings.Builder
	b.WriteString("oneClick results per source / method\n")
	b.WriteString("raw = everything returned, valid = usable/in-scope, new = not already found by an earlier source\n\n")

	stage := ""
	var empty, failed []string
	skipped := map[string][]string{}
	var skipReasons []string
	for _, e := range entries {
		if e.Stage != stage {
			stage = e.Stage
			fmt.Fprintf(&b, "[%s]\n", stage)
			fmt.Fprintf(&b, "  %-20s %-9s %-8s %8s %8s %8s  %-9s %s\n", "SOURCE", "TYPE", "STATUS", "RAW", "VALID", "NEW", "TIME", "NOTE")
		}
		note := ""
		switch e.Status {
		case statSkipped:
			note = e.Reason
			if _, ok := skipped[e.Reason]; !ok {
				skipReasons = append(skipReasons, e.Reason)
			}
			skipped[e.Reason] = append(skipped[e.Reason], e.Stage+"/"+e.Source)
		case statEmpty:
			note = "<-- 0 results, retest this source"
			if e.Error != "" {
				note += ": " + e.Error
			}
			empty = append(empty, e.Stage+"/"+e.Source)
		case statError:
			note = "<-- FAILED: " + e.Error
			failed = append(failed, e.Stage+"/"+e.Source)
		case statPartial:
			note = fmt.Sprintf("%d/%d queries failed: %s", e.Failed, e.Queries, e.Error)
		case statNone:
			note = "checked, nothing found"
		}
		dur := "-"
		if e.Status != statSkipped {
			dur = (time.Duration(e.DurationMs) * time.Millisecond).Round(100 * time.Millisecond).String()
		}
		fmt.Fprintf(&b, "  %-20s %-9s %-8s %8d %8d %8d  %-9s %s\n", e.Source, e.Type, e.Status, e.Raw, e.Valid, e.New, dur, truncateStr(note, 160))
	}

	b.WriteString("\n")
	if len(empty) == 0 && len(failed) == 0 {
		b.WriteString("Every source that ran returned results.\n")
	}
	if len(empty) > 0 {
		fmt.Fprintf(&b, "RETEST -- %d source(s)/method(s) ran but returned 0 results:\n  %s\n", len(empty), strings.Join(empty, ", "))
	}
	if len(failed) > 0 {
		fmt.Fprintf(&b, "RETEST -- %d source(s)/method(s) failed:\n  %s\n", len(failed), strings.Join(failed, ", "))
	}
	for _, r := range skipReasons {
		fmt.Fprintf(&b, "Skipped (%s): %d\n  %s\n", r, len(skipped[r]), strings.Join(skipped[r], ", "))
	}
	return b.String()
}

// statsCounts returns how many entries ran with results, came back empty,
// failed, or were skipped -- for the one-line summary.
func statsCounts(entries []*sourceStat) (ok, empty, failed, skipped int) {
	for _, e := range entries {
		switch e.Status {
		case statOK, statPartial, statNone:
			ok++
		case statEmpty:
			empty++
		case statError:
			failed++
		case statSkipped:
			skipped++
		}
	}
	return
}

// writeStatsReport merges every stats file into the final report. Error
// texts come from the sub-tools and may quote a request URL: redact (may be
// nil) is applied to each one, so an API key never reaches the report.
func writeStatsReport(dir, txtPath, jsonPath string, redact func(string) string) []*sourceStat {
	entries := collectStats(dir)
	if redact != nil {
		for _, e := range entries {
			e.Error = redact(e.Error)
			e.Reason = redact(e.Reason)
		}
	}
	_ = os.WriteFile(txtPath, []byte(renderStats(entries)), 0o644)
	if data, err := json.MarshalIndent(entries, "", "  "); err == nil {
		_ = os.WriteFile(jsonPath, data, 0o644)
	}
	return entries
}

func truncateStr(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
