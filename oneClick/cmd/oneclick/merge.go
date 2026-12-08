package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Tool outputs and the result files they feed.
//
// SubEnum and URLEnum write to files of their own under state/, which are
// then merged into subdomains.txt and urls.txt. Whatever goes wrong with a
// merge (a file another program holds open on Windows, a full disk), what
// a tool found is never lost:
//
//   - a failed merge stays pending: it is tried again before every later
//     stage, and reported as a problem at the end until it succeeds;
//   - a tool that runs again writes to a new file while its previous
//     output is still pending, never over it;
//   - when a run starts (a resumed run, too) every tool output under
//     state/ is merged again, so whatever an earlier run could not merge
//     -- it failed, or the run stopped between the tool and the merge --
//     reaches the results before any stage uses them;
//   - before the report the same check runs once more, and anything that
//     only arrives then is reported as a problem, with the way to fix it.
//
// Merging is idempotent (only missing lines are added), so merging an
// output twice is harmless.

type mergeKind int

const (
	mergeURLs  mergeKind = iota // lines, as they are
	mergeHosts                  // host names: sanitized, in scope only
)

// toolOutput is one file a tool wrote and the result file it feeds.
type toolOutput struct {
	kind     mergeKind
	src, dst string
}

// mergeOutput merges o.src into o.dst and returns how many lines were new.
// A missing o.src is nothing to merge. On failure the output stays pending
// (see retryMerges) and the failure is reported as a problem.
func (p *pipeline) mergeOutput(o toolOutput) (int, error) {
	if _, err := os.Stat(o.src); os.IsNotExist(err) {
		p.mergeDone(o.src)
		return 0, nil
	}
	var added int
	var err error
	switch o.kind {
	case mergeHosts:
		before := countNonEmptyLines(o.dst)
		if err = mergeSanitizedHostsInScope(o.src, o.dst, p.roots); err == nil {
			added = max(0, countNonEmptyLines(o.dst)-before)
		}
	default:
		added, err = mergeLinesInto(o.src, o.dst)
	}
	if err != nil {
		if p.pending == nil {
			p.pending = map[string]toolOutput{}
		}
		if _, again := p.pending[o.src]; !again {
			p.problem(o.src, "Could not merge %s into %s: %v. Nothing is lost: it is merged again before the next stage, and on -resume", p.rel(o.src), p.rel(o.dst), err)
		}
		p.pending[o.src] = o
		return 0, err
	}
	p.mergeDone(o.src)
	return added, nil
}

// mergeDone records that src is merged: it is no longer pending, and a
// problem reported for it is resolved.
func (p *pipeline) mergeDone(src string) {
	if _, was := p.pending[src]; was {
		delete(p.pending, src)
		delete(p.problems, src)
		ok("%s is merged now", p.rel(src))
	}
}

// retryMerges merges every output that failed to merge before. It runs
// before every stage, so a file that was locked for a moment reaches the
// results before a stage that needs them.
func (p *pipeline) retryMerges() {
	for _, src := range sortedKeys(p.pending) {
		_, _ = p.mergeOutput(p.pending[src])
	}
}

// outputFile returns where a tool should write its output name (under
// state/): that file, or -- while it still holds an output that is not
// merged -- a new one next to it (name-2.txt, name-3.txt, ...). The
// caller may remove what it returns.
func (p *pipeline) outputFile(name string) string {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	path := p.statePath(name)
	for i := 2; ; i++ {
		if _, pending := p.pending[path]; !pending {
			return path
		}
		path = p.statePath(fmt.Sprintf("%s-%d%s", base, i, ext))
	}
}

// toolOutputs lists the tool outputs under state/ and the result file
// each one feeds.
func (p *pipeline) toolOutputs() []toolOutput {
	entries, err := os.ReadDir(filepath.Join(p.out, "state"))
	if err != nil {
		return nil
	}
	var outs []toolOutput
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".txt") || !strings.Contains(name, "_out") {
			continue
		}
		switch {
		case strings.HasPrefix(name, "subenum"):
			outs = append(outs, toolOutput{mergeHosts, p.statePath(name), p.path("subdomains.txt")})
		case strings.HasPrefix(name, "urlenum"):
			outs = append(outs, toolOutput{mergeURLs, p.statePath(name), p.path("urls.txt")})
		}
	}
	return outs
}

// reconcileOutputs merges every tool output under state/ into its result
// file and returns how many lines that added: normally none. It runs when
// a run starts (atEnd false: what it adds is recovered, before any stage
// uses it) and before the report (atEnd true: what it adds was missed by
// the stages that use it, which is a problem).
func (p *pipeline) reconcileOutputs(atEnd bool) int {
	total := 0
	for _, o := range p.toolOutputs() {
		if _, pending := p.pending[o.src]; pending {
			continue // retryMerges handles it, and reports it if it fails
		}
		added, err := p.mergeOutput(o)
		if err != nil || added == 0 {
			continue
		}
		total += added
		what := "URL(s)"
		if o.kind == mergeHosts {
			what = "host(s)"
		}
		if atEnd {
			p.problem("late:"+o.src, "%d %s from %s were missing from %s and were only added at the end, after the stages that use them: run \"oneclick -resume %s\" to process them", added, what, p.rel(o.src), p.rel(o.dst), p.out)
		} else {
			warn("Recovered %d %s from %s that were missing from %s (an earlier run could not merge them)", added, what, p.rel(o.src), p.rel(o.dst))
		}
	}
	return total
}

// problem reports something that makes the results incomplete. It is
// printed now, written to the log, and listed again at the end of the run,
// in SUMMARY.txt and at the top of report.html. key identifies it, so the
// same problem is listed once, and resolved by mergeDone.
func (p *pipeline) problem(key, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fail("%s", msg)
	if p.log != nil {
		fmt.Fprintf(p.log, "PROBLEM: %s\n", msg)
	}
	if p.problems == nil {
		p.problems = map[string]string{}
	}
	p.problems[key] = msg
}

// problemList returns the open problems, in a stable order.
func (p *pipeline) problemList() []string {
	var out []string
	for _, k := range sortedKeys(p.problems) {
		out = append(out, p.problems[k])
	}
	return out
}

// rel is path relative to the run directory, for messages.
func (p *pipeline) rel(path string) string {
	if r, err := filepath.Rel(p.out, path); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return path
}
