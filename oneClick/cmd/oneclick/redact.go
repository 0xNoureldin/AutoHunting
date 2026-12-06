package main

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Secret redaction.
//
// Many passive sources take their API key in the URL, and Go's HTTP errors
// quote the URL, so a failing source would otherwise write the key into the
// log and the stats report -- files that get pasted into issues and shared
// with teammates. The sub-tools redact their own errors; this is the second
// line of defence for everything that passes through oneClick: every
// configured key value is replaced wherever it appears.

type redactor struct {
	mu     sync.RWMutex
	values []string
}

const redacted = "REDACTED"

// newRedactor collects the secret values of the given YAML config files
// (every string scalar; "id:secret" style values also by part).
func newRedactor(configPaths ...string) *redactor {
	r := &redactor{}
	for _, p := range configPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var doc any
		if yaml.Unmarshal(data, &doc) != nil {
			continue
		}
		walkScalars(doc, r.add)
	}
	return r
}

func walkScalars(v any, f func(string)) {
	switch t := v.(type) {
	case string:
		f(t)
	case []any:
		for _, e := range t {
			walkScalars(e, f)
		}
	case map[string]any:
		for _, e := range t {
			walkScalars(e, f)
		}
	case map[any]any:
		for _, e := range t {
			walkScalars(e, f)
		}
	}
}

// add registers a secret value (and the parts of a composite one).
func (r *redactor) add(v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(v) >= 8 {
		r.values = append(r.values, v)
	}
	if strings.ContainsAny(v, ":,") {
		for _, part := range strings.FieldsFunc(v, func(c rune) bool { return c == ':' || c == ',' }) {
			if part = strings.TrimSpace(part); len(part) >= 6 && !strings.HasPrefix(part, "//") {
				r.values = append(r.values, part)
			}
		}
	}
	// Longest first, so a value that contains another is replaced whole.
	sort.Slice(r.values, func(i, j int) bool { return len(r.values[i]) > len(r.values[j]) })
}

// String replaces every known secret value in s.
func (r *redactor) String(s string) string {
	if r == nil {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, v := range r.values {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, redacted)
		}
	}
	return s
}

var keyParamRe = regexp.MustCompile(`(?i)([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|secret|auth|k|password|passwd|pwd)=)[^&\s"'<>]+`)

// redactError cleans an error string for the stats report: known secret
// values plus the value of any key-like query parameter.
func (r *redactor) redactError(s string) string {
	return keyParamRe.ReplaceAllString(r.String(s), "${1}"+redacted)
}

// redactWriter redacts complete lines on their way to w.
type redactWriter struct {
	mu  sync.Mutex
	w   io.Writer
	r   *redactor
	buf []byte
}

func (rw *redactWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	rw.buf = append(rw.buf, p...)
	for {
		i := bytes.IndexByte(rw.buf, '\n')
		if i < 0 {
			break
		}
		line := rw.r.String(string(rw.buf[:i+1]))
		if _, err := io.WriteString(rw.w, line); err != nil {
			return len(p), err
		}
		rw.buf = rw.buf[i+1:]
	}
	// Never hold back an unbounded partial line.
	if len(rw.buf) > 64*1024 {
		_, _ = io.WriteString(rw.w, rw.r.String(string(rw.buf)))
		rw.buf = rw.buf[:0]
	}
	return len(p), nil
}

// Flush writes out a trailing partial line.
func (rw *redactWriter) Flush() {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if len(rw.buf) > 0 {
		_, _ = io.WriteString(rw.w, rw.r.String(string(rw.buf)))
		rw.buf = rw.buf[:0]
	}
}
