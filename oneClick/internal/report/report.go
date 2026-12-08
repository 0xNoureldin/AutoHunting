// Package report is oneClick's reporting layer: the self-contained HTML
// report, the machine-readable host inventory, the run-to-run diff, the
// webhook notification and the screenshots.
//
// It only formats what the orchestrator hands it; it never talks to the
// target on its own except for Screenshots, which goes through the netx
// policy (User-Agent, extra headers, proxy, resolve overrides, exclusions,
// rate limit).
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Service is one HTTP service found on a host.
type Service struct {
	URL           string   `json:"url"`
	Status        int      `json:"status"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	Tech          []string `json:"tech,omitempty"`
	ContentLength int      `json:"content_length"`
	Location      string   `json:"location,omitempty"`
	FaviconHash   string   `json:"favicon_hash,omitempty"`
	BodyHash      string   `json:"body_hash,omitempty"`
	TLSNames      []string `json:"tls_names,omitempty"`
	Screenshot    string   `json:"screenshot,omitempty"` // path relative to the report file
}

// Host is one inventory entry: everything known about a hostname.
type Host struct {
	Host     string    `json:"host"`
	IPs      []string  `json:"ips,omitempty"`
	CNAMEs   []string  `json:"cnames,omitempty"`
	CDN      string    `json:"cdn,omitempty"`
	Ports    []int     `json:"ports,omitempty"`
	Services []Service `json:"services,omitempty"`
	Tags     []string  `json:"tags,omitempty"` // admin, dev, api, vhost, origin, 403, takeover, unresolved ...
	URLs     int       `json:"urls"`           // number of known URLs on this host
}

// Finding is something worth a human look.
type Finding struct {
	Severity string `json:"severity"` // high | medium | low | info
	Kind     string `json:"kind"`     // takeover, bucket, npm, origin-ip, api, nuclei, ...
	Target   string `json:"target"`
	Detail   string `json:"detail"`
}

// Secret is one distinct secret with every file it was found in.
type Secret struct {
	Pattern  string   `json:"pattern"`
	Value    string   `json:"value"`
	URLs     []string `json:"urls"`
	Verified string   `json:"verified,omitempty"`
	Context  string   `json:"context,omitempty"`
}

// Count is one tile of the summary grid.
type Count struct {
	Label string
	Value int
	File  string
}

// Section is a plain list shown as a collapsible block.
type Section struct {
	Title string
	File  string   // file name in the run directory (shown as a relative link)
	Total int      // number of entries in File
	Lines []string // the first N lines to show (caller truncates)
}

// StatRow is one row of the per-source statistics table.
type StatRow struct {
	Stage, Source, Type, Status string
	Raw, Valid, New             int
	Note                        string
}

// Data is everything the HTML report shows.
type Data struct {
	Targets   []string
	Generated time.Time
	Mode      string
	Counts    []Count
	Findings  []Finding
	Hosts     []Host
	Secrets   []Secret
	Sections  []Section
	Stats     []StatRow
	Diff      *Diff // nil when there is no previous run
	// Problems are what makes the results incomplete (a tool's output
	// that could not be merged, say), with what to do about it. Shown
	// first.
	Problems []string
}

// WriteInventory writes hosts as an indented JSON array to jsonPath and as
// one JSON object per line to jsonlPath. An empty path skips that output.
// Hosts are written in the order given; a nil slice gives "[]" and an empty
// JSONL file.
func WriteInventory(jsonPath, jsonlPath string, hosts []Host) error {
	if jsonPath != "" {
		if hosts == nil {
			hosts = []Host{}
		}
		var buf bytes.Buffer
		enc := newJSONEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(hosts); err != nil {
			return fmt.Errorf("report: inventory: %w", err)
		}
		if err := writeFile(jsonPath, buf.Bytes()); err != nil {
			return fmt.Errorf("report: inventory: %w", err)
		}
	}
	if jsonlPath != "" {
		var buf bytes.Buffer
		enc := newJSONEncoder(&buf)
		for i := range hosts {
			if err := enc.Encode(&hosts[i]); err != nil {
				return fmt.Errorf("report: inventory: %w", err)
			}
		}
		if err := writeFile(jsonlPath, buf.Bytes()); err != nil {
			return fmt.Errorf("report: inventory: %w", err)
		}
	}
	return nil
}

// newJSONEncoder returns an encoder that leaves <, > and & alone: these
// files are read by jq and grep, where "&" in every URL is just noise.
func newJSONEncoder(buf *bytes.Buffer) *json.Encoder {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	return enc
}

// writeFile replaces path with data through a temporary file in the same
// directory, so an interrupted run never leaves a half-written report.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
