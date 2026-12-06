package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestReadVhosterResults(t *testing.T) {
	dir := t.TempDir()

	t.Run("flattens and dedupes across targets", func(t *testing.T) {
		path := filepath.Join(dir, "results.json")
		if err := os.WriteFile(path, []byte(`{
			"example.com": ["admin.example.com", "www.example.com"],
			"other.example.com": ["admin.example.com", "staging.example.com"]
		}`), 0o644); err != nil {
			t.Fatal(err)
		}

		got, err := readVhosterResults(path)
		if err != nil {
			t.Fatalf("readVhosterResults: %v", err)
		}
		sort.Strings(got)
		want := []string{"admin.example.com", "staging.example.com", "www.example.com"}
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("got[%d] = %q, want %q (full: got=%v want=%v)", i, got[i], want[i], got, want)
			}
		}
	})

	t.Run("empty results object", func(t *testing.T) {
		path := filepath.Join(dir, "empty.json")
		if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := readVhosterResults(path)
		if err != nil {
			t.Fatalf("readVhosterResults: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("expected no results, got %v", got)
		}
	})

	t.Run("missing file is not an error", func(t *testing.T) {
		got, err := readVhosterResults(filepath.Join(dir, "does-not-exist.json"))
		if err != nil {
			t.Fatalf("readVhosterResults on a missing file should not error, got: %v", err)
		}
		if len(got) != 0 {
			t.Errorf("expected no results, got %v", got)
		}
	})
}

func TestVhostTargetsAndCandidates(t *testing.T) {
	dnsRes := map[string]*hostDNS{
		"www.example.com":   {Host: "www.example.com", IPs: []string{"104.16.1.1"}, CDN: "Cloudflare"},
		"app.example.com":   {Host: "app.example.com", IPs: []string{"198.51.100.7"}},
		"api.example.com":   {Host: "api.example.com", IPs: []string{"198.51.100.7"}},
		"mail.example.com":  {Host: "mail.example.com", IPs: []string{"198.51.100.8"}},
		"old.example.com":   {Host: "old.example.com", NXDOMAIN: true},
		"quiet.example.com": {Host: "quiet.example.com", IPs: []string{"198.51.100.9"}},
	}
	ports := newPortState()
	ports.add("104.16.1.1", 80, 443)   // CDN: never a target
	ports.add("198.51.100.7", 80, 443) // two hosts: first
	ports.add("198.51.100.8", 8443)    // only an alternate web port
	ports.add("198.51.100.9", 22)      // nothing that speaks HTTP
	ports.add("203.0.113.5", 443)      // extra address (e.g. from SPF)

	lines, ips := vhostTargets(dnsRes, ports, []string{"203.0.113.5"}, []string{"example.com"}, 10)
	want := "198.51.100.7 example.com|198.51.100.8:8443 example.com|203.0.113.5 example.com"
	if got := strings.Join(lines, "|"); got != want {
		t.Errorf("targets = %q\n   want %q", got, want)
	}
	if len(ips) != 3 {
		t.Errorf("ips = %v", ips)
	}
	if lines, _ := vhostTargets(dnsRes, ports, nil, []string{"example.com"}, 1); len(lines) != 1 {
		t.Errorf("max targets not applied: %v", lines)
	}

	cands := strings.Join(vhostCandidates([]string{"dev", "app", "# comment", "www"}, []string{"example.com"}, dnsRes), ",")
	// dev: unseen word; old: stale name; www: CDN-fronted (origin hunt);
	// app resolves to an own address and is left out.
	if cands != "dev.example.com,old.example.com,www.example.com" {
		t.Errorf("candidates = %q", cands)
	}
}

func TestClassifyVhostDetails(t *testing.T) {
	dnsRes := map[string]*hostDNS{
		"www.example.com":  {Host: "www.example.com", IPs: []string{"104.16.1.1"}, CDN: "Cloudflare"},
		"shop.example.com": {Host: "shop.example.com", IPs: []string{"104.16.1.2"}, CDN: "Cloudflare"},
		"app.example.com":  {Host: "app.example.com", IPs: []string{"198.51.100.7"}},
		"old.example.com":  {Host: "old.example.com", NXDOMAIN: true},
	}
	probes := []probeResult{{URL: "https://www.example.com", Host: "www.example.com", Port: 443, Status: 200, Title: "Acme", ContentLength: 5000}}
	details := []vhostDetail{
		{Target: "198.51.100.7", Base: "https://198.51.100.7:443", Host: "www.example.com", Status: 200, Length: 5010, Title: "Acme"},
		{Target: "198.51.100.7", Base: "https://198.51.100.7:443", Host: "shop.example.com", Status: 200, Length: 900, Title: "Shop"},
		{Target: "198.51.100.7", Base: "https://198.51.100.7:443", Host: "app.example.com", Status: 200, Length: 10},
		{Target: "198.51.100.7", Base: "https://198.51.100.7:8443", Host: "intranet.example.com", Status: 200, Length: 777, Title: "Intranet"},
		{Target: "198.51.100.7", Base: "https://198.51.100.7:443", Host: "old.example.com", Status: 403, Length: 120, Forbidden: true},
		{Target: "198.51.100.7", Base: "https://198.51.100.7:8443", Host: "intranet.example.com", Status: 200, Length: 777},
	}
	f := classifyVhostDetails(details, dnsRes, probes)
	if len(f.Origins) != 2 || !f.Confirmed["www.example.com 198.51.100.7"] || f.Confirmed["shop.example.com 198.51.100.7"] {
		t.Errorf("origins = %+v confirmed = %v", f.Origins, f.Confirmed)
	}
	if len(f.Vhosts) != 2 || len(f.Forbidden) != 1 || f.Forbidden[0].Host != "old.example.com" {
		t.Errorf("vhosts = %+v forbidden = %+v", f.Vhosts, f.Forbidden)
	}
	if got := vhostURL(details[3]); got != "https://intranet.example.com:8443" {
		t.Errorf("vhostURL = %q", got)
	}
	if got := vhostURL(details[0]); got != "https://www.example.com" {
		t.Errorf("vhostURL = %q", got)
	}
}
