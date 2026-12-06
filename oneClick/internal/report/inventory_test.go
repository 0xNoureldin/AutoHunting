package report

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestWriteInventoryRoundTrip(t *testing.T) {
	hosts := []Host{
		{
			Host:   "admin.example.com",
			IPs:    []string{"203.0.113.10"},
			CNAMEs: []string{"edge.example.net"},
			CDN:    "cloudflare",
			Ports:  []int{80, 443},
			Services: []Service{{
				URL: "https://admin.example.com/?a=1&b=<2>", Status: 200, Title: "Admin", Server: "nginx",
				Tech: []string{"nginx", "PHP"}, ContentLength: 5120, Location: "/login",
				FaviconHash: "-123456", BodyHash: "abcdef", TLSNames: []string{"*.example.com"},
				Screenshot: "screenshots/admin.example.com_443_https.png",
			}},
			Tags: []string{"admin"},
			URLs: 12,
		},
		{Host: "bare.example.com"},
		{Host: "line\nbreak.example.com", Tags: []string{"unresolved"}},
	}
	dir := filepath.Join(t.TempDir(), "run")
	jsonPath, jsonlPath := filepath.Join(dir, "inventory.json"), filepath.Join(dir, "inventory.jsonl")
	if err := WriteInventory(jsonPath, jsonlPath, hosts); err != nil {
		t.Fatalf("WriteInventory: %v", err)
	}

	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON []Host
	if err := json.Unmarshal(raw, &fromJSON); err != nil {
		t.Fatalf("inventory.json is not a JSON array of hosts: %v", err)
	}
	if !reflect.DeepEqual(fromJSON, hosts) {
		t.Errorf("inventory.json round trip:\n got %+v\nwant %+v", fromJSON, hosts)
	}
	// Readable by grep: URLs are not \u-escaped.
	if !strings.Contains(string(raw), `"url": "https://admin.example.com/?a=1&b=<2>"`) {
		t.Errorf("inventory.json escapes URLs:\n%s", raw)
	}
	// Field names are the contract.
	for _, key := range []string{`"host"`, `"ips"`, `"cnames"`, `"cdn"`, `"ports"`, `"services"`, `"tags"`, `"urls"`, `"url"`, `"status"`, `"title"`, `"server"`, `"tech"`, `"content_length"`, `"location"`, `"favicon_hash"`, `"body_hash"`, `"tls_names"`, `"screenshot"`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("inventory.json lacks the %s field", key)
		}
	}

	f, err := os.Open(jsonlPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var fromJSONL []Host
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var h Host
		if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
			t.Fatalf("inventory.jsonl line %d is not one JSON object: %v\n%s", len(fromJSONL)+1, err, sc.Text())
		}
		fromJSONL = append(fromJSONL, h)
	}
	if !reflect.DeepEqual(fromJSONL, hosts) {
		t.Errorf("inventory.jsonl round trip:\n got %+v\nwant %+v", fromJSONL, hosts)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("%d files written, want 2 (no temporary file left)", len(entries))
	}
}

func TestWriteInventoryEmpty(t *testing.T) {
	dir := t.TempDir()
	jsonPath, jsonlPath := filepath.Join(dir, "inventory.json"), filepath.Join(dir, "inventory.jsonl")
	if err := WriteInventory(jsonPath, jsonlPath, nil); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(jsonPath); strings.TrimSpace(string(raw)) != "[]" {
		t.Errorf("inventory.json for no hosts = %q, want []", raw)
	}
	if raw, err := os.ReadFile(jsonlPath); err != nil || len(raw) != 0 {
		t.Errorf("inventory.jsonl for no hosts = %q, %v; want an empty file", raw, err)
	}

	// An empty path skips that output.
	only := filepath.Join(dir, "only.jsonl")
	if err := WriteInventory("", only, []Host{{Host: "a.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(only); string(raw) != `{"host":"a.example.com","urls":0}`+"\n" {
		t.Errorf("only.jsonl = %q", raw)
	}

	// Overwrites a previous inventory.
	if err := WriteInventory(jsonPath, "", []Host{{Host: "b.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(jsonPath); !strings.Contains(string(raw), "b.example.com") {
		t.Errorf("inventory.json was not replaced: %q", raw)
	}
	if err := WriteInventory(filepath.Join(only, "x.json"), "", nil); err == nil {
		t.Error("WriteInventory under a regular file: want an error")
	}
}
