package main

import "testing"

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"api.example.com":           "api.example.com",
		"API.example.com:8081":      "api.example.com",
		"https://x.example.com/a":   "x.example.com",
		"  # comment":               "",
		"":                          "",
		"[2001:db8::1]:443":         "2001:db8::1",
		"10.0.0.1":                  "10.0.0.1",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTop100PortsIsUniqueAndValid(t *testing.T) {
	if len(Top100Ports) != 100 {
		t.Fatalf("len(Top100Ports) = %d, want 100", len(Top100Ports))
	}
	seen := map[int]bool{}
	for _, p := range Top100Ports {
		if p < 1 || p > 65535 || seen[p] {
			t.Fatalf("invalid or duplicate port %d", p)
		}
		seen[p] = true
	}
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts("443, 80,8000-8002,80")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{80, 443, 8000, 8001, 8002}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	for _, bad := range []string{"", "0", "70000", "10-5", "abc"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("parsePorts(%q) succeeded, want error", bad)
		}
	}
}
