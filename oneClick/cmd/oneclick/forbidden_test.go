package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestSplitGenericForbiddenSeparatesMajoritySignature(t *testing.T) {
	var hits []forbiddenHit
	for i := 0; i < 20; i++ {
		hits = append(hits, forbiddenHit{host: fmt.Sprintf("waf%d.example.com", i), length: 1500 + int64(i%3)})
	}
	hits = append(hits, forbiddenHit{host: "admin.example.com", length: 312}, forbiddenHit{host: "vpn.example.com", length: 9000})
	distinct, generic := splitGenericForbidden(hits)
	if strings.Join(distinct, ",") != "admin.example.com,vpn.example.com" {
		t.Errorf("distinct = %v", distinct)
	}
	if len(generic) != 20 {
		t.Errorf("generic = %d, want the 20 identical block pages kept (not dropped)", len(generic))
	}
}

func TestSplitGenericForbiddenReportsAllBelowSampleFloor(t *testing.T) {
	hits := []forbiddenHit{{"a.example.com", 100}, {"b.example.com", 100}, {"c.example.com", 100}, {"d.example.com", 100}}
	distinct, generic := splitGenericForbidden(hits)
	if len(distinct) != 4 || len(generic) != 0 {
		t.Errorf("distinct=%v generic=%v", distinct, generic)
	}
}

func TestSplitGenericForbiddenNoClearMajority(t *testing.T) {
	var hits []forbiddenHit
	for i := 0; i < 9; i++ {
		hits = append(hits, forbiddenHit{host: fmt.Sprintf("h%d.example.com", i), length: int64(i%3) * 1000})
	}
	if got := filterGenericForbidden(hits); len(got) != 9 {
		t.Errorf("got %d, want all 9 (no bucket holds half of the hits)", len(got))
	}
}

func TestForbiddenFromProbe(t *testing.T) {
	res := []probeResult{
		{URL: "https://a.example.com", Status: 403, ContentLength: 120},
		{URL: "https://b.example.com", Status: 200, ContentLength: 120},
		{URL: "http://c.example.com:8080", Status: 403, ContentLength: 4000},
	}
	distinct, generic := forbiddenFromProbe(res)
	if strings.Join(distinct, ",") != "http://c.example.com:8080,https://a.example.com" || len(generic) != 0 {
		t.Errorf("distinct=%v generic=%v", distinct, generic)
	}
}
