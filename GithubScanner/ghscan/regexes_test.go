package main

import "testing"

// The signature file shipped next to the tool must load: a file that does
// not parse makes every scan fail before it starts.
func TestBundledRegexesLoad(t *testing.T) {
	patterns, err := LoadRegexes("regexes.yaml")
	if err != nil {
		t.Fatalf("LoadRegexes(regexes.yaml): %v", err)
	}
	if len(patterns) < 100 {
		t.Fatalf("only %d patterns loaded from regexes.yaml", len(patterns))
	}
}
