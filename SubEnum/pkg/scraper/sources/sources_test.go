package sources

import "testing"

func TestEveryKeyedSourceHasAConstructor(t *testing.T) {
	for _, s := range AllSources {
		if s.RequiresAPIKey() {
			if _, ok := constructors[s.Name()]; !ok {
				t.Errorf("keyed source %q has no constructor: configured keys would be ignored", s.Name())
			}
		}
	}
}

func TestResolveSources(t *testing.T) {
	active, skipped := ResolveSources(map[string][]string{
		"shodan":      {"real-key-123"},
		"virustotal":  {"YOUR_KEY"},          // template placeholder
		"censys":      {"API_ID:API_SECRET"}, // template placeholder
		"certspotter": {"abc"},               // keyless source, key still used
	})
	names := map[string]bool{}
	for _, s := range active {
		names[s.Name()] = true
	}
	if !names["shodan"] || !names["certspotter"] || !names["crtsh"] {
		t.Errorf("missing expected active sources: %v", names)
	}
	skippedNames := map[string]bool{}
	for _, s := range skipped {
		skippedNames[s.Name] = true
	}
	if !skippedNames["virustotal"] || !skippedNames["censys"] || skippedNames["shodan"] {
		t.Errorf("skipped = %v", skippedNames)
	}
}
