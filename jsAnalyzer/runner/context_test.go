package runner

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// Every secret carries context (about 80 characters either side, on one
// line), the line number, the source and the verification state.
func TestSecretContextAndLine(t *testing.T) {
	before := strings.Repeat("b", 30) + " " + strings.Repeat("B", 90) + " = \""
	after := "\"; " + strings.Repeat("A", 90) + " " + strings.Repeat("a", 30)
	src := "var one = 1;\nvar two = 2;\n" + before + synthStripeTest + after + "\nvar four = 4;\n"

	matches, _ := FindSecrets(src)
	if len(matches) != 1 {
		t.Fatalf("got %d findings: %v", len(matches), values(matches))
	}
	m := matches[0]
	if m.PatternName != "Stripe Secret Key" || m.Value != synthStripeTest {
		t.Fatalf("unexpected finding %+v", m)
	}
	if m.Line != 3 {
		t.Errorf("line = %d, want 3", m.Line)
	}
	if m.Source != SourceLive || m.Verified != "" {
		t.Errorf("source = %q, verified = %q; want \"live\", \"\"", m.Source, m.Verified)
	}
	wantCtx := before[len(before)-contextRadius:] + synthStripeTest + after[:contextRadius]
	if m.Context != wantCtx {
		t.Errorf("context:\n got %q\nwant %q", m.Context, wantCtx)
	}
	if strings.ContainsAny(m.Context, "\n\r\t") {
		t.Errorf("context is not on one line: %q", m.Context)
	}
}

func TestSecretContextJoinsLines(t *testing.T) {
	src := "const cfg = {\n\tname: \"synthetic\",\n\tkey: \"" + synthGitHubToken + "\",\n\tretries: 3\n};\n"
	matches, _ := FindSecrets(src)
	if len(matches) != 1 {
		t.Fatalf("got %v", values(matches))
	}
	m := matches[0]
	want := `const cfg = { name: "synthetic", key: "` + synthGitHubToken + `", retries: 3 };`
	if m.Context != want {
		t.Errorf("context = %q, want %q", m.Context, want)
	}
	if m.Line != 3 {
		t.Errorf("line = %d, want 3", m.Line)
	}

	// Multi-byte text around the match must not be cut inside a rune.
	uni := strings.Repeat("é", 100) + " \"" + synthGitHubToken + "\" " + strings.Repeat("ü", 100)
	um, _ := FindSecrets(uni)
	if len(um) != 1 || !utf8.ValidString(um[0].Context) || strings.Contains(um[0].Context, "?") {
		t.Errorf("context around multi-byte text: %+v", um)
	}
}

// The line is the line in the BEAUTIFIED source.
func TestSecretLineRefersToBeautifiedSource(t *testing.T) {
	minified := `var a=1;function f(){return 2}var cfg={name:"synthetic",key:"` + synthGitHubToken + `",n:3};f();`
	res, err := AnalyzeJSContent(minified, AnalyzeOptions{Secrets: true})
	if err != nil || len(res.SecretMatches) != 1 {
		t.Fatalf("AnalyzeJSContent: %v, %v", err, secretValues(res))
	}
	pretty := BeatifyJS(minified, AnalyzeOptions{})
	want := 0
	for i, line := range strings.Split(pretty, "\n") {
		if strings.Contains(line, synthGitHubToken) {
			want = i + 1
		}
	}
	if want < 2 {
		t.Fatalf("the beautifier did not split the source (token on line %d):\n%s", want, pretty)
	}
	if got := res.SecretMatches[0].Line; got != want {
		t.Errorf("line = %d, want %d (line in the beautified source)", got, want)
	}
}

// The orchestrator reads these keys; they must stay.
func TestOutputShape(t *testing.T) {
	res := analyzeSample(t)
	res.URL = "https://app.example.test/main.js"
	res.Source = SourceLive
	data, err := EncodeResults([]ScanResult{res})
	if err != nil {
		t.Fatal(err)
	}
	var arr []map[string]json.RawMessage
	if err := json.Unmarshal(data, &arr); err != nil || len(arr) != 1 {
		t.Fatalf("output is not a JSON array of one object: %v\n%s", err, data)
	}
	for _, key := range []string{"url", "source", "subdomains", "cloud_buckets", "endpoints", "parameters", "npm_packages", "secret_matches"} {
		if key == "cloud_buckets" {
			continue // the sample has none; checked below
		}
		if _, ok := arr[0][key]; !ok {
			t.Errorf("result has no %q key", key)
		}
	}
	var matches []map[string]json.RawMessage
	if err := json.Unmarshal(arr[0]["secret_matches"], &matches); err != nil || len(matches) == 0 {
		t.Fatalf("secret_matches: %v", err)
	}
	for _, key := range []string{"pattern", "value", "context", "line", "source", "verified"} {
		if _, ok := matches[0][key]; !ok {
			t.Errorf("secret match has no %q key: %s", key, data)
		}
	}
	if string(matches[0]["verified"]) != `""` || string(matches[0]["source"]) != `"live"` {
		t.Errorf("verified = %s, source = %s", matches[0]["verified"], matches[0]["source"])
	}
	if strings.Contains(string(data), `\u`+`0026`) {
		t.Error("output escapes & as a unicode escape")
	}
	if !strings.Contains(string(data), `"/api/search?id=5&sort=asc"`) {
		t.Error("the & of a query string is not written as is")
	}

	bucket, _ := AnalyzeJSContent(`var b = "https://synthetic-bucket.s3.amazonaws.com/x";`, allOn)
	bd, _ := EncodeResults([]ScanResult{bucket})
	if !strings.Contains(string(bd), `"cloud_buckets"`) {
		t.Errorf("no cloud_buckets key: %s", bd)
	}
	if empty, _ := EncodeResults(nil); string(empty) != "[]" {
		t.Errorf("EncodeResults(nil) = %q, want []", empty)
	}

	// Secrets only: one entry per distinct secret.
	only := AnalyzeOptions{Secrets: true}
	gd, err := EncodeOutput([]ScanResult{res, res}, only)
	if err != nil {
		t.Fatal(err)
	}
	var groups []map[string]json.RawMessage
	if err := json.Unmarshal(gd, &groups); err != nil || len(groups) != len(res.SecretMatches) {
		t.Fatalf("grouped output: %v, %d groups for %d secrets", err, len(groups), len(res.SecretMatches))
	}
	for _, key := range []string{"pattern", "value", "urls", "context", "line", "source", "verified"} {
		if _, ok := groups[0][key]; !ok {
			t.Errorf("secret group has no %q key", key)
		}
	}
}
