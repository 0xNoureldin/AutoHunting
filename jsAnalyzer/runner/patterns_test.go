package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func findOne(t *testing.T, ps *PatternSet, content, value string) *SecretMatch {
	t.Helper()
	for _, m := range ps.find(content, SourceLive, "") {
		if m.Value == value {
			return m
		}
	}
	return nil
}

// The embedded copy of the toolkit's signature list must parse and load.
func TestEmbeddedPatternsLoad(t *testing.T) {
	ps, err := NewPatternSet("")
	if err != nil {
		t.Fatalf("NewPatternSet: %v", err)
	}
	e := ps.Embedded
	const signatures = 224 // entries in patterns/regexes.yaml
	if got := e.Loaded + e.Duplicates + e.Public + e.Empty + e.Incompatible; got != signatures {
		t.Errorf("embedded file accounted for %d signatures, want %d (%+v)", got, signatures, e)
	}
	if e.Loaded < 200 {
		t.Errorf("only %d embedded signatures loaded: %+v", e.Loaded, e)
	}
	if e.Incompatible != 0 {
		t.Errorf("embedded signatures not RE2-compatible: %v", e.IncompatibleNames)
	}
	if e.Public != 2 {
		t.Errorf("public-by-design signatures skipped = %d, want 2 (Stripe publishable keys)", e.Public)
	}
	if ps.Builtin != len(builtinSecretPatterns) {
		t.Errorf("built-in patterns loaded = %d, want %d (duplicate built-in name?)", ps.Builtin, len(builtinSecretPatterns))
	}
	if len(ps.Patterns()) != ps.Builtin+e.Loaded {
		t.Errorf("pattern count %d != %d built-in + %d embedded", len(ps.Patterns()), ps.Builtin, e.Loaded)
	}

	// De-duplicated by name, case-insensitively.
	seen := map[string]bool{}
	for _, p := range ps.Patterns() {
		k := strings.ToLower(p.Name)
		if seen[k] {
			t.Errorf("pattern name %q loaded twice", p.Name)
		}
		seen[k] = true
	}
	for _, name := range []string{"aws appsync graphql key", "github_token", "generic token", "twitter client id"} {
		if !seen[name] {
			t.Errorf("embedded signature %q was not loaded", name)
		}
	}
	for _, name := range []string{"stripe public live key", "stripe public test key"} {
		if seen[name] {
			t.Errorf("public-by-design signature %q was loaded", name)
		}
	}
	if !strings.Contains(ps.Summary(), "0 not RE2-compatible") {
		t.Errorf("summary = %q", ps.Summary())
	}
}

const extraPatternsYAML = `# synthetic extra signatures
signatures:
  - pattern:
      sensitive: true
      name: Synth Lookahead
      value: 'synth_(?=secret)[a-z]+'
  - pattern:
      sensitive: true
      name: Synth Backreference
      value: '(["''])synth\1'
  - pattern:
      sensitive: true
      name: Synth Lookbehind
      value: '(?<!x)synthkey_[0-9a-f]{16}'
  - pattern:
      sensitive: true
      name: Synth Custom Token
      value: 'synthtok_[0-9a-f]{24}'
  - pattern:
      sensitive: true
      name: aws access key id
      value: 'AKIA[0-9A-Z]{16}'
  - pattern:
      sensitive: true
      name: synth_setting
      value: synth[_-]?setting(=| =|:| :)
  - pattern:
      sensitive: true
      name: Synth Generic Blob
      value: 'blob_[A-Za-z0-9]{16}'
  - pattern:
      sensitive: true
      name: ''
      value: 'nameless'
`

// RE2 has no look-around and no backreferences: such signatures are
// skipped and counted, the rest of the file still loads.
func TestExtraPatternsFileSkipsRE2Incompatible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "extra.yaml")
	if err := os.WriteFile(path, []byte(extraPatternsYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	ps, err := NewPatternSet(path)
	if err != nil {
		t.Fatalf("NewPatternSet: %v", err)
	}
	x := ps.Extra
	if x.Loaded != 3 || x.Incompatible != 3 || x.Duplicates != 1 || x.Empty != 1 {
		t.Errorf("extra file stats = %+v, want 3 loaded, 3 incompatible, 1 duplicate, 1 empty", x)
	}
	wantSkipped := "Synth Lookahead,Synth Backreference,Synth Lookbehind"
	if got := strings.Join(x.IncompatibleNames, ","); got != wantSkipped {
		t.Errorf("incompatible = %q, want %q", got, wantSkipped)
	}
	sum := ps.Summary()
	if !strings.Contains(sum, "3 not RE2-compatible") || !strings.Contains(sum, "3 from -patterns") || strings.Contains(sum, "\n") {
		t.Errorf("summary is not the expected single line: %q", sum)
	}
	base, _ := NewPatternSet("")
	if len(ps.Patterns()) != len(base.Patterns())+3 {
		t.Errorf("extra file added %d patterns, want 3", len(ps.Patterns())-len(base.Patterns()))
	}

	// The custom pattern works.
	tok := "synthtok_" + "0123456789abcdef01234567"
	if m := findOne(t, ps, `var t = "`+tok+`";`, tok); m == nil || m.PatternName != "Synth Custom Token" {
		t.Errorf("custom pattern did not report %q: %+v", tok, m)
	}
	// A keyword signature reports the assigned literal, filtered as generic.
	val := "h7Gt3Kq9ZxLm2Vb8"
	if m := findOne(t, ps, `cfg = { synthSetting: "`+val+`" }`, val); m == nil || m.PatternName != "synth_setting" {
		t.Errorf("keyword signature did not report %q: %+v", val, m)
	}
	for _, src := range []string{
		`synth_setting = "your_value_here"`, `synth_setting: undefined,`, `synth_setting = someVariableName;`,
		`synth_setting == "h7Gt3Kq9ZxLm2Vb8"`,
	} {
		if got := ps.find(src, SourceLive, ""); len(got) != 0 {
			t.Errorf("%s: reported %+v, want nothing", src, got[0])
		}
	}
	// "Generic" in the name: the value must pass the entropy filter.
	good, weak := "blob_"+"h7Gt3Kq9ZxLm2Vb8", "blob_"+"abcabcabcabcabca"
	if m := findOne(t, ps, `x = "`+good+`"`, good); m == nil {
		t.Errorf("generic-named pattern did not report %q", good)
	}
	if m := findOne(t, ps, `x = "`+weak+`"`, weak); m != nil {
		t.Errorf("generic-named pattern reported low-entropy %q", weak)
	}

	if _, err := NewPatternSet(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("NewPatternSet with a missing file succeeded")
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(bad, []byte("signatures: [unclosed"), 0o644)
	if _, err := NewPatternSet(bad); err == nil {
		t.Error("NewPatternSet with invalid YAML succeeded")
	}
	if _, err := NewScanner(AnalyzeOptions{PatternsFile: bad}, 1); err == nil {
		t.Error("NewScanner with an unusable patterns file succeeded")
	}
}

const (
	hex32a = "0123456789abcdef" + "0123456789abcdef"
	hex32b = "fedcba9876543210" + "fedcba9876543210"
)

// Token formats that were in neither list.
func TestNewBuiltinTokenFormats(t *testing.T) {
	cases := []struct{ pattern, token string }{
		{"OpenAI API Key", "sk-proj-" + "SyntheticProjectKey0123456789abcdefSYNTH"},
		{"OpenAI API Key", "sk-" + "Synth0123456789abcde" + "T3Blbk" + "FJ" + "fghij0123456789Synth"},
		{"Anthropic API Key", "sk-ant-" + "api03-" + "SyntheticAnthropicKey0123456789abcdefghij"},
		{"Slack App-Level Token", "xapp-" + "1-A0SYNTH001-1234567890123-" + hex32a + hex32b},
		{"Slack Config Token", "xoxe.xoxp-" + "1-" + "SyntheticConfigToken0123456789"},
		{"Slack Config Token", "xoxe-" + "1-" + "SyntheticRefreshToken012345"},
		{"Slack Token", "xoxp-" + "123456789012-123456789012-123456789012-" + hex32a},
		{"Twilio API Key SID", "SK" + hex32a},
		{"Twilio Account SID", "AC" + hex32b},
		{"Telegram Bot Token", "123456789" + ":AA" + "SyntheticTelegramBotToken_0123456"},
		{"Shopify Access Token", "shpat_" + hex32a},
		{"Shopify Access Token", "shpss_" + hex32b},
		{"Shopify Access Token", "shpca_" + hex32a},
		{"Shopify Access Token", "shppa_" + hex32b},
		{"Mapbox Secret Token", "sk." + "eyJ1IjoiU3ludGhldGljVXNlciIsImEiOiJzeW50aGV0aWMifQ" + "." + "SyntheticSignature0123"},
		{"Hugging Face Token", "hf_" + "SyntheticHuggingFaceToken012345678"},
		{"Postman API Key", "PMAK-" + "0123456789abcdef01234567" + "-" + hex32a + "01"},
		{"New Relic User API Key", "NRAK-" + "SYNTHETICNEWRELICKEY0123456"},
		{"Sentry DSN", "https://" + hex32a + "@o123456.ingest.sentry.io/7654321"},
		{"Sentry DSN", "https://" + hex32a + ":" + hex32b + "@sentry.internal.example/42"},
		{"Google OAuth Client Secret", "GOCSPX-" + "SyntheticGoogleSecret0123456"},
		{"Atlassian API Token", "ATATT3x" + "FfGF0" + "SyntheticAtlassianToken0123456789abcdefghijklmnopqrstuv" + "=0A1B2C3D"},
		{"PyPI Upload Token", "pypi-AgEIc" + "HlwaS5vcmc" + "SyntheticPyPIToken0123456789abcdefghijklmnopqrstuvwxyz"},
		{"Docker Hub Personal Access Token", "dckr_pat_" + "SyntheticDockerToken0123456"},
		{"Grafana Service Account Token", "glsa_" + "SyntheticGrafanaToken0123456789a" + "_0a1b2c3d"},
		{"Grafana Cloud Token", "glc_" + "eyJvIjoiMTIzNDU2IiwibiI6InN5bnRoZXRpYyIsImsiOiJzeW50aGV0aWMifQ=="},
		{"Mailchimp API Key", hex32a + "-us12"},
		{"Brevo (Sendinblue) API Key", "xkeysib-" + hex32a + hex32b + "-" + "Synth0123456789a"},
		{"Firebase Database URL", "https://synthetic-project-default-rtdb" + ".firebaseio.com"},
		{"Firebase Database URL", "https://synthetic-project-default-rtdb" + ".europe-west1.firebasedatabase.app"},
	}
	for _, c := range cases {
		matches, _ := FindSecrets(`var cfg = { v: "` + c.token + `" };`)
		var got *SecretMatch
		for _, m := range matches {
			if m.Value == c.token {
				got = m
			}
		}
		switch {
		case got == nil:
			t.Errorf("%s: %q not reported (got %+v)", c.pattern, c.token, values(matches))
		case got.PatternName != c.pattern:
			t.Errorf("%q reported as %q, want %q", c.token, got.PatternName, c.pattern)
		}
		if len(matches) > 1 {
			t.Errorf("%s: %d findings for one token: %v", c.pattern, len(matches), values(matches))
		}
	}
}

func values(ms []*SecretMatch) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.PatternName+"="+m.Value)
	}
	return out
}

// The Discord pattern (three dot-separated base64url runs) matched property
// chains all over minified code. It now needs token boundaries and a first
// part that decodes to a numeric id.
func TestDiscordRequiresTokenBoundaries(t *testing.T) {
	// base64("123456789012345678") + "." + 6 + "." + 38: synthetic.
	token := "MTIzNDU2Nzg5MDEyMzQ1Njc4" + "." + "GsYnTh" + "." + "SyntheticDiscordHmacPart_0123456789abc"
	matches, _ := FindSecrets(`client.login("` + token + `");`)
	if len(matches) != 1 || matches[0].PatternName != "Discord Bot Token" || matches[0].Value != token {
		t.Fatalf("Discord token not reported: %v", values(matches))
	}
	noise := []string{
		// minified property chains with the same shape
		`var x=MyComponentWithLongName12.render.somethingVeryLongPropertyName12345;`,
		`Object.definePropertiesHelper.assign.callWithAVeryLongArgumentName1234(a);`,
		`return NavigationControllerImpl.prefix.resolveAbsolutePathFromSegments00(e)`,
		// the token glued into a longer run of token characters
		`var blob="AAAA_` + token + `";`,
		`var blob="` + token + `_BBBBBBBBBBBBBBBBBBBBBB";`,
	}
	for _, src := range noise {
		for _, m := range mustFind(src) {
			if m.PatternName == "Discord Bot Token" {
				t.Errorf("Discord Bot Token reported in %q: %q", src, m.Value)
			}
		}
	}
}

func mustFind(src string) []*SecretMatch {
	m, _ := FindSecrets(src)
	return m
}

// Generic patterns (built-in, and the "Generic ..." and keyword signatures
// of the embedded list) are noisy: placeholder and entropy filters apply.
func TestGenericPatternsStillFiltered(t *testing.T) {
	quiet := []string{
		`var token = "your_token_here";`,
		`const password = "passwordRequired";`,
		`secret: "changeme-changeme"`,
		`key: "navigationMenuItem"`,
		`api_key: "<YOUR_API_KEY>"`,
		`token: accessToken, key: i, secret: e.secret`,
		`password: "Enter your password"`,
		`github_token: process.env.GITHUB_TOKEN`,
		`aws_secret_access_key = ""`,
		`s3_key: "uploads/2024/avatars/default.png"`,
		`apiKey: "https://example.test/keys/current"`,
		`if (token === "h7Gt3Kq9ZxLm2Vb8Nc5Df1") {}`,
	}
	for _, src := range quiet {
		if got := mustFind(src); len(got) != 0 {
			t.Errorf("%s: reported %v, want nothing", src, values(got))
		}
	}

	val := "gHs7Kq2LmZ9xTr4Vb8Nc"
	loud := map[string]string{
		`github_token: "` + val + `"`:                  "github_token",   // keyword signature of the embedded list
		`GITHUB_TOKEN="` + val + `"`:                   "github_token",   // any case
		`{"herokuApiKey": "` + val + `"}`:              "heroku_api_key", // quoted key, camelCase
		`const config = { apiKey: "` + val + `" };`:    "Generic API Key/Secret",
		`DOCKER_PASSWORD=` + val + `Qw3Er5Ty7Ui9` + "": "docker_password", // bare value, env style
	}
	for src, pattern := range loud {
		got := mustFind(src)
		if len(got) != 1 || got[0].PatternName != pattern {
			t.Errorf("%s: got %v, want one %q finding", src, values(got), pattern)
		}
	}
}

// Patterns are only run over the text around their required literals. The
// findings must be exactly those of running every pattern over the whole
// text.
func TestWindowedScanEqualsWholeTextScan(t *testing.T) {
	ps := defaultPatternSet()
	ref := &PatternSet{patterns: append([]SecretPattern{}, ps.patterns...)}
	windowed := 0
	for i := range ref.patterns {
		if ref.patterns[i].window > 0 && len(ref.patterns[i].hints) > 0 {
			windowed++
		}
		ref.patterns[i].window = 0 // whole text
	}
	if windowed < len(ps.patterns)/2 {
		t.Errorf("only %d of %d patterns are windowed", windowed, len(ps.patterns))
	}

	filler := strings.Repeat("function f(a,b){return a.items.map(function(x){return x.id+b})}\n", 400)
	var b strings.Builder
	b.WriteString(sampleJS)
	for i, v := range []string{synthSlackHook, synthGitHubToken, synthCredURL + "/x.git", synthStripeTest, vSendGrid, vTelegram, vHF, vNpm, vDO} {
		b.WriteString(filler)
		fmt.Fprintf(&b, "var v%d = \"%s\";\ncfg.client_secret = \"%s%d\"; aws_secret_access_key: \"%s\",\n", i, v, synthGeneric, i, "PtYgjmUhBel31iEl2hpChYgC"+"frL1spNxnyVmihA/")
	}
	b.WriteString(filler)
	b.WriteString(`var last = "` + vGitLab + `"`) // a match at the very end
	text := vGitHub + " " + b.String()            // and one at the very start

	key := func(ms []*SecretMatch) string {
		var sb strings.Builder
		for _, m := range ms {
			fmt.Fprintf(&sb, "%s|%s|%d|%s\n", m.PatternName, m.Value, m.Line, m.Context)
		}
		return sb.String()
	}
	got, want := ps.find(text, SourceLive, ""), ref.find(text, SourceLive, "")
	if len(want) < 12 {
		t.Fatalf("the whole-text scan found only %d secrets", len(want))
	}
	if key(got) != key(want) {
		t.Errorf("windowed scan:\n%s\nwhole-text scan:\n%s", key(got), key(want))
	}
}

func TestMaxMatchBytes(t *testing.T) {
	cases := map[string]int{
		`abc`:                 3 + 2,
		`AKIA[0-9A-Z]{16}`:    20 + 2,
		`a|bcd|ef?`:           3 + 2,
		`(?:x{2,5}y)?\bz$`:    7 + 2,
		`glpat-[0-9a-z]{20,}`: defaultScanWindow,
		`secret.*`:            defaultScanWindow,
		`a+`:                  defaultScanWindow,
		`[^"]{3,64}@`:         64*4 + 1 + 2,
		`.{20000}`:            0, // longer than any window: whole text
		`(?i)key`:             9 + 2,
		`\b(?:)\b`:            2,
		`(unclosed`:           0,
	}
	for expr, want := range cases {
		if got := scanWindow(expr); got != want {
			t.Errorf("scanWindow(%q) = %d, want %d", expr, got, want)
		}
	}
	if got := asciiLower("AbC-É-xyz"); got != "abc-É-xyz" || len(got) != len("AbC-É-xyz") {
		t.Errorf("asciiLower = %q", got)
	}
}
