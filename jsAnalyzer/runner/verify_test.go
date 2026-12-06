package runner

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Synthetic tokens, one per supported provider (assembled from fragments;
// none is or was a credential). The "Dead" ones are answered as unknown.
var (
	vGitHub     = "ghp_" + "SynthVerify0GitHubToken0aaaaBBBB1111"
	vGitHubDead = "ghp_" + "SynthVerify0GitHubDead00ccccDDDD2222"
	vGitLab     = "glpat-" + "SynthVerifyGitLab0123"
	vSlack      = "xoxb-" + "1234567890-1234567890-" + "SynthVerifySlackToken012"
	vSlackDead  = "xoxb-" + "1234567890-1234567890-" + "SynthVerifySlackDead0123"
	vStripe     = "sk_live_" + "SynthVerifyStripeKey00001"
	vStripeRK   = "rk_live_" + "SynthVerifyStripeRestr001"
	vSendGrid   = "SG." + "SynthVerifySendGrid001" + "." + "SynthVerifySendGridSecondPart0123456789abcd"
	vDO         = "dop_v1_" + strings.Repeat("0a1b2c3d", 8)
	vNpm        = "npm_" + "SynthVerifyNpmToken0123456789abcdefg"
	vTelegram   = "123456789" + ":AA" + "SynthVerifyTelegramBotToken012345"
	vHF         = "hf_" + "SynthVerifyHuggingFaceToken0123456"
	vBroken     = "glpat-" + "SynthVerifyServerErr01"
)

type verifyCall struct{ method, path, token string }

// fakeProviders plays every vendor's identity endpoint on one server.
type fakeProviders struct {
	mu    sync.Mutex
	calls []verifyCall
	valid map[string]bool
}

func newFakeProviders() *fakeProviders {
	f := &fakeProviders{valid: map[string]bool{}}
	for _, v := range []string{vGitHub, vGitLab, vSlack, vStripe, vSendGrid, vDO, vNpm, vTelegram, vHF} {
		f.valid[v] = true
	}
	return f
}

func (f *fakeProviders) callsFor(token string) []verifyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []verifyCall
	for _, c := range f.calls {
		if c.token == token {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeProviders) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeProviders) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var token string
	switch {
	case r.URL.Path == "/user":
		token = strings.TrimPrefix(r.Header.Get("Authorization"), "token ")
	case r.URL.Path == "/api/v4/user":
		token = r.Header.Get("PRIVATE-TOKEN")
	case r.URL.Path == "/v1/account":
		token, _, _ = r.BasicAuth()
	case strings.HasPrefix(r.URL.Path, "/bot") && strings.HasSuffix(r.URL.Path, "/getMe"):
		token = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/bot"), "/getMe")
	case r.URL.Path == "/api/auth.test", r.URL.Path == "/v3/scopes", r.URL.Path == "/v2/account",
		r.URL.Path == "/-/whoami", r.URL.Path == "/api/whoami-v2":
		token = bearer
	default:
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, verifyCall{r.Method, r.URL.Path, token})
	ok := f.valid[token]
	f.mu.Unlock()

	// Only identity lookups are acceptable: GET, or Slack's auth.test
	// (a POST without a body).
	if r.Method != http.MethodGet && !(r.Method == http.MethodPost && r.URL.Path == "/api/auth.test") || len(body) != 0 {
		w.WriteHeader(http.StatusTeapot)
		return
	}
	switch {
	case token == vBroken:
		w.WriteHeader(http.StatusInternalServerError)
	case r.URL.Path == "/api/auth.test": // Slack always answers 200
		if ok {
			_, _ = w.Write([]byte(`{"ok":true,"user":"synth"}`))
		} else {
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
		}
	case token == vStripeRK: // a restricted key: authenticated, not permitted
		w.WriteHeader(http.StatusForbidden)
	case ok:
		_, _ = w.Write([]byte(`{"login":"synth"}`))
	default:
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func allVerifyBases(base string) map[string]string {
	m := map[string]string{}
	for _, p := range verifyProviders {
		m[p.ID] = base
	}
	return m
}

func verifyBundle() string {
	var b strings.Builder
	for i, v := range []string{vGitHub, vGitHubDead, vGitLab, vSlack, vSlackDead, vStripe, vSendGrid, vDO, vNpm, vTelegram, vHF, vBroken} {
		b.WriteString("var t")
		b.WriteString(string(rune('a' + i)))
		b.WriteString(` = "` + v + "\";\n")
	}
	b.WriteString(`var hook = "` + synthSlackHook + "\";\n") // not a verifiable type
	return b.String()
}

func TestVerifyTokens(t *testing.T) {
	if len(verifyProviders) != 9 {
		t.Fatalf("%d providers, want 9", len(verifyProviders))
	}
	fake := newFakeProviders()
	api := httptest.NewServer(fake)
	defer api.Close()
	js := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveJS(w, verifyBundle()) }))
	defer js.Close()

	opts := scanOpts()
	opts.Verify = true
	opts.VerifyBaseURLs = allVerifyBases(api.URL + "/") // a trailing slash is tolerated
	s, err := NewScanner(opts, 2)
	if err != nil {
		t.Fatal(err)
	}
	// The same tokens in two files: still one call per distinct value.
	results, err := s.Scan(context.Background(), []string{js.URL + "/a.js", js.URL + "/b.mjs"}, 2)
	if err != nil || len(results) != 2 {
		t.Fatalf("scan: %v, %d results", err, len(results))
	}

	want := map[string]string{
		vGitHub: VerifiedValid, vGitLab: VerifiedValid, vSlack: VerifiedValid, vStripe: VerifiedValid,
		vSendGrid: VerifiedValid, vDO: VerifiedValid, vNpm: VerifiedValid, vTelegram: VerifiedValid, vHF: VerifiedValid,
		vGitHubDead: VerifiedInvalid, vSlackDead: VerifiedInvalid,
		vBroken:        VerifiedError,
		synthSlackHook: "", // webhooks cannot be checked without posting
	}
	for _, res := range results {
		for value, verdict := range want {
			m := secretByValue(res, value)
			if m == nil {
				t.Errorf("%s: %q not found: %v", res.URL, value, secretValues(res))
				continue
			}
			if m.Verified != verdict {
				t.Errorf("%s: %s %q verified=%q, want %q", res.URL, m.PatternName, value, m.Verified, verdict)
			}
		}
	}

	wantCall := map[string]verifyCall{
		vGitHub:   {"GET", "/user", vGitHub},
		vGitLab:   {"GET", "/api/v4/user", vGitLab},
		vSlack:    {"POST", "/api/auth.test", vSlack},
		vStripe:   {"GET", "/v1/account", vStripe},
		vSendGrid: {"GET", "/v3/scopes", vSendGrid},
		vDO:       {"GET", "/v2/account", vDO},
		vNpm:      {"GET", "/-/whoami", vNpm},
		vTelegram: {"GET", "/bot" + vTelegram + "/getMe", vTelegram},
		vHF:       {"GET", "/api/whoami-v2", vHF},
	}
	for value, wc := range wantCall {
		calls := fake.callsFor(value)
		if len(calls) != 1 || calls[0] != wc {
			t.Errorf("calls for %q: %v, want exactly %v", value, calls, wc)
		}
	}
	if got := fake.total(); got != 12 {
		t.Errorf("%d verification calls, want 12 (one per distinct verifiable value)", got)
	}

	// The verdict is in the JSON output.
	data, err := EncodeResults(results)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"verified": "valid"`) || !strings.Contains(string(data), `"verified": "invalid"`) ||
		!strings.Contains(string(data), `"verified": "error"`) || !strings.Contains(string(data), `"verified": ""`) {
		t.Errorf("verified field missing from the output")
	}

	// A restricted Stripe key that authenticates but may not read the
	// account (403) is a live key.
	if got := s.verifier.verify(context.Background(), vStripeRK); got != VerifiedValid {
		t.Errorf("restricted Stripe key: %q, want valid", got)
	}
	// Values of no supported type are not sent anywhere.
	before := fake.total()
	for _, v := range []string{synthSlackHook, synthCredURL, synthGeneric, "pk_live_" + "SynthPublishableKey000001", ""} {
		if got := s.verifier.verify(context.Background(), v); got != "" {
			t.Errorf("verify(%q) = %q, want \"\"", v, got)
		}
	}
	if fake.total() != before {
		t.Error("a value of an unsupported type was sent to a provider")
	}
}

// Without -verify nothing is asked and "verified" stays empty.
func TestVerifyIsOptIn(t *testing.T) {
	fake := newFakeProviders()
	api := httptest.NewServer(fake)
	defer api.Close()
	js := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveJS(w, verifyBundle()) }))
	defer js.Close()

	opts := scanOpts()
	opts.VerifyBaseURLs = allVerifyBases(api.URL)
	s, _ := NewScanner(opts, 1)
	res, err := s.ScanURL(context.Background(), js.URL+"/a.js")
	if err != nil || len(res.SecretMatches) == 0 {
		t.Fatalf("scan: %v, %d secrets", err, len(res.SecretMatches))
	}
	for _, m := range res.SecretMatches {
		if m.Verified != "" {
			t.Errorf("%q verified=%q without -verify", m.Value, m.Verified)
		}
	}
	if fake.total() != 0 {
		t.Errorf("%d verification calls without -verify", fake.total())
	}
}

// Verification keeps certificate checks on: a provider endpoint with an
// untrusted certificate never sees the token.
func TestVerifyChecksCertificates(t *testing.T) {
	fake := newFakeProviders()
	api := httptest.NewUnstartedServer(fake)
	api.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshakes
	api.StartTLS()                                   // self-signed
	defer api.Close()

	opts := scanOpts()
	opts.Verify = true
	opts.VerifyBaseURLs = allVerifyBases(api.URL)
	v := newVerifier(opts)
	for _, tok := range []string{vGitHub, vTelegram, vSlack} {
		if got := v.verify(context.Background(), tok); got != VerifiedError {
			t.Errorf("verify over an untrusted certificate = %q, want error", got)
		}
	}
	if fake.total() != 0 {
		t.Errorf("%d request(s) reached a server with an untrusted certificate", fake.total())
	}
}

// A redirect is not followed: it would carry the token elsewhere.
func TestVerifyDoesNotFollowRedirects(t *testing.T) {
	var elsewhere requestLog
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.add(r) }))
	defer other.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer api.Close()

	opts := scanOpts()
	opts.Verify = true
	opts.VerifyBaseURLs = allVerifyBases(api.URL)
	v := newVerifier(opts)
	for _, tok := range []string{vTelegram, vGitLab, vHF} {
		if got := v.verify(context.Background(), tok); got != VerifiedError {
			t.Errorf("verify answered by a redirect = %q, want error", got)
		}
	}
	if elsewhere.count() != 0 {
		t.Errorf("the redirect was followed: %v", elsewhere.uris)
	}
}

// Errors from a verification never contain the token -- not even for
// Telegram, whose token is part of the request URL.
func TestVerifyErrorsDoNotLeakTheToken(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	base := dead.URL
	dead.Close() // connection refused from here on

	opts := scanOpts()
	opts.Verify = true
	opts.VerifyBaseURLs = allVerifyBases(base)
	v := newVerifier(opts)
	for _, tok := range []string{vTelegram, vGitHub, vStripe} {
		p := providerFor(tok)
		if p == nil {
			t.Fatalf("no provider for %q", tok)
		}
		status, err := v.check(context.Background(), p, tok)
		if status != VerifiedError || err == nil {
			t.Fatalf("%s: status=%q err=%v, want an error", p.ID, status, err)
		}
		if strings.Contains(err.Error(), tok) || strings.Contains(err.Error(), tok[len(tok)-12:]) {
			t.Errorf("%s: the error contains the token: %v", p.ID, err)
		}
	}

	// A cancelled run: still no token, and no call.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.check(ctx, providerFor(vTelegram), vTelegram); err == nil || strings.Contains(err.Error(), vTelegram) {
		t.Errorf("cancelled check: %v", err)
	}
}

func TestProviderMatching(t *testing.T) {
	want := map[string]string{
		vGitHub: "github", "github_pat_" + "11SYNTH0aaaaaaaaaaaaaa_bbbbbbbbbbbbbbbbbbbbbbbb": "github",
		vGitLab: "gitlab", vSlack: "slack", vStripe: "stripe", vStripeRK: "stripe",
		"sk_test_" + "SyntheticKeyForTests0001": "stripe",
		vSendGrid:                               "sendgrid", vDO: "digitalocean", vNpm: "npm", vTelegram: "telegram", vHF: "huggingface",
	}
	for value, id := range want {
		p := providerFor(value)
		if p == nil || p.ID != id {
			t.Errorf("providerFor(%q) = %v, want %s", value, p, id)
		}
	}
	// The whole value must be the token.
	for _, v := range []string{"x" + vGitHub, vNpm + "/extra", "https://example.test/?t=" + vHF} {
		if p := providerFor(v); p != nil {
			t.Errorf("providerFor(%q) = %s, want none", v, p.ID)
		}
	}
	for _, p := range verifyProviders {
		if !strings.HasPrefix(p.Base, "https://") {
			t.Errorf("%s: default base %q is not https", p.ID, p.Base)
		}
	}
}
