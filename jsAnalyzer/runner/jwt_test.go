package runner

import (
	"encoding/base64"
	"strings"
	"testing"
)

// synthJWT builds an unsigned-looking synthetic JWT from JSON parts.
func synthJWT(header, payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(header)) + "." + enc([]byte(payload)) + "." + "c3ludGhldGljLXNpZ25hdHVyZQ"
}

func TestJWTDecoding(t *testing.T) {
	plain := synthJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"synthetic-user","admin":false,"iat":1700000000}`)
	service := synthJWT(`{"alg":"HS256","typ":"JWT"}`, `{"iss":"supabase","ref":"synthprojectref","role":"service_role","iat":1700000000,"exp":2000000000}`)
	anon := synthJWT(`{"alg":"HS256","typ":"JWT"}`, `{"iss":"supabase","ref":"synthprojectref","role":"anon","iat":1700000000,"exp":2000000000}`)

	// Same shape, but the parts are not base64url JSON.
	enc := base64.RawURLEncoding.EncodeToString
	notJSONPayload := enc([]byte(`{"alg":"HS256"}`)) + "." + "eyJ" + "thisIsNotJsonAtAllJustLetters" + "." + "c3ludGhldGljLXNpZ25hdHVyZQ"
	notJSONHeader := "eyJ" + "hbGciOiJub3RfanNvbl9hdF9hbGw" + "." + enc([]byte(`{"sub":"x-synthetic"}`)) + "." + "c3ludGhldGljLXNpZ25hdHVyZQ"
	arrayPayload := enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + "eyJ" + enc([]byte(`not json at all, synthetic`)) + "." + "c3ludGhldGljLXNpZ25hdHVyZQ"

	src := "var a = \"" + plain + "\";\nvar b = '" + service + "';\nvar c = `" + anon + "`;\n" +
		"var d = \"" + notJSONPayload + "\", e = \"" + notJSONHeader + "\", f = \"" + arrayPayload + "\";\n"
	matches, _ := FindSecrets(src)
	got := map[string]*SecretMatch{}
	for _, m := range matches {
		got[m.Value] = m
	}

	if m := got[plain]; m == nil || m.PatternName != "JWT" {
		t.Errorf("valid JWT not reported as JWT: %+v", m)
	} else if !strings.Contains(m.Details, `"alg":"HS256"`) || !strings.Contains(m.Details, `"sub":"synthetic-user"`) {
		t.Errorf("JWT details do not hold the decoded header and payload: %q", m.Details)
	}
	if m := got[service]; m == nil || m.PatternName != "Supabase Service Role JWT" {
		t.Errorf("service_role JWT not reported as Supabase Service Role JWT: %+v", m)
	} else if !strings.Contains(m.Details, `"role":"service_role"`) {
		t.Errorf("details = %q", m.Details)
	}
	if m := got[anon]; m == nil || m.PatternName != "JWT" {
		t.Errorf("anon JWT should stay a plain JWT: %+v", m)
	}
	for name, tok := range map[string]string{"payload not JSON": notJSONPayload, "header not JSON": notJSONHeader, "payload not base64 JSON": arrayPayload} {
		if m := got[tok]; m != nil {
			t.Errorf("%s: reported as %q, want it dropped", name, m.PatternName)
		}
	}
	if len(matches) != 3 {
		t.Errorf("got %d findings, want 3: %v", len(matches), values(matches))
	}
}

func TestDecodeJWT(t *testing.T) {
	h, p, ok := DecodeJWT(synthJWT(`{"alg":"RS256","kid":"k1"}`, `{"role":"service_role","n":1}`))
	if !ok || h["alg"] != "RS256" || h["kid"] != "k1" || p["role"] != "service_role" {
		t.Errorf("DecodeJWT = %v, %v, %v", h, p, ok)
	}
	for _, bad := range []string{
		"", "a.b", "a.b.c.d", "eyJhbGciOiJIUzI1NiJ9.!!!.sig", "bm90anNvbg.bm90anNvbg.sig",
		base64.RawURLEncoding.EncodeToString([]byte(`[1,2]`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"a":1}`)) + ".sig",
	} {
		if _, _, ok := DecodeJWT(bad); ok {
			t.Errorf("DecodeJWT(%q) succeeded", bad)
		}
	}
}
