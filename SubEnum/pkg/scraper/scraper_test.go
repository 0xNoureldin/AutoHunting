package scraper

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The API calls carry the keys: the server's certificate must be verified.
// httptest's TLS server has a certificate no system trusts -- exactly what
// a man in the middle presents.
func TestNewSessionVerifiesCertificates(t *testing.T) {
	served := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served++
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	t.Setenv(InsecureTLSEnv, "")
	resp, err := NewSession(5).Get(srv.URL + "/v1?key=not-a-real-key")
	if err == nil {
		resp.Body.Close()
		t.Fatal("a request to a server with an untrusted certificate succeeded: verification is off")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected a certificate verification error, got: %v", err)
	}
	if served != 0 {
		t.Fatalf("the request (and its key) reached the untrusted server %d time(s)", served)
	}
}

func TestNewSessionInsecureTLSOptOut(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	for _, v := range []string{"1", "true", "YES"} {
		t.Setenv(InsecureTLSEnv, v)
		if !InsecureTLS() {
			t.Fatalf("%s=%s should turn verification off", InsecureTLSEnv, v)
		}
		resp, err := NewSession(5).Get(srv.URL)
		if err != nil {
			t.Fatalf("%s=%s: request failed: %v", InsecureTLSEnv, v, err)
		}
		resp.Body.Close()
	}

	for _, v := range []string{"", "0", "false", "no", "2"} {
		t.Setenv(InsecureTLSEnv, v)
		if InsecureTLS() {
			t.Fatalf("%s=%q must not turn verification off", InsecureTLSEnv, v)
		}
		if resp, err := NewSession(5).Get(srv.URL); err == nil {
			resp.Body.Close()
			t.Fatalf("%s=%q: request to an untrusted server succeeded", InsecureTLSEnv, v)
		}
	}
}
