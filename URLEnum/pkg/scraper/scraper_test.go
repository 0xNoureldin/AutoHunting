package scraper

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The passive sources send API keys to third parties: an invalid
// certificate must fail the request unless the user opted out.
func TestNewSessionVerifiesTLSByDefault(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	t.Setenv(insecureTLSEnv, "")
	_, err := NewSession(5).Get(srv.URL)
	if err == nil {
		t.Fatal("a self-signed certificate was accepted; passive sources must verify TLS")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected a certificate error, got: %v", err)
	}

	t.Setenv(insecureTLSEnv, "1")
	resp, err := NewSession(5).Get(srv.URL)
	if err != nil {
		t.Fatalf("%s=1 must turn verification off, got: %v", insecureTLSEnv, err)
	}
	resp.Body.Close()
}

// The session is for third-party APIs: it must not pick up the target
// policy (netx) or any proxy.
func TestNewSessionIsPlainTransport(t *testing.T) {
	t.Setenv(insecureTLSEnv, "")
	c := NewSession(7)
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want a plain *http.Transport (not the netx target transport)", c.Transport)
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("InsecureSkipVerify is set without URLENUM_INSECURE_TLS")
	}
	if c.Timeout.Seconds() != 7 {
		t.Errorf("timeout = %v, want 7s", c.Timeout)
	}
}
