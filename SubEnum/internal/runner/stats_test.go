package runner

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStatsFinalize(t *testing.T) {
	c := newStatsCollector()
	c.record("good", "passive", 10, 8, 5, time.Second, nil)
	c.record("empty", "passive", 0, 0, 0, time.Second, nil)
	c.record("broken", "passive", 0, 0, 0, time.Second, errors.New("HTTP 500"))
	c.record("flaky", "passive", 3, 3, 3, time.Second, nil)
	c.record("flaky", "passive", 0, 0, 0, time.Second, errors.New("timeout"))
	c.skip("keyed", "passive", "no API key in config.yaml")

	got := map[string]string{}
	for _, e := range c.finalize() {
		got[e.Source] = e.Status
	}
	want := map[string]string{"good": StatusOK, "empty": StatusEmpty, "broken": StatusError, "flaky": StatusPartial, "keyed": StatusSkipped}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: status %q, want %q", k, got[k], v)
		}
	}
}

type fakeSource struct{ url string }

func (f fakeSource) Name() string         { return "fake" }
func (f fakeSource) RequiresAPIKey() bool { return false }
func (f fakeSource) Search(q string, c *http.Client) ([]string, error) {
	resp, err := c.Get(f.url)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return nil, nil // ignores the status code, like many real sources
}

func TestSearchWithDiagnosticsSurfacesHTTPErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	_, err := searchWithDiagnostics(fakeSource{srv.URL}, "example.com", srv.Client(), time.Minute)
	if err == nil {
		t.Fatal("a 0-result run that hit HTTP 429 should be reported as an error")
	}
	if isTransient(errors.New("lookup x: no such host")) || !isTransient(err) {
		t.Errorf("isTransient misclassified: %v", err)
	}
}

type panicSource struct{}

func (panicSource) Name() string                                  { return "panicky" }
func (panicSource) RequiresAPIKey() bool                          { return false }
func (panicSource) Search(string, *http.Client) ([]string, error) { panic("index out of range") }

func TestSearchSourceRecoversPanics(t *testing.T) {
	if _, err := searchSource(panicSource{}, "example.com", http.DefaultClient); err == nil {
		t.Fatal("expected panic to become an error")
	}
}
