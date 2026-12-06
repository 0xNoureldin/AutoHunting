package virustotal

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// The API key travels in the URL; a failed request must not carry it into
// the error text (which ends up in logs and the stats file).
func TestSearchErrorDoesNotContainTheKey(t *testing.T) {
	const key = "0123456789abcdefSECRETKEY"
	src := New([]string{key})

	sentinel := errors.New("dial tcp: connection refused")
	_, err := src.Search(context.Background(), "example.com", &http.Client{Transport: failingTransport{sentinel}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "apikey") {
		t.Fatalf("error leaks the request URL/key: %v", err)
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("the cause must stay reachable through errors.Is: %v", err)
	}

	// The timeout path is the common one in practice.
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	_, err = src.Search(ctx, "example.com", &http.Client{Transport: failingTransport{context.DeadlineExceeded}})
	if err == nil || strings.Contains(err.Error(), key) {
		t.Fatalf("timeout error leaks the key or is nil: %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("want a deadline error, got: %v", err)
	}
}
