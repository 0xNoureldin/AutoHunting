package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFailureKind(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", Name: "x.example", IsTimeout: true}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"404", &statusError{Code: 404}, FailPermanent},
		{"403", &statusError{Code: 403}, FailPermanent},
		{"429", &statusError{Code: 429}, FailTransient},
		{"503", &statusError{Code: 503}, FailTransient},
		{"html", fmt.Errorf("%w: x", errHTML), FailPermanent},
		{"nxdomain", &net.DNSError{Err: "no such host", Name: "gone.example", IsNotFound: true}, FailPermanent},
		{"dns timeout", timeout, FailTransient},
		{"deadline", context.DeadlineExceeded, FailTransient},
		{"archive paused", &fetchError{Live: &statusError{Code: 404}, Archive: errArchivePaused}, FailTransient},
		{"archive budget", &fetchError{Live: &statusError{Code: 404}, Archive: errArchiveBudget}, FailTransient},
		{"never archived", &fetchError{Live: &statusError{Code: 404}, Archive: fmt.Errorf("archive: %w", &statusError{Code: 404})}, FailPermanent},
		{"archive down", &fetchError{Live: &statusError{Code: 404}, Archive: fmt.Errorf("archive: %w", &statusError{Code: 502})}, FailTransient},
		{"live timeout, never archived", &fetchError{Live: timeout, Archive: &statusError{Code: 404}}, FailTransient},
		{"other", errors.New("x509: certificate signed by unknown authority"), FailPermanent},
	}
	for _, c := range cases {
		if got := FailureKind(c.err); got != c.want {
			t.Errorf("%s: FailureKind = %s, want %s", c.name, got, c.want)
		}
	}
}

// The archive comes back after its cool-down, and the next cool-down is
// longer.
func TestArchiveCooldownEnds(t *testing.T) {
	live := httptest.NewServer(http.NotFoundHandler())
	defer live.Close()
	var hits atomic.Int32
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer archive.Close()

	opts := scanOpts()
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	opts.ArchiveCooldown = time.Minute
	opts.ArchivePause = time.Millisecond
	s, _ := NewScanner(opts, 1)
	now := time.Now()
	s.archive.now = func() time.Time { return now }
	scan := func(n int, tag string) {
		for i := 0; i < n; i++ {
			_, _ = s.ScanURL(context.Background(), fmt.Sprintf("%s/%s-%d.js", live.URL, tag, i))
		}
	}

	scan(7, "a")
	if hits.Load() != archiveMaxFailures || !s.archive.isDisabled() {
		t.Fatalf("after 7 dead files: %d archive requests, paused=%v; want %d, true", hits.Load(), s.archive.isDisabled(), archiveMaxFailures)
	}
	now = now.Add(61 * time.Second)
	if s.archive.isDisabled() {
		t.Fatal("still paused after the cool-down")
	}
	scan(7, "b")
	if hits.Load() != 2*archiveMaxFailures {
		t.Fatalf("after the cool-down: %d archive requests, want %d", hits.Load(), 2*archiveMaxFailures)
	}
	now = now.Add(61 * time.Second)
	if !s.archive.isDisabled() {
		t.Error("the second cool-down should be twice as long (2m)")
	}
	now = now.Add(60 * time.Second)
	if s.archive.isDisabled() {
		t.Error("still paused after the second cool-down")
	}
}

// -archive-max: past the budget the archive is not asked, and the file
// counts as a transient failure.
func TestArchiveBudget(t *testing.T) {
	live := httptest.NewServer(http.NotFoundHandler())
	defer live.Close()
	var hits atomic.Int32
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer archive.Close()
	opts := scanOpts()
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	opts.ArchivePause = time.Millisecond
	opts.ArchiveMax = 3
	s, _ := NewScanner(opts, 1)
	var last error
	for i := 0; i < 5; i++ {
		_, last = s.ScanURL(context.Background(), fmt.Sprintf("%s/dead-%d.js", live.URL, i))
	}
	if hits.Load() != 3 {
		t.Errorf("archive asked %d times, want 3", hits.Load())
	}
	if !errors.Is(last, errArchiveBudget) || FailureKind(last) != FailTransient {
		t.Errorf("last error %v (%s): want the budget error, transient", last, FailureKind(last))
	}
}

// FailedOutput lists every URL that could not be analyzed, with its kind,
// and nothing that was analyzed.
func TestScanWritesFailedURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.js":
			fmt.Fprint(w, `var a = "https://api.example.com/v1";`)
		case "/busy.js":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	opts := scanOpts()
	opts.Output = filepath.Join(dir, "out.json")
	opts.FailedOutput = filepath.Join(dir, "failed.txt")
	s, _ := NewScanner(opts, 2)
	_, _ = s.Scan(context.Background(), []string{srv.URL + "/ok.js", srv.URL + "/gone.js", srv.URL + "/busy.js"}, 2)
	data, err := os.ReadFile(opts.FailedOutput)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 {
			t.Fatalf("bad line %q", l)
		}
		got[f[1]] = f[0]
	}
	want := map[string]string{srv.URL + "/gone.js": FailPermanent, srv.URL + "/busy.js": FailTransient}
	if len(got) != len(want) {
		t.Fatalf("failed URLs %v, want %v", got, want)
	}
	for u, k := range want {
		if got[u] != k {
			t.Errorf("%s: kind %q, want %q", u, got[u], k)
		}
	}
}
