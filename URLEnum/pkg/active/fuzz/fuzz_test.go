package fuzz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"
)

// TestEnumerateFindsOnlyRealPaths spins up a local server with a handful of
// "real" paths (distinct status/body from the 404 default) and confirms
// Enumerate reports exactly those, not the wordlist entries that 404 like
// the baseline.
func TestEnumerateFindsOnlyRealPaths(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("admin panel"))
	})
	mux.HandleFunc("/secret.txt", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("a much longer response body than the 404 page has"))
	})
	mux.HandleFunc("/redirect-me", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("not found"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	wordlist := []string{
		"admin",
		"secret.txt",
		"redirect-me",
		"doesnotexist1",
		"doesnotexist2",
		"", // blank lines in a real wordlist file must be skipped, not 404 as "/"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := Enumerate(ctx, srv.URL, wordlist, Options{Concurrency: 4, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}

	want := []string{srv.URL + "/admin", srv.URL + "/redirect-me", srv.URL + "/secret.txt"}
	sort.Strings(found)
	sort.Strings(want)

	if len(found) != len(want) {
		t.Fatalf("found %v, want %v", found, want)
	}
	for i := range want {
		if found[i] != want[i] {
			t.Errorf("found[%d] = %q, want %q (full: found=%v want=%v)", i, found[i], want[i], found, want)
		}
	}
}

// TestEnumerateSkipsEverythingLikeBaseline covers a target that returns the
// same response for literally everything (a common "soft 404" pattern, or
// a minimal static site) -- Enumerate must report zero findings, not flag
// every wordlist entry as interesting.
func TestEnumerateSkipsEverythingLikeBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("same page regardless of path"))
	}))
	defer srv.Close()

	wordlist := []string{"admin", "login", "api", "backup.zip"}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := Enumerate(ctx, srv.URL, wordlist, Options{Concurrency: 4, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 0 {
		t.Errorf("expected no findings against a uniform-response server, got %v", found)
	}
}

func TestEnumerateEmptyWordlist(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	found, err := Enumerate(ctx, "https://example.invalid", nil, Options{})
	if err != nil {
		t.Fatalf("Enumerate with empty wordlist should not error, got: %v", err)
	}
	if len(found) != 0 {
		t.Errorf("expected no findings for an empty wordlist, got %v", found)
	}
}

// TestEnumerateIgnoresReflectedPathInSoft404 covers a "not found" page that
// echoes the requested path: lengths then vary with the word's length, which
// used to make every entry look distinct from the baseline.
func TestEnumerateIgnoresReflectedPathInSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/real-admin-area" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("welcome to the admin area, here is a lot of distinct content"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html>The requested URL " + r.URL.Path + " was not found on this server.</html>"))
	}))
	defer srv.Close()

	wordlist := []string{"a1", "abc", "login", "a-very-long-wordlist-entry-that-is-much-longer-than-the-probe-token", "real-admin-area"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := Enumerate(ctx, srv.URL, wordlist, Options{Concurrency: 4, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 1 || found[0] != srv.URL+"/real-admin-area" {
		t.Fatalf("found %v, want only /real-admin-area", found)
	}
}

// TestEnumerateReportsRedirectWithoutFollowing: a real directory commonly
// answers 301 -> "/dir/". Following the redirect would fingerprint the
// destination; the redirect status itself is the signal.
func TestEnumerateReportsRedirectWithoutFollowing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			http.Redirect(w, r, "/", http.StatusMovedPermanently)
			return
		}
		// Every unknown path also redirects home -- but with 302, the
		// baseline. Only /admin's 301 stands out.
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	found, err := Enumerate(ctx, srv.URL, []string{"admin", "nothing", "zzz"}, Options{Concurrency: 2, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 1 || found[0] != srv.URL+"/admin" {
		t.Fatalf("found %v, want only /admin", found)
	}
}
