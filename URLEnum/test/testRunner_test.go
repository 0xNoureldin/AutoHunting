package test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCollapseQueries(t *testing.T) {
	roots, children := collapseQueries([]string{
		"api.example.com",
		"example.com",
		"a.b.example.com",
		"other.org",
		"x.other.org:8443",
		"EXAMPLE.com",
		"https://deep.api.example.com/path",
		"",
		"# comment",
		"solo.net",
	})
	wantRoots := []string{"example.com", "other.org", "solo.net"}
	if !reflect.DeepEqual(roots, wantRoots) {
		t.Fatalf("roots = %v, want %v", roots, wantRoots)
	}
	wantEx := []string{"api.example.com", "a.b.example.com", "deep.api.example.com"}
	if !reflect.DeepEqual(children["example.com"], wantEx) {
		t.Errorf("children[example.com] = %v, want %v", children["example.com"], wantEx)
	}
	if !reflect.DeepEqual(children["other.org"], []string{"x.other.org"}) {
		t.Errorf("children[other.org] = %v", children["other.org"])
	}
	if len(children["solo.net"]) != 0 {
		t.Errorf("children[solo.net] = %v, want none", children["solo.net"])
	}
}

func TestCollapseQueriesNoApex(t *testing.T) {
	roots, _ := collapseQueries([]string{"a.example.com", "b.example.com"})
	if !reflect.DeepEqual(roots, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("siblings without a common ancestor in the input must each stay a root, got %v", roots)
	}
}

func TestResolveLiveSeedsPicksWorkingSchemeAndDropsDead(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // any status counts as alive
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()

	plainHost := strings.TrimPrefix(plain.URL, "http://")
	tlsHost := strings.TrimPrefix(tlsSrv.URL, "https://")
	dead := "127.0.0.1:1" // nothing listens on port 1

	got := resolveLiveSeeds([]string{plainHost, tlsHost, dead}, 4, 2*time.Second)
	want := map[string]bool{
		"http://" + plainHost + "/": true,
		"https://" + tlsHost + "/":  true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want keys of %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected seed %q (all: %v)", g, got)
		}
	}
}
