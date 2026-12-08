package shodanx

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeShodan struct{ hits atomic.Int32 }

func (f *fakeShodan) RoundTrip(r *http.Request) (*http.Response, error) {
	f.hits.Add(1)
	body := `<html><ul id="subdomains"><li>www</li><li>a.api</li></ul></html>`
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func TestSearchRegistrableDomainOnly(t *testing.T) {
	ft := &fakeShodan{}
	client := &http.Client{Transport: ft}
	got, err := (&Source{}).Search("Example.com", client)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"www.example.com", "a.api.example.com"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// A subdomain is not looked up: the answer would be the registrable
	// domain's labels, glued to the wrong parent.
	got, err = (&Source{}).Search("api.example.com", client)
	if err != nil || len(got) != 0 {
		t.Errorf("subdomain query: %v, %v; want nothing", got, err)
	}
	if ft.hits.Load() != 1 {
		t.Errorf("%d request(s), want 1", ft.hits.Load())
	}
}
