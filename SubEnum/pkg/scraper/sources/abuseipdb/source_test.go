package abuseipdb

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeSite struct{ hits atomic.Int32 }

func (f *fakeSite) RoundTrip(r *http.Request) (*http.Response, error) {
	f.hits.Add(1)
	body := "<ul>\n<li>www</li>\n<li>mail</li>\n</ul>"
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func TestSearchRegistrableDomainOnly(t *testing.T) {
	fs := &fakeSite{}
	client := &http.Client{Transport: fs}
	got, err := (&Source{}).Search("example.co.uk", client)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"www.example.co.uk", "mail.example.co.uk"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got, _ := (&Source{}).Search("shop.example.co.uk", client); len(got) != 0 {
		t.Errorf("subdomain query returned %v", got)
	}
	if fs.hits.Load() != 1 {
		t.Errorf("%d request(s), want 1", fs.hits.Load())
	}
}
