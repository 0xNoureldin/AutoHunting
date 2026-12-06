package wellknown

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRobots(t *testing.T) {
	paths, maps := ParseRobots([]byte("User-agent: *\nDisallow: /admin/\nDisallow: /private*.php\nAllow: /\nDisallow: /admin/ # dup\nSitemap: https://x.com/s.xml\n"))
	if strings.Join(paths, ",") != "/admin/,/private" {
		t.Fatalf("paths = %v", paths)
	}
	if len(maps) != 1 || maps[0] != "https://x.com/s.xml" {
		t.Fatalf("sitemaps = %v", maps)
	}
}

func TestParseSitemap(t *testing.T) {
	locs, kids := ParseSitemap([]byte(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc> https://a.com/x </loc></url></urlset>`))
	if len(locs) != 1 || locs[0] != "https://a.com/x" || len(kids) != 0 {
		t.Fatalf("locs=%v kids=%v", locs, kids)
	}
	locs, kids = ParseSitemap([]byte(`<sitemapindex><sitemap><loc>https://a.com/s2.xml</loc></sitemap></sitemapindex>`))
	if len(locs) != 0 || len(kids) != 1 {
		t.Fatalf("locs=%v kids=%v", locs, kids)
	}
	if l, _ := ParseSitemap([]byte("<html><body>not found</body></html>")); len(l) != 0 {
		t.Fatalf("soft 404 parsed as sitemap: %v", l)
	}
}

func TestEnumerate(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Disallow: /secret/\nSitemap: %s/idx.xml\n", srv.URL)
		case "/idx.xml":
			fmt.Fprintf(w, "<sitemapindex><sitemap><loc>%s/pages.xml</loc></sitemap></sitemapindex>", srv.URL)
		case "/pages.xml":
			fmt.Fprintf(w, "<urlset><url><loc>%s/page1</loc></url></urlset>", srv.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := Enumerate(context.Background(), srv.Client(), srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	if !contains(res.Robots, srv.URL+"/secret/") {
		t.Fatalf("robots = %v", res.Robots)
	}
	if !contains(res.Sitemap, srv.URL+"/page1") {
		t.Fatalf("sitemap = %v", res.Sitemap)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
