package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCategorizeTargetsHosts(t *testing.T) {
	roots := []string{"example.com"}
	hosts := []string{
		"example.com",
		"admin.example.com",
		"administrator.example.com",
		"api-admin.example.com",
		"cpanel.example.com:2083",
		"dev.example.com",
		"dev2.example.com",
		"api-dev.example.com",
		"apidev.example.com",
		"devapi.example.com",
		"test.example.com",
		"testing.example.com",
		"qa3.example.com",
		"uat.eu.example.com",
		"staging-api.example.com",
		"preprod.example.com",
		"sandbox.example.com",
		"dev-admin.example.com",
		// must NOT match
		"device.example.com",
		"latest.example.com",
		"contest.example.com",
		"testimonials.example.com",
		"qatar.example.com",
		"www.example.com",
		"api.example.com",
	}
	admin, dev := categorizeTargets(roots, hosts, nil)

	wantAdmin := []string{
		"admin.example.com",
		"administrator.example.com",
		"api-admin.example.com",
		"cpanel.example.com:2083",
		"dev-admin.example.com",
	}
	wantDev := []string{
		"api-dev.example.com",
		"apidev.example.com",
		"dev-admin.example.com",
		"dev.example.com",
		"dev2.example.com",
		"devapi.example.com",
		"preprod.example.com",
		"qa3.example.com",
		"sandbox.example.com",
		"staging-api.example.com",
		"test.example.com",
		"testing.example.com",
		"uat.eu.example.com",
	}
	if !reflect.DeepEqual(admin, wantAdmin) {
		t.Errorf("admin =\n  %v\nwant\n  %v", admin, wantAdmin)
	}
	if !reflect.DeepEqual(dev, wantDev) {
		t.Errorf("dev =\n  %v\nwant\n  %v", dev, wantDev)
	}
}

// The target domain itself must not count: otherwise a target named like
// "devcorp.com" or "test-bank.com" puts every host in scope into dev.txt.
func TestCategorizeIgnoresTargetDomainItself(t *testing.T) {
	admin, dev := categorizeTargets(
		[]string{"test-bank.com", "admincorp.io"},
		[]string{"test-bank.com", "www.test-bank.com", "shop.admincorp.io", "qa.test-bank.com"},
		[]string{"https://www.test-bank.com/about", "https://admincorp.io/"},
	)
	if len(admin) != 0 {
		t.Errorf("admin = %v, want none", admin)
	}
	if !reflect.DeepEqual(dev, []string{"qa.test-bank.com"}) {
		t.Errorf("dev = %v, want only qa.test-bank.com", dev)
	}
}

func TestCategorizeTargetsURLs(t *testing.T) {
	roots := []string{"example.com"}
	urls := []string{
		"https://www.example.com/wp-admin/",
		"https://www.example.com/phpmyadmin/index.php",
		"https://www.example.com/static/js/adminPanel.chunk.js",
		"https://www.example.com/page?admin=1",
		"https://shop.example.com/dashboard",
		"https://dev.example.com/",
		"https://www.example.com/api/test/users",
		"https://www.example.com/debug/vars",
		"https://www.example.com/staging/index.html",
		// must NOT match
		"https://www.example.com/blog/latest-news",
		"https://www.example.com/products/devices",
		"https://www.example.com/search?q=admin",             // value, not a name
		"https://www.example.com/landing?utm_source=testing", // value, not a name
		"https://www.example.com/about",
	}
	admin, dev := categorizeTargets(roots, nil, urls)

	wantAdmin := []string{
		"https://shop.example.com/dashboard",
		"https://www.example.com/page?admin=1",
		"https://www.example.com/phpmyadmin/index.php",
		"https://www.example.com/static/js/adminPanel.chunk.js",
		"https://www.example.com/wp-admin/",
	}
	wantDev := []string{
		"https://dev.example.com/",
		"https://www.example.com/api/test/users",
		"https://www.example.com/debug/vars",
		"https://www.example.com/staging/index.html",
	}
	if !reflect.DeepEqual(admin, wantAdmin) {
		t.Errorf("admin =\n  %v\nwant\n  %v", admin, wantAdmin)
	}
	if !reflect.DeepEqual(dev, wantDev) {
		t.Errorf("dev =\n  %v\nwant\n  %v", dev, wantDev)
	}
}

func TestWriteCategoryFilesHostsFirstThenURLs(t *testing.T) {
	dir := t.TempDir()
	subs := filepath.Join(dir, "subdomains.txt")
	urls := filepath.Join(dir, "urls.txt")
	adminPath := filepath.Join(dir, "admin.txt")
	devPath := filepath.Join(dir, "dev.txt")
	if err := writeLines(subs, []string{"admin.example.com", "www.example.com", "dev.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := writeLines(urls, []string{"https://www.example.com/admin/login", "https://www.example.com/"}); err != nil {
		t.Fatal(err)
	}

	apiPath := filepath.Join(dir, "api.txt")
	na, nd, napi := writeCategoryFiles([]string{"example.com"}, subs, urls, adminPath, devPath, apiPath)
	if na != 2 || nd != 1 || napi != 0 {
		t.Fatalf("counts = %d admin, %d dev, %d api; want 2, 1, 0", na, nd, napi)
	}
	gotAdmin, _ := readLines(adminPath)
	if !reflect.DeepEqual(gotAdmin, []string{"admin.example.com", "https://www.example.com/admin/login"}) {
		t.Errorf("admin.txt = %v", gotAdmin)
	}
	gotDev, _ := readLines(devPath)
	if !reflect.DeepEqual(gotDev, []string{"dev.example.com"}) {
		t.Errorf("dev.txt = %v", gotDev)
	}

	// Missing inputs still produce (empty) files.
	na, nd, napi = writeCategoryFiles(nil, filepath.Join(dir, "nope1"), filepath.Join(dir, "nope2"), adminPath, devPath, apiPath)
	if na != 0 || nd != 0 || napi != 0 || countNonEmptyLines(adminPath) != 0 || countNonEmptyLines(apiPath) != 0 {
		t.Errorf("expected empty outputs for missing inputs, got %d/%d/%d", na, nd, napi)
	}
}

func TestNormalizeRootAndInScope(t *testing.T) {
	for in, want := range map[string]string{
		"https://Example.com/path": "example.com",
		"*.example.com":            "example.com",
		"example.com:443":          "example.com",
		"example.com.":             "example.com",
		"# comment":                "",
		"not a domain":             "",
	} {
		if got := normalizeRoot(in); got != want {
			t.Errorf("normalizeRoot(%q) = %q, want %q", in, got, want)
		}
	}
	roots := []string{"example.com"}
	for host, want := range map[string]bool{
		"example.com":          true,
		"a.example.com":        true,
		"a.example.com:8443":   true,
		"badexample.com":       false,
		"example.com.evil.net": false,
	} {
		if got := inScope(host, roots); got != want {
			t.Errorf("inScope(%q) = %v, want %v", host, got, want)
		}
	}
	if !inScope("anything.org", nil) {
		t.Error("nil roots must disable filtering")
	}
}

func TestMergeSanitizedHostsInScopeDropsOutOfScopeAndNormalizes(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	subs := filepath.Join(dir, "subs.txt")
	if err := writeLines(in, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := writeLines(subs, []string{
		"API.example.com",
		"api.example.com.",
		"*.dev.example.com",
		"unrelated-cdn.net",
		"example.com.attacker.io",
		"mail.example.com:8443",
	}); err != nil {
		t.Fatal(err)
	}
	if err := mergeSanitizedHostsInScope(in, subs, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	got, _ := readLines(subs)
	want := []string{"api.example.com", "dev.example.com", "example.com", "mail.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestDropTarpitHosts(t *testing.T) {
	var lines []string
	for p := 1; p <= tarpitOpenPortThreshold; p++ {
		lines = append(lines, fmt.Sprintf("tarpit.example.com:%d", p))
	}
	lines = append(lines, "real.example.com:22", "real.example.com:5432", "")
	kept, dropped := dropTarpitHosts(lines)
	if !reflect.DeepEqual(dropped, []string{"tarpit.example.com"}) {
		t.Errorf("dropped = %v", dropped)
	}
	if !reflect.DeepEqual(kept, []string{"real.example.com:22", "real.example.com:5432"}) {
		t.Errorf("kept = %v", kept)
	}
}

func TestCategorizeAPI(t *testing.T) {
	hosts := []string{
		"api.example.com",
		"api2.example.com",
		"api-v2.example.com",
		"devapi.example.com",
		"apidocs.example.com",
		"graphql.example.com",
		"gateway.example.com",
		"rest.eu.example.com",
		// must NOT match
		"www.example.com",
		"rapid.example.com",
		"capital.example.com",
		"apiary.example.com",
	}
	urls := []string{
		"https://www.example.com/api/users",
		"https://www.example.com/v2/orders?id=1",
		"https://www.example.com/graphql",
		"https://www.example.com/swagger-ui.html",
		"https://www.example.com/openapi.json",
		"https://www.example.com/services/Account.wsdl",
		"https://www.example.com/_api/web/lists",
		// must NOT match
		"https://www.example.com/blog/rapid-growth",
		"https://www.example.com/about",
		"https://www.example.com/search?q=api",
	}
	out := categorize([]string{"example.com"}, hosts, urls, &apiCategory)
	want := []string{
		"api-v2.example.com",
		"api.example.com",
		"api2.example.com",
		"apidocs.example.com",
		"devapi.example.com",
		"gateway.example.com",
		"graphql.example.com",
		"rest.eu.example.com",
		"https://www.example.com/_api/web/lists",
		"https://www.example.com/api/users",
		"https://www.example.com/graphql",
		"https://www.example.com/openapi.json",
		"https://www.example.com/services/Account.wsdl",
		"https://www.example.com/swagger-ui.html",
		"https://www.example.com/v2/orders?id=1",
	}
	if !reflect.DeepEqual(out[0], want) {
		t.Errorf("api =\n  %v\nwant\n  %v", out[0], want)
	}
}

// A target can belong to several categories at once.
func TestCategorizeOverlap(t *testing.T) {
	out := categorize([]string{"example.com"}, []string{"dev-api.example.com", "admin-api.example.com"}, nil,
		&adminCategory, &devCategory, &apiCategory)
	if !reflect.DeepEqual(out[0], []string{"admin-api.example.com"}) ||
		!reflect.DeepEqual(out[1], []string{"dev-api.example.com"}) ||
		!reflect.DeepEqual(out[2], []string{"admin-api.example.com", "dev-api.example.com"}) {
		t.Errorf("got admin=%v dev=%v api=%v", out[0], out[1], out[2])
	}
}

// admin.txt, dev.txt and api.txt exist from the first stage on and follow
// the subdomain and URL lists as they grow.
func TestRefreshCategoriesEarly(t *testing.T) {
	out := t.TempDir()
	p := &pipeline{out: out, roots: []string{"example.com"}, stageTotal: pipelineStages}
	if err := writeLines(p.path("subdomains.txt"), []string{"www.example.com", "admin.example.com"}); err != nil {
		t.Fatal(err)
	}
	p.refreshCategories()
	if got, _ := readLines(p.path("admin.txt")); len(got) != 1 || got[0] != "admin.example.com" {
		t.Fatalf("admin.txt = %v", got)
	}
	for _, name := range []string{"dev.txt", "api.txt"} {
		if _, err := os.Stat(p.path(name)); err != nil {
			t.Errorf("%s not written: %v", name, err)
		}
	}
	if err := writeLines(p.path("urls.txt"), []string{"https://www.example.com/administrator/index.php"}); err != nil {
		t.Fatal(err)
	}
	p.refreshCategories()
	if got, _ := readLines(p.path("admin.txt")); len(got) != 2 || p.sum.admin != 2 {
		t.Errorf("admin.txt after new URLs = %v (count %d)", got, p.sum.admin)
	}
}
