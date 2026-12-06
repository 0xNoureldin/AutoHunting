package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"subenum/pkg/scraper"
	"subenum/pkg/scraper/sources"
)

// Synthetic values only: nothing here is, or looks up, a real credential.
const (
	fakeShodanKey = "SHODANfake0123456789abcdef"
	fakeCensysID  = "censys-app-id-1234"
	fakeCensysSec = "censysSecretValue9876"
	fakeFofaMail  = "hunter@example.org"
	fakeFofaKey   = "fofafakekey00112233"
	fakeWeirdKey  = "we/ird+key=with&chars"
)

func fakeKeys() map[string][]string {
	return map[string][]string{
		"shodan":   {fakeShodanKey},
		"censys":   {fakeCensysID + ":" + fakeCensysSec},
		"fofa":     {fakeFofaMail + ":" + fakeFofaKey},
		"zoomeye":  {"abc:tiny"}, // parts too short to be secrets on their own
		"weird":    {fakeWeirdKey},
		"empty":    {"", "   "},
		"tooshort": {"ab"},
	}
}

// resetSecrets clears the registered keys when the test ends, so tests
// don't see each other's.
func resetSecrets(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { registerSecrets(nil) })
}

func TestRedactConfiguredKeys(t *testing.T) {
	resetSecrets(t)
	registerSecrets(fakeKeys())

	for _, secret := range []string{fakeShodanKey, fakeCensysID, fakeCensysSec, fakeFofaMail, fakeFofaKey, fakeWeirdKey} {
		for _, msg := range []string{
			// in a path, where no parameter name gives it away
			"Get \"https://api.example/v2/" + secret + "/domains\": EOF",
			// echoed back in a response body
			"api error: status=403 body={\"message\":\"quota exceeded for " + secret + "\"}",
			secret,
		} {
			got := Redact(msg)
			if strings.Contains(got, secret) {
				t.Errorf("Redact(%q) = %q: still contains the secret", msg, got)
			}
			if !strings.Contains(got, redactedMark) {
				t.Errorf("Redact(%q) = %q: no %s marker", msg, got, redactedMark)
			}
		}
	}

	// The whole composite value, and its URL-encoded forms.
	for _, msg := range []string{
		"bad credentials " + fakeCensysID + ":" + fakeCensysSec,
		"Get \"https://x.example/?q=1&who=" + "hunter%40example.org" + "\": EOF",
		"Get \"https://x.example/a/" + "we%2Fird+key=with&chars" + "\": EOF",
		"Get \"https://x.example/?v=" + "we%2Fird%2Bkey%3Dwith%26chars" + "\": EOF",
	} {
		got := Redact(msg)
		for _, leak := range []string{fakeCensysSec, fakeCensysID, "hunter%40example.org", "hunter@", "we%2Fird", "ird+key", "with%26chars"} {
			if strings.Contains(got, leak) {
				t.Errorf("Redact(%q) = %q: leaks %q", msg, got, leak)
			}
		}
	}

	// Short parts and values are left alone: blanking every "abc" or "ab"
	// would shred messages without protecting anything.
	if got := Redact("abc tiny ab, and HTTP 403 from api.example"); got != "abc tiny ab, and HTTP 403 from api.example" {
		t.Errorf("short values must not be redacted, got %q", got)
	}
	// Nothing registered for empty values: ordinary text is untouched.
	if got := Redact("no results; HTTP 429 from crt.sh"); got != "no results; HTTP 429 from crt.sh" {
		t.Errorf("Redact changed a message without secrets: %q", got)
	}
}

// The parameter-name pass works without any registered key: it covers keys
// that were never registered and credentials obtained at run time.
func TestRedactQueryParameters(t *testing.T) {
	resetSecrets(t)
	registerSecrets(nil)

	const s = "S3cr3tV4lue"
	redacted := []string{
		`Get "https://api.shodan.io/dns/domain/example.com?key=` + s + `&page=1": context deadline exceeded`,
		`Get "https://subdomains.whoisxmlapi.com/api/v1?apiKey=` + s + `&domainName=example.com": EOF`,
		`Get "https://api.builtwith.com/v21/api.json?KEY=` + s + `&LOOKUP=example.com": EOF`,
		`Get "https://x.example/?api_key=` + s + `": EOF`,
		`Get "https://api.hunter.how/search?api-key=` + s + `&query=x": EOF`,
		`Get "https://x.example/?q=1&apikey=` + s + `": EOF`,
		`Get "https://x.example/?token=` + s + `#frag": EOF`,
		`Get "https://graph.facebook.com/certificates?fields=domains&access_token=` + s + `&query=x": EOF`,
		`Get "https://graph.facebook.com/oauth/access_token?client_id=123&client_secret=` + s + `&grant_type=client_credentials": EOF`,
		`Get "https://x.example/?secret=` + s + `": EOF`,
		`Get "https://api.subdomain.center/beta/?domain=example.com&auth=` + s + `": EOF`,
		`Get "https://2.intelx.io/phonebook/search?k=` + s + `": EOF`,
		`Get "https://2.intelx.io/phonebook/search/result?k=` + s + `&id=42&limit=10000": EOF`,
		`Get "https://x.example/login?user=bob&password=` + s + `": EOF`,
		`Get "https://fofa.info/api/v1/search/all?full=true&email=` + s + `&key=` + s + `&qbase64=eA==": EOF`,
		`Get "https://x.example/?x-api-key=` + s + `": EOF`,
		`key=` + s,
		`failed (token=` + s + `) while fetching`,
	}
	for _, msg := range redacted {
		got := Redact(msg)
		if strings.Contains(got, s) {
			t.Errorf("Redact(%q) = %q: the value is still there", msg, got)
		}
		if !strings.Contains(got, "="+redactedMark) {
			t.Errorf("Redact(%q) = %q: no =%s", msg, got, redactedMark)
		}
	}

	// The rest of the URL stays readable...
	got := Redact(`Get "https://api.shodan.io/dns/domain/example.com?key=` + s + `&page=3": EOF`)
	if want := `Get "https://api.shodan.io/dns/domain/example.com?key=REDACTED&page=3": EOF`; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// ...and parameters that merely contain those letters are not touched.
	for _, msg := range []string{
		`Get "https://face.racent.com/tool/query_ctlog?keyword=example.com": EOF`,
		`Get "https://web.archive.org/cdx/search/cdx?url=*.example.com/*&output=txt&fl=original&collapse=urlkey": EOF`,
		`Get "https://x.example/?task=42&block=7&q=tokens&domain=example.com": EOF`,
		`dial tcp 192.0.2.1:443: i/o timeout`,
	} {
		if got := Redact(msg); got != msg {
			t.Errorf("Redact changed %q into %q", msg, got)
		}
	}
}

// The stats file stores at most 200 characters of an error. Truncating
// before redacting would cut a key in two and store its first half.
func TestStatsErrorIsRedactedBeforeTruncation(t *testing.T) {
	resetSecrets(t)
	registerSecrets(map[string][]string{"shodan": {fakeShodanKey}})

	c := newStatsCollector()
	// The key straddles the 200-character limit, in a place no parameter
	// name marks.
	prefix := strings.Repeat("x", 190)
	c.record("shodan", "passive", 0, 0, 0, time.Second, errors.New(prefix+fakeShodanKey+" trailing text"))
	// And one in a query parameter, never registered.
	c.record("other", "passive", 0, 0, 0, time.Second, errors.New(`Get "https://x.example/?apikey=NEVERregistered123": EOF`))

	entries := c.finalize()
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{fakeShodanKey, fakeShodanKey[:8], "NEVERregistered123"} {
		if strings.Contains(string(data), leak) {
			t.Fatalf("stats contain %q: %s", leak, data)
		}
	}
	if !strings.Contains(string(data), redactedMark) {
		t.Fatalf("expected the %s marker in %s", redactedMark, data)
	}
}

func TestRedactConfigError(t *testing.T) {
	err := errors.New("yaml: unmarshal errors:\n  line 3: cannot unmarshal !!str `SHODANf...` into []string")
	got := redactConfigError(err)
	if strings.Contains(got, "SHODANf") {
		t.Fatalf("the start of the key is still in %q", got)
	}
	if !strings.Contains(got, "line 3") || !strings.Contains(got, redactedMark) {
		t.Fatalf("the rest of the message should survive: %q", got)
	}
}

// captureStderr returns everything written to os.Stderr (where the logger
// writes) while fn runs.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	var buf strings.Builder
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&buf, r)
	}()
	defer func() {
		os.Stderr = orig
	}()
	fn()
	os.Stderr = orig
	w.Close()
	wg.Wait()
	r.Close()
	return buf.String()
}

// keyInURLSource behaves like the ~17 sources that put their key in the
// request URL and return the client's error as is.
type keyInURLSource struct {
	name string
	url  string
}

func (s keyInURLSource) Name() string         { return s.name }
func (s keyInURLSource) RequiresAPIKey() bool { return true }
func (s keyInURLSource) Search(_ string, c *http.Client) ([]string, error) {
	resp, err := c.Get(s.url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return nil, fmt.Errorf("api error: status=%d body=%s", resp.StatusCode, body)
}

// End to end: a source fails with the key in its URL, the runner retries
// it, logs both failures and records the last one. Neither the log nor the
// stats file may contain the key.
func TestFailingSourcesDoNotLeakKeys(t *testing.T) {
	resetSecrets(t)
	const unregistered = "UNREGISTEREDrunTimeToken42"

	// A local server that is already closed: every request to it fails with
	// "connection refused", and Go puts the full URL in that error.
	closed := httptest.NewServer(http.NotFoundHandler())
	deadURL := closed.URL
	closed.Close()

	// A local server that echoes the key back in an error body.
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"error":"key %s is over quota"}`, r.URL.Query().Get("id"))
	}))
	defer echo.Close()

	keys := map[string][]string{
		"shodan": {fakeShodanKey},
		"censys": {fakeCensysID + ":" + fakeCensysSec},
	}
	srcs := []scraper.Source{
		keyInURLSource{"shodan", deadURL + "/dns/domain/example.test?key=" + fakeShodanKey + "&page=1"},
		keyInURLSource{"pathkey", deadURL + "/v1/" + fakeCensysSec + "/subdomains/example.test"},
		keyInURLSource{"runtime", deadURL + "/certificates?access_token=" + unregistered + "&query=example.test"},
		keyInURLSource{"echo", echo.URL + "/?id=" + fakeCensysID},
	}

	origKeys, origResolve, origDelay := loadAPIKeys, resolveSources, sourceRetryDelay
	loadAPIKeys = func() (map[string][]string, error) { return keys, nil }
	resolveSources = func(map[string][]string) ([]scraper.Source, []sources.SkippedSource) { return srcs, nil }
	sourceRetryDelay = 10 * time.Millisecond
	defer func() { loadAPIKeys, resolveSources, sourceRetryDelay = origKeys, origResolve, origDelay }()

	dir := t.TempDir()
	statsPath := filepath.Join(dir, "stats.json")
	outPath := filepath.Join(dir, "out.txt")

	var runErr error
	logs := captureStderr(t, func() {
		runErr = Run(&Options{Query: "example.test", Timeout: 5, Concurrency: 2, OutputFile: outPath, StatsFile: statsPath})
	})
	if runErr != nil {
		t.Fatalf("Run: %v (failing sources must not fail the run)", runErr)
	}

	stats, err := os.ReadFile(statsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{fakeShodanKey, fakeCensysSec, fakeCensysID, unregistered} {
		if strings.Contains(logs, leak) {
			t.Errorf("the log contains %q:\n%s", leak, logs)
		}
		if strings.Contains(string(stats), leak) {
			t.Errorf("the stats file contains %q:\n%s", leak, stats)
		}
	}

	// The failures themselves are still reported, just without the secrets.
	for _, want := range []string{"[source] shodan failed", "retrying once", "key=" + redactedMark, "access_token=" + redactedMark, "/v1/" + redactedMark + "/subdomains"} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log should contain %q:\n%s", want, logs)
		}
	}
	var file StatsFile
	if err := json.Unmarshal(stats, &file); err != nil {
		t.Fatal(err)
	}
	byName := map[string]*SourceStat{}
	for _, e := range file.Entries {
		byName[e.Source] = e
	}
	for _, name := range []string{"shodan", "pathkey", "runtime", "echo"} {
		e := byName[name]
		if e == nil || e.Status != StatusError || !strings.Contains(e.Error, redactedMark) {
			t.Errorf("stats entry for %s = %+v, want status error with a redacted message", name, e)
		}
	}
}
