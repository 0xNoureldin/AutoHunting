package report

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	cdplog "github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// A 1x1 PNG, standing in for a screenshot.
const tinyPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

// TestReportInBrowser opens a 5000-host report from disk in a real browser:
// the page's own policy must let its style, script and screenshots through,
// the filter and the tag chips must work, and both colour schemes apply.
func TestReportInBrowser(t *testing.T) {
	chrome := FindChrome()
	if chrome == "" {
		t.Skip("no Chrome/Chromium available")
	}
	d := sampleData()
	d.Hosts = append(d.Hosts, manyHosts(5000)...)
	path, _ := writeReport(t, d)
	shot := filepath.Join(filepath.Dir(path), "screenshots", "admin.example.com_443_https.png")
	img, _ := base64.StdEncoding.DecodeString(tinyPNG)
	if err := os.MkdirAll(filepath.Dir(shot), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shot, img, 0o644); err != nil {
		t.Fatal(err)
	}

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chrome), chromedp.NoSandbox, chromedp.WindowSize(1400, 900))
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancelAlloc()
	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	ctx, cancelTimeout := context.WithTimeout(ctx, 90*time.Second)
	defer cancelTimeout()

	var (
		mu       sync.Mutex
		problems []string
	)
	chromedp.ListenTarget(ctx, func(ev any) {
		mu.Lock()
		defer mu.Unlock()
		switch ev := ev.(type) {
		case *runtime.EventExceptionThrown:
			problems = append(problems, "exception: "+ev.ExceptionDetails.Text)
		case *cdplog.EventEntryAdded:
			// Content-Security-Policy violations arrive here.
			if ev.Entry.Level == cdplog.LevelError || ev.Entry.Level == cdplog.LevelWarning {
				problems = append(problems, fmt.Sprintf("%s: %s", ev.Entry.Source, ev.Entry.Text))
			}
		}
	})

	eval := func(js string, out any) {
		t.Helper()
		if err := chromedp.Run(ctx, chromedp.Evaluate(js, out, func(p *runtime.EvaluateParams) *runtime.EvaluateParams {
			return p.WithAwaitPromise(true)
		})); err != nil {
			t.Fatalf("evaluating %.60q: %v", js, err)
		}
	}
	scheme := func(value string) {
		t.Helper()
		err := chromedp.Run(ctx, emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: value}}))
		if err != nil {
			t.Fatal(err)
		}
	}
	const visible = `document.querySelectorAll('#hosts-table tbody tr:not([hidden])').length`
	const settle = `new Promise(function(done){setTimeout(function(){requestAnimationFrame(function(){requestAnimationFrame(done)})},170)})`

	start := time.Now()
	if err := chromedp.Run(ctx, chromedp.Navigate((&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String())); err != nil {
		t.Fatalf("opening the report: %v", err)
	}
	t.Logf("5005 hosts loaded in %s", time.Since(start).Round(time.Millisecond))

	// The inline style sheet applied, in both colour schemes.
	var bg string
	scheme("light")
	eval(`getComputedStyle(document.body).backgroundColor`, &bg)
	if bg != "rgb(245, 246, 248)" {
		t.Errorf("light background = %s, want rgb(245, 246, 248)", bg)
	}
	scheme("dark")
	eval(`getComputedStyle(document.body).backgroundColor`, &bg)
	if bg != "rgb(14, 17, 22)" {
		t.Errorf("dark background = %s, want rgb(14, 17, 22)", bg)
	}

	// The screenshot next to the report loads, and is lazy.
	var shotInfo string
	eval(`(function(){var i=document.querySelector('.shot img');return i.complete+' '+i.naturalWidth+' '+i.loading})()`, &shotInfo)
	if shotInfo != "true 1 lazy" {
		t.Errorf("screenshot thumbnail (complete, width, loading) = %q, want \"true 1 lazy\"", shotInfo)
	}

	// Text filter.
	var n int
	var label string
	eval(visible, &n)
	if n != 5005 {
		t.Fatalf("%d rows visible before filtering, want 5005", n)
	}
	var took float64
	eval(`(function(){var i=document.getElementById('host-filter');i.value='HOST-0042 nginx';var t=performance.now();i.dispatchEvent(new Event('input'));return `+settle+`.then(function(){return performance.now()-t})})()`, &took)
	t.Logf("filtering 5005 rows took %.0f ms (including the 150 ms typing delay and a repaint)", took)
	if took > 3000 {
		t.Errorf("filtering took %.0f ms: not usable", took)
	}
	eval(visible, &n)
	eval(`document.getElementById('host-count').textContent`, &label)
	if n != 1 || label != "1 of 5,005 hosts" {
		t.Errorf("after filtering on \"HOST-0042 nginx\": %d rows visible, counter %q; want 1, \"1 of 5,005 hosts\"", n, label)
	}

	// Tag chips: every selected tag must be on the row; combined with text.
	clear := `(function(){var i=document.getElementById('host-filter');i.value='';i.dispatchEvent(new Event('input'));return ` + settle + `})()`
	eval(clear, nil)
	click := func(tag string) {
		t.Helper()
		eval(`(function(){document.querySelector('#host-tags .chip[data-tag="`+tag+`"]').click();return `+settle+`})()`, nil)
	}
	wantTag := func(tags ...string) int {
		count := 0
		for _, h := range d.Hosts {
			has := 0
			for _, want := range tags {
				for _, tag := range h.Tags {
					if tag == want {
						has++
						break
					}
				}
			}
			if has == len(tags) {
				count++
			}
		}
		return count
	}
	click("api")
	eval(visible, &n)
	if want := wantTag("api"); n != want {
		t.Errorf("tag api: %d rows visible, want %d", n, want)
	}
	click("dev")
	eval(visible, &n)
	if want := wantTag("api", "dev"); n != want {
		t.Errorf("tags api+dev: %d rows visible, want %d", n, want)
	}
	click("dev")
	click("api")
	eval(visible, &n)
	eval(`document.getElementById('host-count').textContent`, &label)
	if n != 5005 || label != "5,005 hosts" {
		t.Errorf("after clearing the filters: %d rows visible, counter %q", n, label)
	}

	// Screenshot toggle.
	var display string
	eval(`(function(){document.getElementById('host-shots').click();return getComputedStyle(document.querySelector('.shot')).display})()`, &display)
	if display != "none" {
		t.Errorf("thumbnails after unticking Screenshots: display %q, want none", display)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(problems) > 0 {
		t.Errorf("the browser reported problems:\n%s", strings.Join(problems, "\n"))
	}
}
