package report

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const hookPath = "/services/T0000/B0000/s3cr3t-t0k3n"

type hookRequest struct {
	Method, Path, ContentType, UserAgent, BugBounty string
	Body                                            []byte
}

// hookServer records what a webhook receives and answers with status.
func hookServer(t *testing.T, status int, reply string) (*httptest.Server, chan hookRequest) {
	t.Helper()
	got := make(chan hookRequest, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- hookRequest{r.Method, r.URL.RequestURI(), r.Header.Get("Content-Type"), r.Header.Get("User-Agent"), r.Header.Get("X-Bug-Bounty"), body}
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

// noLeak fails when err mentions any part of the webhook URL's secret.
func noLeak(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	for _, s := range append(secrets, hookPath, "s3cr3t", "T0000", "B0000") {
		if strings.Contains(err.Error(), s) {
			t.Errorf("the error leaks %q: %v", s, err)
		}
	}
}

func TestNotifyPayload(t *testing.T) {
	// The target policy must not reach a third-party API.
	netxEnv(t, map[string]string{"AUTOHUNTING_UA": "AutoHunting-Test/1.0", "AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester"})
	srv, got := hookServer(t, http.StatusOK, "ok")

	if err := Notify(context.Background(), srv.URL+hookPath+"?key=abc", "Recon finished: example.com", "subdomains.txt: +12 -3\nurls.txt: +40 -0 <b>&"); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	req := <-got
	if req.Method != http.MethodPost || req.Path != hookPath+"?key=abc" {
		t.Errorf("request = %s %s, want POST %s?key=abc", req.Method, req.Path, hookPath)
	}
	if req.ContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", req.ContentType)
	}
	if req.BugBounty != "" || req.UserAgent == "AutoHunting-Test/1.0" {
		t.Errorf("the webhook received the target headers (User-Agent %q, X-Bug-Bounty %q)", req.UserAgent, req.BugBounty)
	}
	var payload map[string]any
	if err := json.Unmarshal(req.Body, &payload); err != nil {
		t.Fatalf("body is not JSON: %v\n%s", err, req.Body)
	}
	want := "Recon finished: example.com\nsubdomains.txt: +12 -3\nurls.txt: +40 -0 <b>&"
	if payload["text"] != want || payload["content"] != want {
		t.Errorf("payload = %v\nwant text and content = %q", payload, want)
	}
	if len(payload) != 2 {
		t.Errorf("payload has %d fields, want only text and content: %v", len(payload), payload)
	}

	// Title or body alone.
	for _, c := range []struct{ title, body, want string }{
		{"only a title", "", "only a title"},
		{"", "only a body", "only a body"},
		{"  padded  ", "\n body \n", "padded\nbody"},
	} {
		if err := Notify(context.Background(), srv.URL+hookPath, c.title, c.body); err != nil {
			t.Fatalf("Notify(%q, %q): %v", c.title, c.body, err)
		}
		req := <-got
		var p struct{ Text, Content string }
		json.Unmarshal(req.Body, &p)
		if p.Text != c.want || p.Content != c.want {
			t.Errorf("Notify(%q, %q) sent text=%q content=%q, want %q", c.title, c.body, p.Text, p.Content, c.want)
		}
	}

	// Any 2xx is success.
	srv204, got204 := hookServer(t, http.StatusNoContent, "")
	if err := Notify(context.Background(), srv204.URL+hookPath, "t", "b"); err != nil {
		t.Errorf("Notify with a 204 reply: %v", err)
	}
	<-got204
}

func TestNotifyGoogleChatPayload(t *testing.T) {
	// Google Chat rejects fields it does not know, so it only gets "text".
	raw, _ := json.Marshal(notifyPayload("chat.googleapis.com", "hello"))
	if string(raw) != `{"text":"hello"}` {
		t.Errorf("Google Chat payload = %s, want only text", raw)
	}
	for _, host := range []string{"hooks.slack.com", "discord.com", "mattermost.example.com", "127.0.0.1"} {
		raw, _ := json.Marshal(notifyPayload(host, "hello"))
		if string(raw) != `{"text":"hello","content":"hello"}` {
			t.Errorf("%s payload = %s, want text and content", host, raw)
		}
	}
}

func TestNotifyTruncates(t *testing.T) {
	srv, got := hookServer(t, http.StatusOK, "")
	sent := func(title, body string) string {
		t.Helper()
		if err := Notify(context.Background(), srv.URL+hookPath, title, body); err != nil {
			t.Fatalf("Notify: %v", err)
		}
		var p struct{ Text, Content string }
		if err := json.Unmarshal((<-got).Body, &p); err != nil {
			t.Fatal(err)
		}
		if p.Text != p.Content {
			t.Errorf("text and content differ")
		}
		return p.Text
	}

	// Short enough: untouched, no ellipsis. Exactly 1900: untouched.
	if text := sent("title", strings.Repeat("x", 100)); strings.HasSuffix(text, "…") || utf8.RuneCountInString(text) != 106 {
		t.Errorf("a short message was changed: %d characters", utf8.RuneCountInString(text))
	}
	if text := sent("", strings.Repeat("x", 1900)); text != strings.Repeat("x", 1900) {
		t.Errorf("a 1900-character message was changed (%d characters)", utf8.RuneCountInString(text))
	}

	// Too long: 1900 characters, the last one an ellipsis, the start kept.
	text := sent("Recon finished", strings.Repeat("0123456789", 500))
	if n := utf8.RuneCountInString(text); n != 1900 {
		t.Errorf("truncated message has %d characters, want 1900", n)
	}
	if !strings.HasSuffix(text, "…") || !strings.HasPrefix(text, "Recon finished\n0123456789") {
		t.Errorf("truncated message = %.40q ... %q", text, text[len(text)-12:])
	}

	// Multi-byte text is cut between characters, and stays under the limit
	// in the UTF-16 units Discord counts.
	for _, body := range []string{strings.Repeat("é", 3000), strings.Repeat("🔥", 3000), strings.Repeat("a🔥", 1500)} {
		text := sent("", body)
		if !utf8.ValidString(text) || !strings.HasSuffix(text, "…") {
			t.Errorf("bad truncation of %.8q...: valid=%v, ends %q", body, utf8.ValidString(text), text[len(text)-8:])
		}
		if n := len(utf16.Encode([]rune(text))); n > 1900 || n < 1898 {
			t.Errorf("truncated %.8q... to %d UTF-16 units, want 1898..1900", body, n)
		}
	}
}

func TestNotifyErrorsDoNotLeakTheURL(t *testing.T) {
	ctx := context.Background()

	t.Run("non-2xx", func(t *testing.T) {
		for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError, http.StatusBadRequest, http.StatusFound} {
			srv, got := hookServer(t, status, `{"message": "Unknown Webhook"}`)
			err := Notify(ctx, srv.URL+hookPath+"?token=qu3ry-s3cr3t", "t", "b")
			<-got
			noLeak(t, err, "qu3ry", srv.Listener.Addr().String())
			if err != nil && (!strings.Contains(err.Error(), http.StatusText(status)) || !strings.Contains(err.Error(), "Unknown Webhook")) {
				t.Errorf("status %d: the error should carry the status and the reply: %v", status, err)
			}
		}
	})

	t.Run("reply echoes the URL", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "no such hook: http://"+r.Host+r.URL.RequestURI()+" (path "+r.URL.Path+")", http.StatusNotFound)
		}))
		defer srv.Close()
		noLeak(t, Notify(ctx, srv.URL+hookPath+"?token=qu3ry-s3cr3t", "t", "b"), "qu3ry")
	})

	t.Run("connection refused", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		err = Notify(ctx, "http://"+addr+hookPath+"?token=qu3ry-s3cr3t", "t", "b")
		noLeak(t, err, "qu3ry")
		if err != nil && !strings.Contains(err.Error(), "connection refused") {
			t.Errorf("the cause is lost: %v", err)
		}
	})

	t.Run("invalid URL", func(t *testing.T) {
		for _, bad := range []string{
			"http://127.0.0.1:1" + hookPath + "%zz",
			"http://127.0.0.1:99999" + hookPath,
			"http://[::1" + hookPath,
			"hxxps://hooks.example.com" + hookPath,
			"hooks.example.com" + hookPath,
			hookPath,
			"http://\x7f" + hookPath,
			"",
			"   ",
		} {
			noLeak(t, Notify(ctx, bad, "t", "b"))
		}
	})

	t.Run("certificate not trusted", func(t *testing.T) {
		hit := false
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
		srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshake
		srv.StartTLS()
		defer srv.Close()
		err := Notify(ctx, srv.URL+hookPath, "t", "b")
		noLeak(t, err)
		if hit {
			t.Error("the message was sent to a server with an untrusted certificate")
		}
		if err != nil && !strings.Contains(err.Error(), "certificate") {
			t.Errorf("want a certificate error, got: %v", err)
		}
	})

	t.Run("redirect is not followed", func(t *testing.T) {
		elsewhere, got := hookServer(t, http.StatusOK, "")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/moved", http.StatusTemporaryRedirect)
		}))
		defer srv.Close()
		noLeak(t, Notify(ctx, srv.URL+hookPath, "t", "b"))
		select {
		case req := <-got:
			t.Errorf("the message followed a redirect to %s", req.Path)
		default:
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
		defer srv.Close()
		defer close(release)
		cctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := Notify(cctx, srv.URL+hookPath, "t", "b")
		noLeak(t, err)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want it to wrap context.DeadlineExceeded", err)
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("Notify ignored the context for %s", time.Since(start))
		}
	})

	t.Run("nothing to send", func(t *testing.T) {
		srv, got := hookServer(t, http.StatusOK, "")
		noLeak(t, Notify(ctx, srv.URL+hookPath, " ", "\n"))
		select {
		case <-got:
			t.Error("an empty message was sent")
		default:
		}
	})
}

func TestNotifyClientSettings(t *testing.T) {
	if notifyClient.Timeout != 15*time.Second {
		t.Errorf("timeout = %s, want 15s", notifyClient.Timeout)
	}
	tr, ok := notifyClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T", notifyClient.Transport)
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("certificate verification is off for webhooks")
	}
}
