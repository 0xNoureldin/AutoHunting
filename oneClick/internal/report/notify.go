package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	notifyTimeout = 15 * time.Second
	// notifyMaxLen keeps the message under Discord's 2000-character limit
	// (the smallest of the supported services).
	notifyMaxLen = 1900
	ellipsis     = "…"
)

// notifyClient is deliberately not netx: a webhook is a third-party API, so
// certificates are verified (TLSClientConfig is left alone) and the target
// headers, proxy and resolve overrides do not apply. Redirects are not
// followed: a webhook endpoint that redirects is misconfigured, and
// following it would send the message somewhere else.
var notifyClient = &http.Client{
	Timeout: notifyTimeout,
	Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Notify posts title and body to an incoming webhook. The JSON payload
// carries the message as both "text" (Slack, Mattermost, Google Chat) and
// "content" (Discord); it is cut to 1900 characters, ending in an ellipsis
// when cut. Any reply outside 2xx is an error.
//
// The webhook URL is a credential: it never appears in a returned error.
func Notify(ctx context.Context, webhookURL, title, body string) error {
	webhookURL = strings.TrimSpace(webhookURL)
	if webhookURL == "" {
		return errors.New("report: notify: no webhook URL")
	}
	u, err := url.Parse(webhookURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("report: notify: the webhook URL is not a valid http(s) URL")
	}
	text := notifyText(title, body)
	if text == "" {
		return errors.New("report: notify: nothing to send (empty title and body)")
	}
	payload, err := json.Marshal(notifyPayload(u.Hostname(), text))
	if err != nil {
		return fmt.Errorf("report: notify: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()
	secret := secretParts(webhookURL, u)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return notifyError(err, secret)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := notifyClient.Do(req)
	if err != nil {
		return notifyError(err, secret)
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := "report: notify: the webhook replied " + resp.Status
		if r := strings.Join(strings.Fields(string(reply)), " "); r != "" {
			if len(r) > 200 {
				r = r[:200] + ellipsis
			}
			msg += ": " + r
		}
		return errors.New(redact(msg, secret))
	}
	return nil
}

// webhookPayload is the one body all supported services accept.
type webhookPayload struct {
	Text    string `json:"text"`
	Content string `json:"content,omitempty"`
}

// notifyPayload builds the payload for the webhook's host. Every service
// gets both fields except Google Chat, whose API rejects a message with a
// field it does not know ("content") instead of ignoring it.
func notifyPayload(host, text string) webhookPayload {
	p := webhookPayload{Text: text, Content: text}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "chat.googleapis.com") {
		p.Content = ""
	}
	return p
}

// notifyText joins title and body and cuts the result to notifyMaxLen.
func notifyText(title, body string) string {
	title, body = strings.TrimSpace(title), strings.TrimSpace(body)
	text := title
	if title != "" && body != "" {
		text += "\n"
	}
	return truncate(text+body, notifyMaxLen)
}

// truncate cuts s to at most limit characters, the last one being an
// ellipsis when something was cut. Characters are counted as UTF-16 code
// units, which is how the strictest receiver (Discord) counts them, so the
// result is never longer than limit runes either.
func truncate(s string, limit int) string {
	if units(s) <= limit {
		return s
	}
	n := 0
	for i, r := range s {
		w := runeUnits(r)
		if n+w > limit-1 {
			return strings.TrimRightFunc(s[:i], unicode.IsSpace) + ellipsis
		}
		n += w
	}
	return s
}

func units(s string) int {
	n := 0
	for _, r := range s {
		n += runeUnits(r)
	}
	return n
}

func runeUnits(r rune) int {
	if r >= 0x10000 {
		return 2
	}
	return 1
}

// notifyError turns a transport error into one that does not name the
// webhook: *url.Error (what http.Client returns) carries the full URL, so
// only its cause is kept.
func notifyError(err error, secret []string) error {
	var ue *url.Error
	for errors.As(err, &ue) {
		err = ue.Err
	}
	out := fmt.Errorf("report: notify: %w", err)
	if clean := redact(out.Error(), secret); clean != out.Error() {
		// The cause itself quotes part of the URL: give up the error
		// chain rather than the secret.
		return errors.New(clean)
	}
	return out
}

// secretParts lists the forms of the webhook URL that must not leak: the
// URL as given and as Go re-encodes it, and the parts that hold the token
// (path, query, userinfo). Longest first, so a part is not replaced inside
// a longer one.
func secretParts(raw string, u *url.URL) []string {
	parts := []string{raw, u.String(), u.RequestURI(), u.EscapedPath(), u.Path, u.RawQuery}
	if u.User != nil {
		parts = append(parts, u.User.String())
		if pw, ok := u.User.Password(); ok {
			parts = append(parts, pw)
		}
	}
	var out []string
	for _, p := range parts {
		if len(p) > 1 { // "" and "/" are not secrets
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

func redact(msg string, secret []string) string {
	for _, s := range secret {
		msg = strings.ReplaceAll(msg, s, "[webhook]")
	}
	return msg
}
