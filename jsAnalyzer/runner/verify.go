package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
)

// Optional verification (-verify): for token types whose vendor has a
// read-only "who am I" endpoint, ask it once per distinct value whether the
// token is live. Nothing here changes state at the vendor: every call is an
// identity lookup. Webhook URLs, for instance, are never verified, because
// the only way to test one is to post a message.

// verifyProvider describes how one token type is checked.
type verifyProvider struct {
	ID      string         // key in AnalyzeOptions.VerifyBaseURLs
	Base    string         // default API base URL
	Match   *regexp.Regexp // the whole value must match
	Request func(ctx context.Context, base, token string) (*http.Request, error)
	// Judge maps the response to a verdict; nil means "200 valid, 401 invalid".
	Judge func(status int, body []byte) string
}

func bearerGET(path string) func(ctx context.Context, base, token string) (*http.Request, error) {
	return func(ctx context.Context, base, token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return req, nil
	}
}

var verifyProviders = []verifyProvider{
	{
		ID: "github", Base: "https://api.github.com",
		Match: regexp.MustCompile(`^(?:gh[pous]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{20,255})$`),
		Request: func(ctx context.Context, base, token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/user", nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "token "+token)
			req.Header.Set("Accept", "application/vnd.github+json")
			return req, nil
		},
	},
	{
		ID: "gitlab", Base: "https://gitlab.com",
		Match: regexp.MustCompile(`^glpat-[A-Za-z0-9_.-]{20,}$`),
		Request: func(ctx context.Context, base, token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v4/user", nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("PRIVATE-TOKEN", token)
			return req, nil
		},
	},
	{
		// auth.test is Slack's identity check; it is a POST but changes nothing.
		ID: "slack", Base: "https://slack.com",
		Match: regexp.MustCompile(`^xox[abprs]-[A-Za-z0-9-]{10,}$`),
		Request: func(ctx context.Context, base, token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/auth.test", nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return req, nil
		},
		Judge: func(status int, body []byte) string {
			if status != http.StatusOK {
				return VerifiedError
			}
			var r struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal(body, &r); err != nil {
				return VerifiedError
			}
			if r.OK {
				return VerifiedValid
			}
			switch r.Error {
			case "invalid_auth", "not_authed", "token_revoked", "token_expired", "account_inactive", "user_removed_from_team":
				return VerifiedInvalid
			}
			return VerifiedError
		},
	},
	{
		ID: "stripe", Base: "https://api.stripe.com",
		Match: regexp.MustCompile(`^[sr]k_(?:live|test)_[A-Za-z0-9]{16,}$`),
		Request: func(ctx context.Context, base, token string) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/account", nil)
			if err != nil {
				return nil, err
			}
			req.SetBasicAuth(token, "")
			return req, nil
		},
		Judge: func(status int, _ []byte) string {
			switch status {
			case http.StatusOK, http.StatusForbidden:
				// 403: the key authenticated but (a restricted key) may not
				// read the account. Stripe answers 401 for an unknown key.
				return VerifiedValid
			case http.StatusUnauthorized:
				return VerifiedInvalid
			}
			return VerifiedError
		},
	},
	{
		ID: "sendgrid", Base: "https://api.sendgrid.com",
		Match:   regexp.MustCompile(`^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$`),
		Request: bearerGET("/v3/scopes"),
	},
	{
		ID: "digitalocean", Base: "https://api.digitalocean.com",
		Match:   regexp.MustCompile(`^dop_v1_[a-f0-9]{64}$`),
		Request: bearerGET("/v2/account"),
	},
	{
		ID: "npm", Base: "https://registry.npmjs.org",
		Match:   regexp.MustCompile(`^npm_[A-Za-z0-9]{36}$`),
		Request: bearerGET("/-/whoami"),
	},
	{
		ID: "telegram", Base: "https://api.telegram.org",
		Match: regexp.MustCompile(`^[0-9]{6,12}:AA[A-Za-z0-9_-]{33}$`),
		Request: func(ctx context.Context, base, token string) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, base+"/bot"+token+"/getMe", nil)
		},
		Judge: func(status int, _ []byte) string {
			switch status {
			case http.StatusOK:
				return VerifiedValid
			case http.StatusUnauthorized, http.StatusNotFound:
				return VerifiedInvalid
			}
			return VerifiedError
		},
	},
	{
		ID: "huggingface", Base: "https://huggingface.co",
		Match:   regexp.MustCompile(`^hf_[A-Za-z0-9]{30,}$`),
		Request: bearerGET("/api/whoami-v2"),
	},
}

func judgeDefault(status int, _ []byte) string {
	switch status {
	case http.StatusOK:
		return VerifiedValid
	case http.StatusUnauthorized:
		return VerifiedInvalid
	}
	return VerifiedError
}

const verifyConcurrency = 4

// verifier checks tokens, once per distinct value.
type verifier struct {
	client *http.Client
	bases  map[string]string
	slots  chan struct{}

	mu    sync.Mutex
	cache map[string]*verifyEntry
}

type verifyEntry struct {
	once   sync.Once
	status string
}

func newVerifier(opts AnalyzeOptions) *verifier {
	timeout := effectiveTimeout(opts.Timeout)
	if timeout > 20*time.Second {
		timeout = 20 * time.Second
	}
	client := newPlainClient(timeout) // certificate verification stays on
	// A redirect would carry the token (in the URL for Telegram, in a
	// custom header for GitLab) to wherever it points: do not follow.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &verifier{
		client: client,
		bases:  opts.VerifyBaseURLs,
		slots:  make(chan struct{}, verifyConcurrency),
		cache:  map[string]*verifyEntry{},
	}
}

func providerFor(value string) *verifyProvider {
	for i := range verifyProviders {
		if verifyProviders[i].Match.MatchString(value) {
			return &verifyProviders[i]
		}
	}
	return nil
}

// verify returns "" when the value is not of a supported type, else
// "valid", "invalid" or "error". A value is checked once; later calls get
// the cached verdict.
func (v *verifier) verify(ctx context.Context, value string) string {
	p := providerFor(value)
	if p == nil {
		return ""
	}
	key := p.ID + "\x00" + value
	v.mu.Lock()
	e := v.cache[key]
	if e == nil {
		e = &verifyEntry{}
		v.cache[key] = e
	}
	v.mu.Unlock()
	e.once.Do(func() {
		status, err := v.check(ctx, p, value)
		if err != nil {
			// err is redacted: it never contains the token.
			logify.Errorf("verify: %s token could not be checked: %v", p.ID, err)
		}
		e.status = status
	})
	return e.status
}

// check makes the one identity call. The returned error never contains the
// token: client errors quote the request URL (Telegram's holds the token)
// so the cause is unwrapped and the token is cut out of what remains.
func (v *verifier) check(ctx context.Context, p *verifyProvider, token string) (string, error) {
	select {
	case v.slots <- struct{}{}:
	case <-ctx.Done():
		return VerifiedError, redactError(ctx.Err(), token)
	}
	defer func() { <-v.slots }()

	base := p.Base
	if b := v.bases[p.ID]; b != "" {
		base = strings.TrimRight(b, "/")
	}
	req, err := p.Request(ctx, base, token)
	if err != nil {
		return VerifiedError, redactError(err, token)
	}
	req.Header.Set("User-Agent", thirdPartyUserAgent)
	resp, err := v.client.Do(req)
	if err != nil {
		return VerifiedError, redactError(err, token)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	judge := p.Judge
	if judge == nil {
		judge = judgeDefault
	}
	status := judge(resp.StatusCode, body)
	if status == VerifiedError {
		return status, fmt.Errorf("unexpected answer (HTTP %d)", resp.StatusCode)
	}
	return status, nil
}

// redactError returns err without the request URL and without the token.
func redactError(err error, token string) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err
	}
	msg := err.Error()
	for _, t := range []string{token, url.QueryEscape(token), url.PathEscape(token)} {
		if t != "" {
			msg = strings.ReplaceAll(msg, t, "[redacted]")
		}
	}
	return errors.New(msg)
}
