package scraper

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/noureldinSAF/AutoHunting/URLEnum/internal/config"
	"gopkg.in/yaml.v3"
)

type Source interface {
	Name() string
	Search(ctx context.Context, query string, client *http.Client) ([]string, error)
	RequireAPIKey() bool
}

// Budgeted is implemented by sources whose Search makes many sequential
// requests for one query (paging through an archive, querying several
// indexes). The runner's -timeout is a per-request timeout; applied to the
// whole Search it would cut such a source off after its first page or two.
// SearchBudget returns how long one Search may take in total, given the
// per-request timeout. Each request is still bounded by the client's own
// Timeout.
type Budgeted interface {
	SearchBudget(perRequest time.Duration) time.Duration
}

// insecureTLSEnv turns certificate verification off for the passive
// sources. It exists for a TLS-intercepting corporate proxy whose CA is not
// in the system store; nothing else should need it.
const insecureTLSEnv = "URLENUM_INSECURE_TLS"

// NewSession returns the HTTP client the passive sources use to talk to
// third-party APIs (web.archive.org, Common Crawl, urlscan, OTX,
// VirusTotal). It deliberately is NOT the netx target client: these hosts
// are not the target, so they must not receive the target's extra headers,
// rate limit, proxy or host overrides -- and, unlike a forgotten staging
// host, an API endpoint with an invalid certificate is an attack or a
// misconfiguration, not something to click through. API keys travel over
// these connections, so certificates are verified unless
// URLENUM_INSECURE_TLS=1 is set.
func NewSession(timeout int) *http.Client {
	tr := &http.Transport{
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	}
	if insecureTLS() {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Timeout:   time.Duration(timeout) * time.Second,
		Transport: tr,
	}
}

func insecureTLS() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(insecureTLSEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ExtractALLAPIKeys returns URLEnum's own config.yaml keys, merged with
// the keys of the shared config named by $AUTOHUNTING_SHARED_CONFIG (oneClick
// points it at SubEnum's config.yaml, so a virustotal/alienvault/urlscan key
// configured once there is used by both tools). URLEnum's own keys win for
// any source configured in both.
func ExtractALLAPIKeys() (map[string][]string, error) {
	cfg, err := config.ReadConfig()
	if err != nil {
		return nil, err
	}
	keys := map[string][]string{}
	if shared := strings.TrimSpace(os.Getenv("AUTOHUNTING_SHARED_CONFIG")); shared != "" {
		if data, err := os.ReadFile(shared); err == nil {
			var sc struct {
				Config map[string][]string `yaml:"config"`
			}
			if yaml.Unmarshal(data, &sc) == nil {
				for k, v := range sc.Config {
					keys[k] = v
				}
			}
		}
	}
	for k, v := range cfg.Config {
		if len(v) > 0 {
			keys[k] = v
		}
	}
	return keys, nil
}
