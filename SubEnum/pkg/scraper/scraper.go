package scraper

import (
	"crypto/tls"
	"net/http"
	"os"
	"strings"
	"subenum/internal/config"
	"time"
)

type Source interface {
	Name() string
	Search(query string, client *http.Client) ([]string, error)
	RequiresAPIKey() bool
}

// InsecureTLSEnv is the environment variable that turns certificate
// verification off for the passive sources' API calls.
const InsecureTLSEnv = "SUBENUM_INSECURE_TLS"

// InsecureTLS reports whether SUBENUM_INSECURE_TLS asks for certificate
// verification to be skipped (1, true or yes).
func InsecureTLS() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(InsecureTLSEnv))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// NewSession returns the HTTP client the passive sources use to talk to
// their third-party APIs.
//
// Certificates are verified: these requests carry the API keys, and with
// verification off anyone on the path (a captive portal, a hostile Wi-Fi, a
// compromised proxy) can read them. Set SUBENUM_INSECURE_TLS=1 to get the
// old behaviour back, e.g. behind a TLS-intercepting corporate proxy.
func NewSession(timeout int) *http.Client {
	return &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: InsecureTLS(),
			},
		},
	}
}

// ExtractALLAPIKeys reads config and returns the map of service -> api-keys.
// This returns the top-level `config` mapping from your YAML, which is stored
// in cfg.Config (type map[string][]string).
func ExtractALLAPIKeys() (map[string][]string, error) {
	cfg, err := config.ReadConfig()
	if err != nil {
		return nil, err
	}

	return cfg.Config, nil
}
