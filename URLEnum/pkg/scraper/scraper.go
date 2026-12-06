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
	//"net"
)

type Source interface {
	Name() string
	Search(ctx context.Context, query string, client *http.Client) ([]string, error)
	RequireAPIKey() bool
}

func NewSession(timeout int) *http.Client {
	return &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
	}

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
