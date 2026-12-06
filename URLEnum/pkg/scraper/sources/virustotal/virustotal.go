// Package virustotal pulls the URLs VirusTotal has seen for a domain (the v2
// domain report's detected_urls and undetected_urls). Needs an API key.
package virustotal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
)

type Source struct{ apiKeys []string }

func New(apiKeys []string) *Source { return &Source{apiKeys: apiKeys} }

func (s *Source) Name() string        { return "virustotal" }
func (s *Source) RequireAPIKey() bool { return true }

type domainReport struct {
	ResponseCode int    `json:"response_code"`
	VerboseMsg   string `json:"verbose_msg"`
	DetectedURLs []struct {
		URL string `json:"url"`
	} `json:"detected_urls"`
	// Each entry is [url, sha256, positives, total, scan_date].
	UndetectedURLs [][]any `json:"undetected_urls"`
}

func (s *Source) Search(ctx context.Context, query string, client *http.Client) ([]string, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, nil
	}
	if len(s.apiKeys) == 0 {
		return nil, fmt.Errorf("no API key for virustotal")
	}
	qs := url.Values{}
	qs.Set("apikey", s.apiKeys[rand.Intn(len(s.apiKeys))])
	qs.Set("domain", query)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.virustotal.com/vtapi/v2/domain/report?"+qs.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, withoutURL(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("virustotal returned HTTP %d", resp.StatusCode)
	}
	var rep domainReport
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %w", err)
	}
	if rep.ResponseCode == 0 && rep.VerboseMsg != "" && !strings.Contains(strings.ToLower(rep.VerboseMsg), "not found") {
		return nil, fmt.Errorf("virustotal: %s", rep.VerboseMsg)
	}
	var out []string
	for _, d := range rep.DetectedURLs {
		if v := strings.TrimSpace(d.URL); v != "" {
			out = append(out, v)
		}
	}
	for _, row := range rep.UndetectedURLs {
		if len(row) == 0 {
			continue
		}
		if v, ok := row[0].(string); ok && strings.TrimSpace(v) != "" {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out, nil
}

// withoutURL drops the request URL from an HTTP client error. The v2 API
// takes the key as the "apikey" query parameter and Go's *url.Error prints
// the whole URL ("Get \"https://...?apikey=<key>&domain=...\": context
// deadline exceeded"), so the unmodified error would put the key in every
// log line and stats file that reports a failed request.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("virustotal %s request failed: %w", strings.ToLower(ue.Op), ue.Err)
	}
	return err
}
