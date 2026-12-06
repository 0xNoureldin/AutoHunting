// Package alienvault pulls the URLs AlienVault OTX has observed for a domain
// (url_list). OTX requires a (free) API key for this endpoint.
package alienvault

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
)

// maxPages bounds pagination (500 URLs per page).
const maxPages = 40

type Source struct{ apiKeys []string }

func New(apiKeys []string) *Source { return &Source{apiKeys: apiKeys} }

func (s *Source) Name() string        { return "alienvault" }
func (s *Source) RequireAPIKey() bool { return true }

type urlListResponse struct {
	URLList []struct {
		URL string `json:"url"`
	} `json:"url_list"`
	HasNext bool `json:"has_next"`
}

func (s *Source) Search(ctx context.Context, query string, client *http.Client) ([]string, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, nil
	}
	if len(s.apiKeys) == 0 {
		return nil, fmt.Errorf("no API key for alienvault")
	}
	key := s.apiKeys[rand.Intn(len(s.apiKeys))]

	var out []string
	for page := 1; page <= maxPages; page++ {
		u := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=500&page=%d", query, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return out, err
		}
		req.Header.Set("X-OTX-API-KEY", key)
		resp, err := client.Do(req)
		if err != nil {
			return out, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return out, fmt.Errorf("otx returned HTTP %d", resp.StatusCode)
		}
		var parsed urlListResponse
		err = json.NewDecoder(resp.Body).Decode(&parsed)
		resp.Body.Close()
		if err != nil {
			return out, fmt.Errorf("failed to parse JSON: %w", err)
		}
		for _, e := range parsed.URLList {
			if v := strings.TrimSpace(e.URL); v != "" {
				out = append(out, v)
			}
		}
		if !parsed.HasNext || len(parsed.URLList) == 0 {
			break
		}
	}
	return out, nil
}
