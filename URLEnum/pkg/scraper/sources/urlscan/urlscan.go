// Package urlscan pulls every page URL urlscan.io has recorded for a domain
// and its subdomains. It works without a key (lower quota); a configured key
// is sent as API-Key for a higher one.
package urlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
)

// maxPages bounds pagination (100 results per page).
const maxPages = 10

type Source struct{ apiKeys []string }

func New(apiKeys []string) *Source { return &Source{apiKeys: apiKeys} }

func (s *Source) Name() string { return "urlscan" }

// RequireAPIKey is false: urlscan's search API answers anonymous requests.
func (s *Source) RequireAPIKey() bool { return false }

func (s *Source) randomKey() string {
	if len(s.apiKeys) == 0 {
		return ""
	}
	return s.apiKeys[rand.Intn(len(s.apiKeys))]
}

type searchResponse struct {
	Results []struct {
		Page struct {
			URL string `json:"url"`
		} `json:"page"`
		Task struct {
			URL string `json:"url"`
		} `json:"task"`
		Sort []any `json:"sort"`
	} `json:"results"`
	HasMore bool `json:"has_more"`
}

func (s *Source) Search(ctx context.Context, query string, client *http.Client) ([]string, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, nil
	}
	var out []string
	searchAfter := ""
	for page := 0; page < maxPages; page++ {
		qs := url.Values{}
		qs.Set("q", fmt.Sprintf("domain:%s", query))
		qs.Set("size", "100")
		if searchAfter != "" {
			qs.Set("search_after", searchAfter)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://urlscan.io/api/v1/search/?"+qs.Encode(), nil)
		if err != nil {
			return out, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
		if key := s.randomKey(); key != "" {
			req.Header.Set("API-Key", key)
		}
		resp, err := client.Do(req)
		if err != nil {
			return out, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return out, fmt.Errorf("urlscan returned HTTP %d", resp.StatusCode)
		}
		var parsed searchResponse
		err = json.NewDecoder(resp.Body).Decode(&parsed)
		resp.Body.Close()
		if err != nil {
			return out, fmt.Errorf("failed to parse JSON: %w", err)
		}
		for _, r := range parsed.Results {
			for _, u := range []string{r.Page.URL, r.Task.URL} {
				if u = strings.TrimSpace(u); u != "" {
					out = append(out, u)
				}
			}
		}
		if !parsed.HasMore || len(parsed.Results) == 0 {
			break
		}
		last := parsed.Results[len(parsed.Results)-1].Sort
		parts := make([]string, 0, len(last))
		for _, v := range last {
			parts = append(parts, fmt.Sprint(v))
		}
		if len(parts) == 0 {
			break
		}
		searchAfter = strings.Join(parts, ",")
	}
	return out, nil
}
