package abuseipdb

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var (
	liRe    = regexp.MustCompile(`<li>\w.*</li>`)
	liTagRe = regexp.MustCompile(`</?li>`)
)

// isRegistrable reports whether name is a registrable domain (example.com,
// example.co.uk), not one of its subdomains.
func isRegistrable(name string) bool {
	root, err := publicsuffix.EffectiveTLDPlusOne(name)
	return err == nil && root == name
}

type Source struct{}

func (s *Source) Name() string {
	return "abuseipdb"
}

func (s *Source) RequiresAPIKey() bool {
	return false
}

func (s *Source) Search(query string, client *http.Client) ([]string, error) {
	var results []string

	// The whois page lists the registrable domain's subdomain labels,
	// whatever name it is asked about: appended to a subdomain (recursive
	// enumeration) they made names that do not exist. The registrable
	// domain's own query already returns them all.
	query = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(query)), ".")
	if !isRegistrable(query) {
		return nil, nil
	}

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://www.abuseipdb.com/whois/%s", query), nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Cookie", "abuseipdb_session=")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	// Extract subdomains from <li> tags - pattern matches <li>word...</li>
	matches := liRe.FindAllString(string(body), -1)

	for _, match := range matches {
		// Remove <li> and </li> tags
		subdomain := liTagRe.ReplaceAllString(match, "")
		subdomain = subdomain + "." + query
		results = append(results, subdomain)
	}

	return results, nil
}
