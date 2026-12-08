package shodanx

import (
	"fmt"
	"net/http"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/publicsuffix"
)

type Source struct{}

func (s *Source) Name() string {
	return "shodanx"
}

func (s *Source) RequiresAPIKey() bool {
	return false
}

// isRegistrable reports whether name is a registrable domain (example.com,
// example.co.uk), not one of its subdomains.
func isRegistrable(name string) bool {
	root, err := publicsuffix.EffectiveTLDPlusOne(name)
	return err == nil && root == name
}

func (s *Source) Search(query string, client *http.Client) ([]string, error) {
	var results []string

	// shodan.io has a page per registrable domain only. Asked about a
	// subdomain (recursive enumeration), it answered with the registrable
	// domain's labels, which appended to the subdomain made hundreds of
	// names that do not exist (www.api.example.com, mail.api.example.com,
	// ...). The registrable domain's own query already lists every name
	// shodan knows, deep ones included, so a subdomain is not looked up.
	query = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(query)), ".")
	if !isRegistrable(query) {
		return nil, nil
	}

	url := fmt.Sprintf("https://www.shodan.io/domain/%s", query)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return results, nil
	}

	doc, err := html.Parse(resp.Body)
	if err != nil {
		return nil, err
	}

	// Find the <ul id="subdomains"> element
	var subdomainsList *html.Node
	var findSubdomainsList func(*html.Node)
	findSubdomainsList = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "ul" {
			for _, attr := range n.Attr {
				if attr.Key == "id" && attr.Val == "subdomains" {
					subdomainsList = n
					return
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findSubdomainsList(c)
		}
	}
	findSubdomainsList(doc)

	if subdomainsList == nil {
		return results, nil
	}

	// Extract all <li> elements from the subdomains list
	var extractLiText func(*html.Node)
	extractLiText = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "li" {
			var getText func(*html.Node) string
			getText = func(node *html.Node) string {
				if node.Type == html.TextNode {
					return node.Data
				}
				var text string
				for c := node.FirstChild; c != nil; c = c.NextSibling {
					text += getText(c)
				}
				return text
			}

			text := strings.TrimSpace(getText(n))
			if text != "" {
				subdomain := text + "." + query
				results = append(results, subdomain)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			extractLiText(c)
		}
	}
	extractLiText(subdomainsList)

	return results, nil
}
