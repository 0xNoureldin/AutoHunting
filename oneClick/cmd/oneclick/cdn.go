package main

import (
	"net"
	"strings"
	"sync"
)

// CDN / shared-edge classification.
//
// An address that belongs to a CDN or a shared hosting edge is not the
// target's own server: port-scanning it scans the provider (Cloudflare
// answers on the same dozen ports for every customer), and Host-header
// fuzzing it only exercises the provider's routing. Knowing which hosts
// sit behind one tells the pipeline where a full port scan and vhost
// fuzzing are worth running (the target's own addresses), and which
// hostnames have a hidden origin worth looking for.

// cdnCNAMESuffixes maps a CNAME target suffix to the provider's name.
var cdnCNAMESuffixes = map[string]string{
	"cdn.cloudflare.net":   "Cloudflare",
	"cloudflare.net":       "Cloudflare",
	"cloudfront.net":       "CloudFront",
	"akamaiedge.net":       "Akamai",
	"akamai.net":           "Akamai",
	"akamaized.net":        "Akamai",
	"akamaihd.net":         "Akamai",
	"edgekey.net":          "Akamai",
	"edgesuite.net":        "Akamai",
	"fastly.net":           "Fastly",
	"fastlylb.net":         "Fastly",
	"azureedge.net":        "Azure CDN",
	"azurefd.net":          "Azure Front Door",
	"t-msedge.net":         "Azure Front Door",
	"incapdns.net":         "Imperva",
	"impervadns.net":       "Imperva",
	"sucuri.net":           "Sucuri",
	"stackpathdns.com":     "StackPath",
	"stackpathcdn.com":     "StackPath",
	"llnwd.net":            "Limelight",
	"edgecastcdn.net":      "Edgecast",
	"cdn77.org":            "CDN77",
	"b-cdn.net":            "BunnyCDN",
	"kxcdn.com":            "KeyCDN",
	"gcdn.co":              "G-Core",
	"cachefly.net":         "CacheFly",
	"vercel-dns.com":       "Vercel",
	"vercel.app":           "Vercel",
	"netlify.app":          "Netlify",
	"netlifyglobalcdn.com": "Netlify",
	"github.io":            "GitHub Pages",
	"myshopify.com":        "Shopify",
	"shopify.com":          "Shopify",
	"ghs.googlehosted.com": "Google Sites",
	"wixdns.net":           "Wix",
	"squarespace.com":      "Squarespace",
	"webflow.com":          "Webflow",
	"zendesk.com":          "Zendesk",
	"hubspot.net":          "HubSpot",
	"wpengine.com":         "WP Engine",
	"pantheonsite.io":      "Pantheon",
	"herokudns.com":        "Heroku",
	"herokuapp.com":        "Heroku",
	"ctfassets.net":        "Contentful",
	"edgeone.ai":           "Tencent EdgeOne",
	"alikunlun.com":        "Alibaba CDN",
	"kunlunsl.com":         "Alibaba CDN",
	"cdngslb.com":          "Alibaba CDN",
	"chinacache.net":       "ChinaCache",
	"qiniudns.com":         "Qiniu",
}

// cdnRanges are the providers' published address blocks.
var cdnRanges = map[string][]string{
	"Cloudflare": {
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	},
	"Fastly": {
		"23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
		"103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
		"146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
		"167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
		"185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
		"2a04:4e40::/32", "2a04:4e42::/32",
	},
	"CloudFront": {
		"13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
		"18.64.0.0/14", "18.154.0.0/15", "18.160.0.0/15", "18.164.0.0/15",
		"18.172.0.0/15", "52.84.0.0/15", "52.222.128.0/17", "54.182.0.0/16",
		"54.192.0.0/16", "54.230.0.0/16", "54.239.128.0/18", "54.240.128.0/18",
		"99.84.0.0/16", "99.86.0.0/16", "108.138.0.0/15", "108.156.0.0/14",
		"143.204.0.0/16", "204.246.164.0/22", "204.246.168.0/22",
		"2600:9000::/28",
	},
	"Akamai": {
		"2.16.0.0/13", "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14",
		"23.72.0.0/13", "23.192.0.0/11", "69.192.0.0/16", "72.246.0.0/15",
		"88.221.0.0/16", "92.122.0.0/15", "95.100.0.0/15", "96.6.0.0/15",
		"96.16.0.0/15", "104.64.0.0/10", "173.222.0.0/15", "184.24.0.0/13",
		"184.50.0.0/15", "184.84.0.0/14",
		"2a02:26f0::/29", "2600:1400::/24",
	},
	"Imperva": {
		"199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22",
		"45.64.64.0/22", "185.11.124.0/22", "192.230.64.0/18", "107.154.0.0/16",
		"45.60.0.0/16", "45.223.0.0/16", "131.125.128.0/17",
		"2a02:e980::/29",
	},
	"Sucuri": {
		"192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22",
		"2a02:fe80::/29",
	},
}

var (
	cdnNetsOnce sync.Once
	cdnNets     []cdnNet
)

type cdnNet struct {
	name string
	net  *net.IPNet
}

func loadCDNNets() {
	for name, blocks := range cdnRanges {
		for _, b := range blocks {
			if _, n, err := net.ParseCIDR(b); err == nil {
				cdnNets = append(cdnNets, cdnNet{name, n})
			}
		}
	}
}

// cdnOfIP names the CDN an address belongs to ("" when none is known).
func cdnOfIP(ip string) string {
	cdnNetsOnce.Do(loadCDNNets)
	addr := net.ParseIP(strings.TrimSpace(ip))
	if addr == nil {
		return ""
	}
	for _, c := range cdnNets {
		if c.net.Contains(addr) {
			return c.name
		}
	}
	return ""
}

// cdnOfName names the CDN / shared edge a CNAME target belongs to.
func cdnOfName(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for suffix, provider := range cdnCNAMESuffixes {
		if provider != "" && (name == suffix || strings.HasSuffix(name, "."+suffix)) {
			return provider
		}
	}
	return ""
}

// cdnOf classifies a resolved host: by its CNAME chain first (it names the
// provider even for address blocks that are not listed here), then by its
// addresses. A host with addresses in more than one place is only "behind
// a CDN" when every address is.
func cdnOf(ips, chain []string) string {
	for _, c := range chain {
		if p := cdnOfName(c); p != "" {
			return p
		}
	}
	if len(ips) == 0 {
		return ""
	}
	provider := ""
	for _, ip := range ips {
		p := cdnOfIP(ip)
		if p == "" {
			return ""
		}
		provider = p
	}
	return provider
}
