package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Subdomain takeover detection.
//
// A host whose CNAME points at a third-party service (GitHub Pages, S3,
// Heroku, Azure...) where the target resource no longer exists can often be
// claimed by anyone who registers that resource. Two signals, both from the
// public can-i-take-over-xyz research:
//   - the CNAME target itself is NXDOMAIN (dangling) and the service lets
//     you register that name (Azure, Elastic Beanstalk...);
//   - the service answers for the host with its "nothing configured here"
//     page (GitHub Pages' "There isn't a GitHub Pages site here.", S3's
//     NoSuchBucket...).
// Every hit is a lead to confirm by hand, not a confirmed vulnerability.

type takeoverService struct {
	Name string
	// CNAMEs are suffixes of the CNAME target that identify the service.
	CNAMEs []string
	// Fingerprints are body substrings of the service's "unclaimed" page.
	Fingerprints []string
	// NXDOMAIN marks services where a dangling (NXDOMAIN) CNAME target is
	// itself enough: the name can be registered.
	NXDOMAIN bool
}

var takeoverServices = []takeoverService{
	{Name: "AWS S3", CNAMEs: []string{"s3.amazonaws.com", "s3-website", ".s3.", "s3-external-1.amazonaws.com"}, Fingerprints: []string{"NoSuchBucket", "The specified bucket does not exist"}},
	{Name: "AWS Elastic Beanstalk", CNAMEs: []string{"elasticbeanstalk.com"}, NXDOMAIN: true},
	{Name: "Microsoft Azure", CNAMEs: []string{"azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net", "azureedge.net", "azure-api.net", "azurecontainer.io", "database.windows.net", "azurehdinsight.net", "azurefd.net", "servicebus.windows.net", "search.windows.net", "redis.cache.windows.net", "azurestaticapps.net", "vo.msecnd.net"}, NXDOMAIN: true},
	{Name: "GitHub Pages", CNAMEs: []string{"github.io"}, Fingerprints: []string{"There isn't a GitHub Pages site here."}},
	{Name: "Heroku", CNAMEs: []string{"herokuapp.com", "herokudns.com", "herokussl.com"}, Fingerprints: []string{"No such app", "herokucdn.com/error-pages/no-such-app.html"}},
	{Name: "Shopify", CNAMEs: []string{"myshopify.com"}, Fingerprints: []string{"Sorry, this shop is currently unavailable.", "Only one step left!"}},
	{Name: "Tumblr", CNAMEs: []string{"domains.tumblr.com"}, Fingerprints: []string{"Whatever you were looking for doesn't currently exist at this address"}},
	{Name: "Ghost", CNAMEs: []string{"ghost.io"}, Fingerprints: []string{"The thing you were looking for is no longer here, or never was"}},
	{Name: "Pantheon", CNAMEs: []string{"pantheonsite.io"}, Fingerprints: []string{"The gods are wise, but do not know of the site which you seek."}},
	{Name: "Surge.sh", CNAMEs: []string{"surge.sh"}, Fingerprints: []string{"project not found"}},
	{Name: "Bitbucket", CNAMEs: []string{"bitbucket.io"}, Fingerprints: []string{"Repository not found"}},
	{Name: "Fastly", CNAMEs: []string{"fastly.net"}, Fingerprints: []string{"Fastly error: unknown domain"}},
	{Name: "Zendesk", CNAMEs: []string{"zendesk.com"}, Fingerprints: []string{"Help Center Closed"}},
	{Name: "Help Scout", CNAMEs: []string{"helpscoutdocs.com"}, Fingerprints: []string{"No settings were found for this company:"}},
	{Name: "Helpjuice", CNAMEs: []string{"helpjuice.com"}, Fingerprints: []string{"We could not find what you're looking for."}},
	{Name: "JetBrains YouTrack", CNAMEs: []string{"myjetbrains.com"}, Fingerprints: []string{"is not a registered InCloud YouTrack"}},
	{Name: "Readme.io", CNAMEs: []string{"readme.io"}, Fingerprints: []string{"Project doesnt exist... yet!"}},
	{Name: "Strikingly", CNAMEs: []string{"s.strikinglydns.com"}, Fingerprints: []string{"But if you're looking to build your own website"}},
	{Name: "Uberflip", CNAMEs: []string{"read.uberflip.com"}, Fingerprints: []string{"The URL you've accessed does not provide a hub."}},
	{Name: "Unbounce", CNAMEs: []string{"unbouncepages.com"}, Fingerprints: []string{"The requested URL was not found on this server."}},
	{Name: "Webflow", CNAMEs: []string{"proxy.webflow.com", "proxy-ssl.webflow.com"}, Fingerprints: []string{"The page you are looking for doesn't exist or has been moved."}},
	{Name: "WordPress.com", CNAMEs: []string{"wordpress.com"}, Fingerprints: []string{"Do you want to register"}},
	{Name: "Agile CRM", CNAMEs: []string{"agilecrm.com"}, Fingerprints: []string{"Sorry, this page is no longer available."}},
	{Name: "Canny", CNAMEs: []string{"canny.io"}, Fingerprints: []string{"Company Not Found", "There is no such company"}},
	{Name: "Cargo Collective", CNAMEs: []string{"cargocollective.com"}, Fingerprints: []string{"404 Not Found"}},
	{Name: "Gemfury", CNAMEs: []string{"furyns.com"}, Fingerprints: []string{"404: This page could not be found."}},
	{Name: "LaunchRock", CNAMEs: []string{"launchrock.com"}, Fingerprints: []string{"It looks like you may have taken a wrong turn somewhere."}},
	{Name: "Ngrok", CNAMEs: []string{"ngrok.io", "ngrok-free.app"}, Fingerprints: []string{"ngrok.io not found", "ERR_NGROK_3200"}},
	{Name: "Pingdom", CNAMEs: []string{"stats.pingdom.com"}, Fingerprints: []string{"Sorry, couldn't find the status page"}},
	{Name: "SmartJobBoard", CNAMEs: []string{"smartjobboard.com"}, Fingerprints: []string{"This job board website is either expired or its domain name is invalid."}},
	{Name: "Short.io", CNAMEs: []string{"short.io"}, Fingerprints: []string{"Link does not exist"}},
	{Name: "SurveySparrow", CNAMEs: []string{"surveysparrow.com"}, Fingerprints: []string{"Account not found."}},
	{Name: "Worksites", CNAMEs: []string{"worksites.net"}, Fingerprints: []string{"Hello! Sorry, but the website you’re looking for doesn’t exist."}},
	{Name: "Kinsta", CNAMEs: []string{"kinsta.cloud"}, Fingerprints: []string{"No Site For Domain"}},
	{Name: "Vercel", CNAMEs: []string{"vercel.app", "vercel-dns.com", "now.sh"}, Fingerprints: []string{"DEPLOYMENT_NOT_FOUND"}},
	{Name: "Netlify", CNAMEs: []string{"netlify.app", "netlify.com"}, Fingerprints: []string{"Not Found - Request ID:"}},
	{Name: "Google Cloud Storage", CNAMEs: []string{"storage.googleapis.com", "c.storage.googleapis.com"}, Fingerprints: []string{"NoSuchBucket", "The specified bucket does not exist."}},
	{Name: "DigitalOcean Spaces", CNAMEs: []string{"digitaloceanspaces.com"}, Fingerprints: []string{"NoSuchBucket"}},
	{Name: "Hatena Blog", CNAMEs: []string{"hatenablog.com"}, Fingerprints: []string{"404 Blog is not found"}},
	{Name: "Intercom", CNAMEs: []string{"custom.intercom.help"}, Fingerprints: []string{"This page is reserved for artistic dogs.", "Uh oh. That page doesn't exist."}},
	{Name: "Campaign Monitor", CNAMEs: []string{"createsend.com"}, Fingerprints: []string{"Trying to access your account?"}},
	{Name: "Read the Docs", CNAMEs: []string{"readthedocs.io"}, Fingerprints: []string{"is unknown to Read the Docs"}},
	{Name: "Discourse", CNAMEs: []string{"trydiscourse.com"}, NXDOMAIN: true},
	{Name: "Tilda", CNAMEs: []string{"tilda.ws"}, Fingerprints: []string{"Please renew your subscription"}},
}

// matchService returns the service a CNAME target belongs to, if any.
// Suffixes match on a label boundary ("x.github.io" matches "github.io",
// "notgithub.io" doesn't); a pattern that starts with "." or names a
// fragment like "s3-website" may appear anywhere in the name.
func matchService(cname string) *takeoverService {
	cname = strings.TrimSuffix(strings.ToLower(cname), ".")
	for i := range takeoverServices {
		for _, pat := range takeoverServices[i].CNAMEs {
			fragment := strings.HasPrefix(pat, ".") || !strings.Contains(pat, ".")
			if fragment && strings.Contains(cname, pat) ||
				!fragment && (cname == pat || strings.HasSuffix(cname, "."+pat)) {
				return &takeoverServices[i]
			}
		}
	}
	return nil
}

// matchFingerprint returns the first fingerprint of svc found in body.
func matchFingerprint(svc *takeoverService, body string) string {
	for _, fp := range svc.Fingerprints {
		if strings.Contains(body, fp) {
			return fp
		}
	}
	return ""
}

// checkTakeovers inspects every host with a CNAME and returns the takeover
// candidates (takeovers.txt) and every dangling CNAME, known service or
// not (dangling_cnames.txt).
func checkTakeovers(res []hostDNS, concurrency, timeoutSeconds int) (candidates, dangling []string) {
	timeout := time.Duration(min(max(timeoutSeconds, 1), 10)) * time.Second
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}
	if concurrency < 20 {
		concurrency = 20
	}

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, concurrency)
	)
	for _, r := range res {
		if r.CNAME == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(r hostDNS) {
			defer func() { <-sem; wg.Done() }()
			targetDead := cnameTargetNXDOMAIN(r.CNAME)
			svc := matchService(r.CNAME)

			var cand, dang string
			if targetDead {
				svcName := "unknown service"
				if svc != nil {
					svcName = svc.Name
				}
				dang = fmt.Sprintf("%s -> %s  [CNAME target NXDOMAIN, %s]", r.Host, r.CNAME, svcName)
				if svc != nil && svc.NXDOMAIN {
					cand = fmt.Sprintf("[HIGH] %s -> %s  (%s: dangling CNAME, target can be registered)", r.Host, r.CNAME, svc.Name)
				}
			}
			if cand == "" && svc != nil && len(svc.Fingerprints) > 0 {
				for _, scheme := range []string{"https", "http"} {
					body, ok := fetchBody(client, scheme+"://"+r.Host+"/")
					if !ok {
						continue
					}
					if fp := matchFingerprint(svc, body); fp != "" {
						cand = fmt.Sprintf("[HIGH] %s -> %s  (%s: unclaimed-resource page %q)", r.Host, r.CNAME, svc.Name, fp)
					}
					break
				}
			}
			if cand == "" && targetDead && svc == nil {
				cand = fmt.Sprintf("[MEDIUM] %s -> %s  (dangling CNAME to an unrecognized service -- check if the target name can be registered)", r.Host, r.CNAME)
			}
			mu.Lock()
			if cand != "" {
				candidates = append(candidates, cand)
			}
			if dang != "" {
				dangling = append(dangling, dang)
			}
			mu.Unlock()
		}(r)
	}
	wg.Wait()
	sort.Strings(candidates)
	sort.Strings(dangling)
	return candidates, dangling
}

func cnameTargetNXDOMAIN(target string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, target)
	return err != nil && isNotFound(err)
}

func fetchBody(client *http.Client, u string) (string, bool) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", browserUA)
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", false
	}
	return string(b), true
}
