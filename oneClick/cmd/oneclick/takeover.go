package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

// Subdomain takeover detection.
//
// A host that points at a third-party service (GitHub Pages, S3, Heroku,
// Azure...) where the resource no longer exists can often be claimed by
// anyone who registers that resource. The signals, after the public
// can-i-take-over-xyz research:
//   - any name in the host's CNAME chain belongs to such a service and the
//     service answers with its "nothing configured here" page;
//   - the chain ends in a name that doesn't exist (dangling): the service
//     lets you register that name (Azure, Elastic Beanstalk...), or the
//     target's whole domain is unregistered and can simply be bought;
//   - a page shows a service's unclaimed-resource message without any CNAME
//     to it (a reverse proxy or CDN in front of a deleted bucket/app);
//   - the zone (or a delegated subdomain) points at name servers that no
//     longer exist or no longer host it, or its MX hosts are gone.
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

// notClaimable are CNAME targets a dangling record cannot be taken over
// through: the provider generates the target name for each account or app
// (nobody can choose it again: SendGrid's u123.wl45.sendgrid.net, Heroku's
// random-words-xyz.herokudns.com, Marketo's 123-abc-456.mktoweb.com), or
// only the zone's owner can attach it (Cloudflare's partial setup). A
// dangling CNAME to one of them is stale DNS to clean up, listed in
// dangling_cnames.txt -- not a takeover lead.
var notClaimable = []struct{ suffix, why string }{
	{"sendgrid.net", "SendGrid generates its branding targets per account"},
	{"herokudns.com", "Heroku generates a random DNS target per custom domain"},
	{"herokussl.com", "Heroku generates a random DNS target per custom domain"},
	{"mktoweb.com", "Marketo landing-page targets belong to the Marketo instance"},
	{"mktossl.com", "Marketo landing-page targets belong to the Marketo instance"},
	{"cdn.cloudflare.net", "a Cloudflare partial-setup target only the zone's owner can attach (verified by TXT record)"},
	{"akamaiedge.net", "Akamai generates edge names per property"},
	{"edgekey.net", "Akamai generates edge names per property"},
	{"edgesuite.net", "Akamai generates edge names per property"},
}

// notClaimableReason says why a dangling CNAME to target cannot be taken
// over ("" when it may be).
func notClaimableReason(target string) string {
	t := strings.TrimSuffix(strings.ToLower(target), ".")
	for _, n := range notClaimable {
		if t == n.suffix || strings.HasSuffix(t, "."+n.suffix) {
			return n.why
		}
	}
	return ""
}

// genericFingerprints are unclaimed-page messages too common to mean
// anything on a host that has no CNAME to the service.
var genericFingerprints = set(
	"404 Not Found", "The requested URL was not found on this server.", "Repository not found",
	"project not found", "Company Not Found", "No such app", "Account not found.",
	"Link does not exist", "Not Found - Request ID:", "404: This page could not be found.",
	"Sorry, this page is no longer available.", "Do you want to register",
	"The page you are looking for doesn't exist or has been moved.",
	"Trying to access your account?", "Please renew your subscription",
	"We could not find what you're looking for.", "There is no such company",
	"It looks like you may have taken a wrong turn somewhere.", "Help Center Closed",
	"The page you were looking for does not exist.", "404 Blog is not found",
)

var takeoverMu sync.RWMutex

// matchService returns the service a CNAME target belongs to, if any.
// Suffixes match on a label boundary ("x.github.io" matches "github.io",
// "notgithub.io" doesn't); a pattern that starts with "." or names a
// fragment like "s3-website" may appear anywhere in the name.
func matchService(cname string) *takeoverService {
	cname = strings.TrimSuffix(strings.ToLower(cname), ".")
	takeoverMu.RLock()
	defer takeoverMu.RUnlock()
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

// matchAnyFingerprint looks for the unclaimed-resource page of any service,
// using only messages specific enough to stand on their own.
func matchAnyFingerprint(body string) (service, fp string) {
	takeoverMu.RLock()
	defer takeoverMu.RUnlock()
	for i := range takeoverServices {
		for _, f := range takeoverServices[i].Fingerprints {
			if _, generic := genericFingerprints[f]; generic || len(f) < 12 {
				continue
			}
			if strings.Contains(body, f) {
				return takeoverServices[i].Name, f
			}
		}
	}
	return "", ""
}

// takeoverInspector builds the probe's body inspector: for a host whose
// CNAME chain names a known service any of that service's messages counts;
// for every other host only the specific ones do.
func takeoverInspector(chainOf func(host string) []string) func(host string, body []byte) (string, string) {
	return func(host string, body []byte) (string, string) {
		b := string(body)
		for _, hop := range chainOf(host) {
			if svc := matchService(hop); svc != nil {
				if fp := matchFingerprint(svc, b); fp != "" {
					return svc.Name, fp
				}
			}
		}
		return matchAnyFingerprint(b)
	}
}

const takeoverFingerprintsURL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"

// loadTakeoverFingerprints merges the community-maintained
// can-i-take-over-xyz list into the built-in services, so new services are
// covered without a code change. The list is cached for a week in cacheDir;
// a stale copy is used when it can't be refreshed. Returns how many
// services/fingerprints were added.
func loadTakeoverFingerprints(cacheDir string) (int, error) {
	path := filepath.Join(cacheDir, "takeover_fingerprints.json")
	var data []byte
	if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) < 7*24*time.Hour {
		data, _ = os.ReadFile(path)
	}
	var fetchErr error
	if len(data) == 0 {
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Get(takeoverFingerprintsURL)
		if err != nil {
			fetchErr = err
		} else {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			switch {
			case resp.StatusCode != http.StatusOK:
				fetchErr = fmt.Errorf("unexpected status %s", resp.Status)
			case rerr != nil:
				fetchErr = rerr
			default:
				data = body
				if err := os.MkdirAll(cacheDir, 0o755); err == nil {
					_ = writeFileAtomic(path, body)
				}
			}
		}
		if len(data) == 0 {
			data, _ = os.ReadFile(path) // stale copy, if any
		}
	}
	if len(data) == 0 {
		return 0, fetchErr
	}
	n, err := mergeTakeoverFingerprints(data)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func mergeTakeoverFingerprints(data []byte) (int, error) {
	var entries []struct {
		CNAME       []string `json:"cname"`
		Fingerprint string   `json:"fingerprint"`
		NXDOMAIN    bool     `json:"nxdomain"`
		Service     string   `json:"service"`
		Vulnerable  bool     `json:"vulnerable"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return 0, err
	}
	takeoverMu.Lock()
	defer takeoverMu.Unlock()
	added := 0
	for _, e := range entries {
		if !e.Vulnerable || strings.TrimSpace(e.Service) == "" {
			continue
		}
		fp := strings.TrimSpace(e.Fingerprint)
		if strings.EqualFold(fp, "NXDOMAIN") {
			fp = ""
		}
		var cnames []string
		for _, c := range e.CNAME {
			if c = strings.Trim(strings.ToLower(strings.TrimSpace(c)), "."); c != "" {
				cnames = append(cnames, c)
			}
		}
		// Same service as a built-in one (shares a CNAME pattern or the
		// name): add what is new to it.
		target := -1
		for i := range takeoverServices {
			if strings.EqualFold(takeoverServices[i].Name, e.Service) {
				target = i
				break
			}
			for _, c := range cnames {
				if containsStr(takeoverServices[i].CNAMEs, c) {
					target = i
				}
			}
		}
		if target < 0 {
			if len(cnames) == 0 && fp == "" {
				continue
			}
			svc := takeoverService{Name: e.Service, CNAMEs: cnames, NXDOMAIN: e.NXDOMAIN}
			if fp != "" {
				svc.Fingerprints = []string{fp}
			}
			takeoverServices = append(takeoverServices, svc)
			added++
			continue
		}
		svc := &takeoverServices[target]
		for _, c := range cnames {
			if !containsStr(svc.CNAMEs, c) {
				svc.CNAMEs = append(svc.CNAMEs, c)
				added++
			}
		}
		if fp != "" && !containsStr(svc.Fingerprints, fp) {
			svc.Fingerprints = append(svc.Fingerprints, fp)
			added++
		}
		if e.NXDOMAIN {
			svc.NXDOMAIN = true
		}
	}
	return added, nil
}

// takeoverInput is everything the takeover check looks at.
type takeoverInput struct {
	DNS      []hostDNS
	Probes   []probeResult
	Zones    map[string]zoneInfo
	Resolver *dnsResolver
}

// checkTakeovers returns the takeover candidates (takeovers.txt) and every
// dangling CNAME, known service or not (dangling_cnames.txt).
// A done ctx (the stage was skipped) stops it from starting more lookups;
// what was found so far is returned.
func checkTakeovers(ctx context.Context, in takeoverInput, concurrency int) (candidates, dangling []string) {
	r := in.Resolver
	if r == nil {
		r = newDNSResolver("")
	}
	if concurrency < 20 {
		concurrency = 20
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, concurrency)
	)
	add := func(cand, dang string) {
		mu.Lock()
		if cand != "" {
			candidates = append(candidates, cand)
		}
		if dang != "" {
			dangling = append(dangling, dang)
		}
		mu.Unlock()
	}
	run := func(f func()) {
		if ctx.Err() != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			f()
		}()
	}

	// Unclaimed-resource pages seen by the HTTP probe, per host.
	type pageHit struct{ service, fp, url string }
	pages := map[string]pageHit{}
	for _, p := range in.Probes {
		if p.Takeover != "" {
			if _, dup := pages[p.hostname()]; !dup {
				pages[p.hostname()] = pageHit{p.Takeover, p.TakeoverFP, p.URL}
			}
		}
	}

	seenHost := map[string]struct{}{}
	for _, d := range in.DNS {
		d := d
		seenHost[d.Host] = struct{}{}
		chain := d.Chain
		if len(chain) == 0 && d.CNAME != "" {
			chain = []string{d.CNAME}
		}
		arrow := d.Host
		if len(chain) > 0 {
			arrow += " -> " + strings.Join(chain, " -> ")
		}

		if hit, ok := pages[d.Host]; ok {
			viaCNAME := false
			for _, hop := range chain {
				if svc := matchService(hop); svc != nil && svc.Name == hit.service {
					viaCNAME = true
				}
			}
			if viaCNAME {
				add(fmt.Sprintf("[HIGH] %s  (%s: unclaimed-resource page %q at %s)", arrow, hit.service, hit.fp, hit.url), "")
			} else {
				add(fmt.Sprintf("[MEDIUM] %s  (%s's unclaimed-resource page %q at %s, without a CNAME to it -- probably proxied to a deleted resource)", arrow, hit.service, hit.fp, hit.url), "")
			}
		}

		if d.Dangling && len(chain) > 0 {
			run(func() {
				dead := chain[len(chain)-1]
				svc := matchService(dead)
				for _, hop := range chain {
					if svc == nil {
						svc = matchService(hop)
					}
				}
				svcName := "unknown service"
				if svc != nil {
					svcName = svc.Name
				}
				dang := fmt.Sprintf("%s  [CNAME target NXDOMAIN, %s]", arrow, svcName)
				var cand string
				switch why := notClaimableReason(dead); {
				case why != "":
					dang = fmt.Sprintf("%s  [CNAME target NXDOMAIN, not claimable: %s]", arrow, why)
				case svc != nil && svc.NXDOMAIN:
					cand = fmt.Sprintf("[HIGH] %s  (%s: dangling CNAME, target can be registered)", arrow, svc.Name)
				case domainUnregistered(r, dead):
					reg, _ := publicsuffix.EffectiveTLDPlusOne(dead)
					cand = fmt.Sprintf("[HIGH] %s  (dangling CNAME and the domain %s does not exist -- register it to control this host)", arrow, reg)
				case svc != nil:
					cand = fmt.Sprintf("[MEDIUM] %s  (dangling CNAME to %s -- check whether the resource name can be claimed again)", arrow, svc.Name)
				default:
					cand = fmt.Sprintf("[MEDIUM] %s  (dangling CNAME to an unrecognized service -- check if the target name can be registered)", arrow)
				}
				add(cand, dang)
			})
		}

		// A subdomain delegated to name servers that are gone or no longer
		// host the zone.
		if d.ServFail {
			run(func() {
				for _, c := range checkDelegation(r, d.Host) {
					add(c, "")
				}
			})
		}
	}

	roots := make([]string, 0, len(in.Zones))
	for root := range in.Zones {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	for _, root := range roots {
		root, zi := root, in.Zones[root]
		for _, ns := range zi.NS {
			ns := ns
			run(func() {
				if !r.nameExists(ns) {
					sev, why := "MEDIUM", "does not resolve"
					if domainUnregistered(r, ns) {
						reg, _ := publicsuffix.EffectiveTLDPlusOne(ns)
						sev, why = "HIGH", "does not resolve and its domain "+reg+" does not exist -- registering it gives control of the whole zone"
					}
					add(fmt.Sprintf("[%s] %s NS %s  (name server %s)", sev, root, ns, why), "")
				}
			})
		}
		for _, mx := range zi.MX {
			mx := mx
			run(func() {
				if mx != "" && mx != "." && !r.nameExists(mx) {
					sev, why := "LOW", "does not resolve"
					if domainUnregistered(r, mx) {
						reg, _ := publicsuffix.EffectiveTLDPlusOne(mx)
						sev, why = "HIGH", "does not resolve and its domain "+reg+" does not exist -- registering it receives mail for "+root
					}
					add(fmt.Sprintf("[%s] %s MX %s  (mail host %s)", sev, root, mx, why), "")
				}
			})
		}
	}
	wg.Wait()

	// Pages seen on hosts that have no DNS entry of their own (vhosts).
	for host, hit := range pages {
		if _, ok := seenHost[host]; !ok {
			candidates = append(candidates, fmt.Sprintf("[MEDIUM] %s  (%s's unclaimed-resource page %q at %s)", host, hit.service, hit.fp, hit.url))
		}
	}
	candidates = uniqueSorted(candidates)
	dangling = uniqueSorted(dangling)
	return candidates, dangling
}

// domainUnregistered reports whether the registrable domain of name does
// not exist at all (no such domain at the registry), i.e. can be bought.
func domainUnregistered(r *dnsResolver, name string) bool {
	reg, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(name, "."))
	if err != nil || reg == "" {
		return false
	}
	// Only when the suffix is a real public suffix: for private suffixes
	// (github.io, azurewebsites.net...) "registrable" means "a resource at
	// that provider", which the service table already covers.
	if suffix, icann := publicsuffix.PublicSuffix(reg); !icann || suffix == reg {
		return false
	}
	_, rcode, err := r.records(reg, dns.TypeNS)
	return err == nil && rcode == dns.RcodeNameError
}

// checkDelegation inspects a name whose resolution fails: if it is
// delegated to name servers that don't exist (or whose domain is
// unregistered), or that refuse to answer for it, the zone can often be
// recreated at the DNS provider by anyone.
func checkDelegation(r *dnsResolver, host string) []string {
	ns, _, err := r.records(host, dns.TypeNS)
	if err != nil || len(ns) == 0 {
		return nil
	}
	var out []string
	var alive []string
	for _, n := range ns {
		if r.nameExists(n) {
			alive = append(alive, n)
			continue
		}
		if domainUnregistered(r, n) {
			reg, _ := publicsuffix.EffectiveTLDPlusOne(n)
			out = append(out, fmt.Sprintf("[HIGH] %s NS %s  (delegated to a name server whose domain %s does not exist -- registering it gives control of %s)", host, n, reg, host))
		} else {
			out = append(out, fmt.Sprintf("[MEDIUM] %s NS %s  (delegated to a name server that does not resolve)", host, n))
		}
	}
	if len(out) == 0 && len(alive) > 0 {
		out = append(out, fmt.Sprintf("[MEDIUM] %s NS %s  (delegated, but the name servers do not answer for it (SERVFAIL) -- if the zone can be created at that DNS provider, the subdomain can be taken over)", host, strings.Join(alive, ",")))
	}
	return out
}
