package sources

import (
	"regexp"
	"strings"

	"subenum/pkg/scraper"
	"subenum/pkg/scraper/sources/abuseipdb"
	"subenum/pkg/scraper/sources/alienvault"
	"subenum/pkg/scraper/sources/anubis"
	"subenum/pkg/scraper/sources/arpsyndicate"
	"subenum/pkg/scraper/sources/bevigil"
	"subenum/pkg/scraper/sources/binaryedge"
	"subenum/pkg/scraper/sources/bufferover"
	"subenum/pkg/scraper/sources/builtwith"
	"subenum/pkg/scraper/sources/c99"
	"subenum/pkg/scraper/sources/censys"
	"subenum/pkg/scraper/sources/certspotter"
	"subenum/pkg/scraper/sources/chaos"
	"subenum/pkg/scraper/sources/chinaz"
	"subenum/pkg/scraper/sources/coderog"
	"subenum/pkg/scraper/sources/commoncrawl"
	"subenum/pkg/scraper/sources/crtsh"
	"subenum/pkg/scraper/sources/cyfare"
	"subenum/pkg/scraper/sources/digitalyama"
	"subenum/pkg/scraper/sources/dnsdb"
	"subenum/pkg/scraper/sources/dnsdumpster"
	"subenum/pkg/scraper/sources/dnsrepo"
	"subenum/pkg/scraper/sources/driftnet"
	"subenum/pkg/scraper/sources/facebook"
	"subenum/pkg/scraper/sources/fofa"
	"subenum/pkg/scraper/sources/fullhunt"
	"subenum/pkg/scraper/sources/github"
	"subenum/pkg/scraper/sources/gitlab"
	"subenum/pkg/scraper/sources/google"
	"subenum/pkg/scraper/sources/hackertarget"
	"subenum/pkg/scraper/sources/hudsonrock"
	"subenum/pkg/scraper/sources/huntermap"
	"subenum/pkg/scraper/sources/intelx"
	"subenum/pkg/scraper/sources/leakix"
	"subenum/pkg/scraper/sources/merklemap"
	"subenum/pkg/scraper/sources/myssl"
	"subenum/pkg/scraper/sources/netlas"
	"subenum/pkg/scraper/sources/odin"
	"subenum/pkg/scraper/sources/onyphe"
	"subenum/pkg/scraper/sources/pugrecon"
	"subenum/pkg/scraper/sources/quake"
	"subenum/pkg/scraper/sources/racent"
	"subenum/pkg/scraper/sources/rapidapi"
	"subenum/pkg/scraper/sources/rapiddns"
	"subenum/pkg/scraper/sources/rapidfinder"
	"subenum/pkg/scraper/sources/rapidscan"
	"subenum/pkg/scraper/sources/reconcloud"
	"subenum/pkg/scraper/sources/redhuntlabs"
	"subenum/pkg/scraper/sources/riddler"
	"subenum/pkg/scraper/sources/robtex"
	"subenum/pkg/scraper/sources/rsecloud"
	"subenum/pkg/scraper/sources/securitytrails"
	"subenum/pkg/scraper/sources/shodan"
	"subenum/pkg/scraper/sources/shodanx"
	"subenum/pkg/scraper/sources/shrewdeye"
	"subenum/pkg/scraper/sources/sitedossier"
	"subenum/pkg/scraper/sources/threatbook"
	"subenum/pkg/scraper/sources/threatcrowd"
	"subenum/pkg/scraper/sources/threatminer"
	"subenum/pkg/scraper/sources/urlscan"
	"subenum/pkg/scraper/sources/virustotal"
	"subenum/pkg/scraper/sources/waybackarchive"
	"subenum/pkg/scraper/sources/whoisxmlapi"
	"subenum/pkg/scraper/sources/windvane"
	"subenum/pkg/scraper/sources/zoomeyeapi"
)

var AllSources = [...]scraper.Source{
	&abuseipdb.Source{},
	&alienvault.Source{},
	&anubis.Source{},
	&arpsyndicate.Source{},
	&bevigil.Source{},
	&binaryedge.Source{},
	&bufferover.Source{},
	&builtwith.Source{},
	&c99.Source{},
	&censys.Source{},
	&certspotter.Source{},
	&chaos.Source{},
	&chinaz.Source{},
	&coderog.Source{},
	&commoncrawl.Source{},
	&crtsh.Source{},
	&cyfare.Source{},
	&digitalyama.Source{},
	&dnsdb.Source{},
	&dnsdumpster.Source{},
	&dnsrepo.Source{},
	&driftnet.Source{},
	&facebook.Source{},
	&fofa.Source{},
	&fullhunt.Source{},
	&github.Source{},
	&gitlab.Source{},
	&google.Source{},
	&hackertarget.Source{},
	&hudsonrock.Source{},
	&huntermap.Source{},
	&intelx.Source{},
	&leakix.Source{},
	&merklemap.Source{},
	&myssl.Source{},
	&netlas.Source{},
	&odin.Source{},
	&onyphe.Source{},
	&pugrecon.Source{},
	&quake.Source{},
	&racent.Source{},
	&rapidapi.Source{},
	&rapiddns.Source{},
	&rapidfinder.Source{},
	&rapidscan.Source{},
	&reconcloud.Source{},
	&redhuntlabs.Source{},
	&riddler.Source{},
	&robtex.Source{},
	&rsecloud.Source{},
	&securitytrails.Source{},
	&shodan.Source{},
	&shodanx.Source{},
	&shrewdeye.Source{},
	&sitedossier.Source{},
	&threatbook.Source{},
	&threatcrowd.Source{},
	&threatminer.Source{},
	&urlscan.Source{},
	&virustotal.Source{},
	&waybackarchive.Source{},
	&whoisxmlapi.Source{},
	&windvane.Source{},
	&zoomeyeapi.Source{},
}

// constructors builds a keyed instance of every source that accepts API
// keys. Every package with a New(keys) constructor must be listed here:
// a source missing from this map can never receive its keys (it used to be
// a hand-written switch, which silently left alienvault, certspotter,
// dnsdumpster and facebook out -- configured keys for them were ignored).
var constructors = map[string]func([]string) scraper.Source{
	"alienvault":     func(k []string) scraper.Source { return alienvault.New(k) },
	"arpsyndicate":   func(k []string) scraper.Source { return arpsyndicate.New(k) },
	"bevigil":        func(k []string) scraper.Source { return bevigil.New(k) },
	"binaryedge":     func(k []string) scraper.Source { return binaryedge.New(k) },
	"bufferover":     func(k []string) scraper.Source { return bufferover.New(k) },
	"builtwith":      func(k []string) scraper.Source { return builtwith.New(k) },
	"c99":            func(k []string) scraper.Source { return c99.New(k) },
	"censys":         func(k []string) scraper.Source { return censys.New(k) },
	"certspotter":    func(k []string) scraper.Source { return certspotter.New(k) },
	"chaos":          func(k []string) scraper.Source { return chaos.New(k) },
	"chinaz":         func(k []string) scraper.Source { return chinaz.New(k) },
	"coderog":        func(k []string) scraper.Source { return coderog.New(k) },
	"digitalyama":    func(k []string) scraper.Source { return digitalyama.New(k) },
	"dnsdb":          func(k []string) scraper.Source { return dnsdb.New(k) },
	"dnsdumpster":    func(k []string) scraper.Source { return dnsdumpster.New(k) },
	"dnsrepo":        func(k []string) scraper.Source { return dnsrepo.New(k) },
	"driftnet":       func(k []string) scraper.Source { return driftnet.New(k) },
	"facebook":       func(k []string) scraper.Source { return facebook.New(k) },
	"fofa":           func(k []string) scraper.Source { return fofa.New(k) },
	"fullhunt":       func(k []string) scraper.Source { return fullhunt.New(k) },
	"github":         func(k []string) scraper.Source { return github.New(k) },
	"gitlab":         func(k []string) scraper.Source { return gitlab.New(k) },
	"google":         func(k []string) scraper.Source { return google.New(k) },
	"huntermap":      func(k []string) scraper.Source { return huntermap.New(k) },
	"intelx":         func(k []string) scraper.Source { return intelx.New(k) },
	"leakix":         func(k []string) scraper.Source { return leakix.New(k) },
	"merklemap":      func(k []string) scraper.Source { return merklemap.New(k) },
	"netlas":         func(k []string) scraper.Source { return netlas.New(k) },
	"odin":           func(k []string) scraper.Source { return odin.New(k) },
	"onyphe":         func(k []string) scraper.Source { return onyphe.New(k) },
	"pugrecon":       func(k []string) scraper.Source { return pugrecon.New(k) },
	"quake":          func(k []string) scraper.Source { return quake.New(k) },
	"rapidapi":       func(k []string) scraper.Source { return rapidapi.New(k) },
	"rapidfinder":    func(k []string) scraper.Source { return rapidfinder.New(k) },
	"rapidscan":      func(k []string) scraper.Source { return rapidscan.New(k) },
	"redhuntlabs":    func(k []string) scraper.Source { return redhuntlabs.New(k) },
	"robtex":         func(k []string) scraper.Source { return robtex.New(k) },
	"rsecloud":       func(k []string) scraper.Source { return rsecloud.New(k) },
	"securitytrails": func(k []string) scraper.Source { return securitytrails.New(k) },
	"shodan":         func(k []string) scraper.Source { return shodan.New(k) },
	"threatbook":     func(k []string) scraper.Source { return threatbook.New(k) },
	"virustotal":     func(k []string) scraper.Source { return virustotal.New(k) },
	"whoisxmlapi":    func(k []string) scraper.Source { return whoisxmlapi.New(k) },
	"windvane":       func(k []string) scraper.Source { return windvane.New(k) },
	"zoomeyeapi":     func(k []string) scraper.Source { return zoomeyeapi.New(k) },
}

// SkippedSource is a source that was not run, and why.
type SkippedSource struct {
	Name   string
	Reason string
}

// GetAllSources returns all available sources based on provided API keys.
func GetAllSources(apiKeys map[string][]string) []scraper.Source {
	active, _ := ResolveSources(apiKeys)
	return active
}

// ResolveSources returns the sources that will run (keyed instances for
// every source with keys in config.yaml, keyless ones as-is) and the ones
// that can't run because they need a key that isn't configured -- reported
// rather than silently dropped, so a run's logs say exactly which sources
// were never tried.
func ResolveSources(apiKeys map[string][]string) (active []scraper.Source, skipped []SkippedSource) {
	for _, source := range AllSources {
		name := source.Name()
		keys := nonEmpty(apiKeys[name])
		if len(keys) > 0 {
			if ctor, ok := constructors[name]; ok {
				active = append(active, ctor(keys))
				continue
			}
		}
		if source.RequiresAPIKey() {
			reason := "no API key in config.yaml"
			if len(keys) > 0 {
				reason = "keys configured but source has no constructor (bug)"
			}
			skipped = append(skipped, SkippedSource{Name: name, Reason: reason})
			continue
		}
		active = append(active, source)
	}
	return active, skipped
}

// placeholderKey matches the placeholder values used in
// config.example.yaml (YOUR_KEY, API_ID:API_SECRET, EMAIL:KEY...), so
// copying the template as-is doesn't turn every keyed source into a
// guaranteed authentication failure.
var placeholderKey = regexp.MustCompile(`YOUR_|^[A-Z_:]+$`)

func nonEmpty(keys []string) []string {
	out := keys[:0:0]
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k != "" && !placeholderKey.MatchString(k) {
			out = append(out, k)
		}
	}
	return out
}
