package sources

import (
	"regexp"

	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources/alienvault"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources/commoncrawl"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources/urlscan"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources/virustotal"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources/webarchive"
)

var AllSources = [...]scraper.Source{
	&webarchive.Source{},
	&commoncrawl.Source{},
	&urlscan.Source{},
	&alienvault.Source{},
	&virustotal.Source{},
}

// constructors builds a keyed instance of every source that can use API
// keys (urlscan works without one too, but gets a higher quota with one).
var constructors = map[string]func([]string) scraper.Source{
	"urlscan":    func(k []string) scraper.Source { return urlscan.New(k) },
	"alienvault": func(k []string) scraper.Source { return alienvault.New(k) },
	"virustotal": func(k []string) scraper.Source { return virustotal.New(k) },
}

// SkippedSource is a source that can't run, and why.
type SkippedSource struct {
	Name   string
	Reason string
}

func GetAllSources(apiKeys map[string][]string) []scraper.Source {
	active, _ := ResolveSources(apiKeys)
	return active
}

// ResolveSources returns the sources that will run and the ones skipped
// because they need a key that isn't configured.
func ResolveSources(apiKeys map[string][]string) (active []scraper.Source, skipped []SkippedSource) {
	for _, source := range AllSources {
		name := source.Name()
		var keys []string
		for _, k := range apiKeys[name] {
			if k != "" && !isPlaceholder(k) {
				keys = append(keys, k)
			}
		}
		if ctor, ok := constructors[name]; ok && len(keys) > 0 {
			active = append(active, ctor(keys))
			continue
		}
		if source.RequireAPIKey() {
			skipped = append(skipped, SkippedSource{Name: name, Reason: "no API key in config.yaml"})
			continue
		}
		active = append(active, source)
	}
	return active, skipped
}

// isPlaceholder spots the template values from config.example.yaml
// (YOUR_KEY, TOKEN:APIKEY...).
var placeholderKey = regexp.MustCompile(`YOUR_|^[A-Z_:]+$`)

func isPlaceholder(k string) bool { return placeholderKey.MatchString(k) }

// IsPlaceholderKey reports whether k is a template value rather than a real
// key (so it is neither used as a key nor treated as a secret to redact).
func IsPlaceholderKey(k string) bool { return isPlaceholder(k) }
