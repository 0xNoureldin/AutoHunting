// this is the script of url enumeration tool
package main

import (
	"flag"
	"os"
	"time"

	"github.com/cyinnove/logify"
	//"github.com/noureldinSAF/AutoHunting/URLEnum/internal/runner"
	"github.com/noureldinSAF/AutoHunting/URLEnum/test"
)

func main() {
	//logify.MaxLevel = logify.Error
	startTime := time.Now()
	options := &test.Options{}
	flag.StringVar(&options.Domain, "d", "", "Domain to enumerate URLs for")
	flag.IntVar(&options.Timeout, "timeout", 60, "Timeout for each request in seconds")
	flag.IntVar(&options.PassiveConcurrency, "pc", 5, "Number of concurrent passive requests")
	flag.IntVar(&options.ActiveConcurrency, "ac", 10, "Number of concurrent active requests")
	flag.StringVar(&options.Input, "i", "", "Input file with list of domains/hosts, one per line")
	flag.StringVar(&options.Output, "o", "results.txt", "Output file for results (rewritten after every phase)")
	flag.BoolVar(&options.ActiveEnabled, "active", false, "Enable active scanning mode (crawl + headless)")
	flag.BoolVar(&options.IncludeSubdomains, "subs", false, "Include subdomains in active scanning")
	flag.StringVar(&options.Wordlist, "w", "", "Wordlist file for path/content fuzzing (one path per line, enabled independently of -active)")
	flag.BoolVar(&options.NoWellKnown, "no-wellknown", false, "Don't collect robots.txt/sitemap.xml URLs from live hosts")
	flag.StringVar(&options.StatsFile, "stats", "", "Write a JSON report of results per source/method to this file")
	flag.StringVar(&options.SeedsFile, "seeds", "", "File of live base URLs (http(s)://host[:port], one per line): used as the seeds of every active method instead of probing the hosts of -i/-d")
	flag.StringVar(&options.ScopeFile, "scope", "", "File of root domains (one per line): only URLs whose host is one of them or under one are recorded, probed or crawled")
	flag.BoolVar(&options.NoPassive, "no-passive", false, "Skip every passive source (archives and APIs)")
	flag.StringVar(&options.MetaFile, "meta", "", "Write the Wayback metadata of archived URLs to this file as JSON Lines: {\"url\",\"timestamp\",\"status\",\"mime\"}")
	flag.Parse()

	if err := test.Run(options); err != nil {
		logify.Errorf("Error running URL enumeration: %v", err)
		os.Exit(1)
	}
	elapsed := time.Since(startTime)
	logify.Infof("URL enumeration completed in %s", elapsed)
}
