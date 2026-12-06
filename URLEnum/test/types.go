package test

type Options struct {
	Domain            string
	Timeout           int
	Input             string
	Output            string
	ActiveEnabled     bool
	IncludeSubdomains bool

	// NEW: split concurrency
	PassiveConcurrency int
	ActiveConcurrency  int

	// Wordlist enables path/content fuzzing against each active seed when
	// set, independently of ActiveEnabled (crawl/headless).
	Wordlist string

	// NoWellKnown disables the robots.txt/sitemap.xml collection that
	// otherwise runs on every live host.
	NoWellKnown bool

	// StatsFile, when set, receives a JSON report of results per
	// source/method.
	StatsFile string

	// SeedsFile is a file of live base URLs (https://host[:port]), one per
	// line. When set, no host is probed: these are the seeds for
	// robots/sitemap, crawl, headless and fuzz.
	SeedsFile string

	// ScopeFile is a file of root domains, one per line. When set, a URL is
	// only recorded if its host equals or is under one of them, and no
	// out-of-scope host is probed or crawled.
	ScopeFile string

	// NoPassive skips every passive source (follow-up runs on newly found
	// hosts only need the active methods).
	NoPassive bool

	// MetaFile, when set, receives the Wayback metadata of every archived
	// URL as JSON Lines: {"url","timestamp","status","mime"}.
	MetaFile string

	queries []string
}
