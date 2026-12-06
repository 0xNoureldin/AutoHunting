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

	queries []string
}
