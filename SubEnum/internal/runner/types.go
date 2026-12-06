package runner

type Options struct {
	Query            string
	queries          []string
	InputFile        string
	OutputFile       string
	Concurrency      int
	Timeout          int
	MaxMutationsSize int
	Silent           bool
	Verbose          bool
	ActiveEnabled    bool
	Enrich           bool

	// Wordlist enables DNS brute-force fuzzing (word + "." + domain, probed
	// for a live DNS record) when set, independently of ActiveEnabled.
	Wordlist string

	// Mutations enables alterx permutation-based subdomain guessing
	// (e.g. dev-api, api-dev from a known api subdomain), independently of
	// ActiveEnabled. Off by default: it's a separate opt-in technique, not
	// implied by -active.
	Mutations bool

	// StatsFile, when set, receives a JSON report of how many results every
	// source and active method produced (see stats.go).
	StatsFile string

	// Recursive enables one more round of enumeration below the most
	// interesting subdomains found so far (see recursive.go): DNS
	// brute-force under each of them, and the keyless passive sources for
	// the top few.
	Recursive bool
	// RecursiveWords is how many words (the first ones of the -w wordlist,
	// or of the built-in list when there is none) are tried under each
	// parent. Values <= 0 mean DefaultRecursiveWords.
	RecursiveWords int
	// RecursiveMax is how many parents are enumerated. Values <= 0 mean
	// DefaultRecursiveMax.
	RecursiveMax int
}

const (
	DefaultRecursiveWords = 1000
	DefaultRecursiveMax   = 50
)
