package runner

import (
	"regexp"
	"time"
)

// Where the analysed text came from (SecretMatch.Source, ScanResult.Source).
const (
	SourceLive      = "live"      // fetched from the target
	SourceArchive   = "archive"   // dead on the target, read from the Wayback Machine
	SourceSourceMap = "sourcemap" // an original source embedded in a source map
)

// SecretMatch.Verified values. The empty string means "not checked".
const (
	VerifiedValid   = "valid"
	VerifiedInvalid = "invalid"
	VerifiedError   = "error"
)

// DefaultArchiveBaseURL is prepended to a dead URL to read its Wayback copy:
// "id_" returns the original bytes (no toolbar, no rewritten links) and the
// timestamp "2" resolves to the latest capture.
const DefaultArchiveBaseURL = "https://web.archive.org/web/2id_/"

type AnalyzeOptions struct {
	Subdomains bool
	Cloud      bool
	Endpoints  bool
	Params     bool
	Npm        bool
	Secrets    bool
	// Timeout is the whole-request timeout of every HTTP exchange. The
	// beautifier waits for min(Timeout, 20s).
	Timeout time.Duration

	// Archive: when the live fetch fails, analyse the Wayback copy instead.
	Archive bool
	// ArchiveBaseURL overrides DefaultArchiveBaseURL (tests, mirrors).
	ArchiveBaseURL string
	// ArchivePause is the pause between two archive requests (0 = 1s).
	ArchivePause time.Duration
	// ArchiveCooldown is how long the archive is left alone after
	// repeated failures (0 = 5 minutes, doubled each time, at most 1 hour).
	ArchiveCooldown time.Duration
	// ArchiveMax caps the archive requests of a run (0 = no cap). At one
	// request per second the archive is what makes a run of thousands of
	// dead files slow; past the cap, dead files fail as "transient".
	ArchiveMax int

	// SourceMaps: fetch each file's source map and analyse the original
	// sources in it.
	SourceMaps bool

	// Verify: make one read-only identity call per distinct token of a
	// supported type and record the outcome in SecretMatch.Verified.
	Verify bool
	// VerifyBaseURLs overrides the API base URL per provider id ("github",
	// "gitlab", "slack", "stripe", "sendgrid", "digitalocean", "npm",
	// "telegram", "huggingface"). Tests point these at httptest servers.
	VerifyBaseURLs map[string]string

	// PatternsFile is an extra signature file (same format as the embedded
	// patterns/regexes.yaml) loaded in addition to the built-in patterns.
	PatternsFile string

	// Output is the file ScanJSURLs writes results to: partial results
	// every FlushEvery completed URLs (0 = 100) or FlushInterval (0 = 60s),
	// and the final results at the end. Empty: nothing is written.
	Output        string
	FlushEvery    int
	FlushInterval time.Duration
	// FailedOutput, when set, is the file the URLs that could not be
	// analyzed are written to (with Output's schedule), one per line:
	// "<kind>\t<url>\t<error>", kind being FailPermanent or FailTransient
	// (see FailureKind). URLs not reached because the run was interrupted
	// are not in it.
	FailedOutput string
}

// SecretsOnly reports whether secrets are the only thing being extracted,
// in which case the output is grouped by secret (see GroupSecretsByValue).
func (o AnalyzeOptions) SecretsOnly() bool {
	return o.Secrets && !o.Subdomains && !o.Cloud && !o.Endpoints && !o.Params && !o.Npm
}

type ScanResult struct {
	URL string `json:"url"`
	// Source says where the file itself was read from: "live" or "archive".
	Source       string   `json:"source,omitempty"`
	Subdomains   []string `json:"subdomains,omitempty"`
	CloudBuckets []string `json:"cloud_buckets,omitempty"`
	Endpoints    []string `json:"endpoints,omitempty"`
	Parameters   []string `json:"parameters,omitempty"`
	NpmPackages  []string `json:"npm_packages,omitempty"`
	// SourceFiles are the original source paths listed in the file's source
	// map (at most maxSourceFiles).
	SourceFiles   []string            `json:"source_files,omitempty"`
	Secrets       map[string]struct{} `json:"secrets,omitempty"`
	SecretMatches []*SecretMatch      `json:"secret_matches,omitempty"`
}

type SecretMatch struct {
	PatternName string `json:"pattern"`
	Value       string `json:"value"`
	// Context is the match with about 80 characters either side, on one line.
	Context string `json:"context"`
	// Line is the 1-based line of the match: in the beautified source for
	// "live"/"archive", in the original source file for "sourcemap".
	Line int `json:"line"`
	// Source is "live", "archive" or "sourcemap".
	Source string `json:"source"`
	// Verified is "" when the token was not checked, else "valid",
	// "invalid" or "error".
	Verified string `json:"verified"`
	// File is the original source path, for matches found in a source map.
	File string `json:"file,omitempty"`
	// Details carries decoded information (the header and payload of a JWT).
	Details string `json:"details,omitempty"`
}

// SecretGroup is one distinct secret (a pattern+value pair) found across
// one or more scanned URLs, with every URL it was found in listed together
// instead of repeating the secret once per URL. Context, Line and Source
// describe its first occurrence.
type SecretGroup struct {
	Pattern  string   `json:"pattern"`
	Value    string   `json:"value"`
	URLs     []string `json:"urls"`
	Context  string   `json:"context"`
	Line     int      `json:"line"`
	Source   string   `json:"source"`
	Verified string   `json:"verified"`
}

// SecretPattern is one secret signature.
type SecretPattern struct {
	Name string         `json:"name"`
	Re   *regexp.Regexp `json:"-"`
	// Group is the capture group holding the secret; 0 is the whole match.
	Group int `json:"-"`
	// Generic marks key/value style patterns ("api_key: '...'"). Their
	// values say nothing about themselves, so they must also pass the
	// placeholder and entropy filters.
	Generic bool `json:"-"`
	// Entropy marks structured patterns whose shape is too weak on its own
	// (a short prefix plus hex): the value must pass the entropy filter.
	Entropy bool `json:"-"`
	// Bounded requires the value not to be glued to other token characters
	// ([A-Za-z0-9_-]), i.e. to be a whole token and not a slice of a blob.
	Bounded bool `json:"-"`
	// Origin is "builtin", "embedded" or the path of the extra file.
	Origin string `json:"-"`

	// assign: the secret is the literal assigned after the first "=" or ":"
	// of the match (keyword-only signatures such as "github_token(=|:)").
	assign bool
	// autoGroup: signature from a file; use its single capture group when
	// that holds a value of 8+ characters, else the whole match.
	autoGroup bool
	// rank orders overlapping matches: lower wins (see PatternSet.find).
	rank int
	// hints are lowercase literals, one of which every match must contain;
	// a text without any of them is not scanned with this pattern.
	hints []string
	// window: a match lies within this many bytes of one of the hints, so
	// only the text around their occurrences is scanned; 0 = scan it all.
	window int
	// inspect validates a value and may rename the finding or add details.
	inspect func(value string) (name, details string, ok bool)
}
