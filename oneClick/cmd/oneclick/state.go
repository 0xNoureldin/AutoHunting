package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// stateFileName is the name of the resume checkpoint file written into
// every run's output directory.
const stateFileName = "oneclick.state.json"

// stateVersion changes when the pipeline's phases change in a way that
// makes an older run directory impossible to continue.
const stateVersion = 2

// runConfig snapshots every flag that shapes a run, so a later
// -resume <dir> can reconstruct the exact same run without the user
// retyping every flag identically -- easy to get wrong, and a mismatch
// would leave the resumed run's config out of sync with the phases
// already completed on disk. (It must stay comparable: no slices or maps.)
type runConfig struct {
	Domain               string `json:"domain"`
	DomainFile           string `json:"domainFile"`
	Active               bool   `json:"active"`
	Concurrency          int    `json:"concurrency"`
	Timeout              int    `json:"timeout"`
	TimeoutSet           bool   `json:"timeoutSet"`
	URLTimeout           int    `json:"urlTimeout"`
	URLTimeoutSet        bool   `json:"urlTimeoutSet"`
	FuzzSubs             bool   `json:"fuzzSubs"`
	FuzzUrls             bool   `json:"fuzzUrls"`
	Mutations            bool   `json:"mutations"`
	Vhost                bool   `json:"vhost"`
	PortScan             bool   `json:"portScan"`
	AllPorts             bool   `json:"allPorts"`
	PortsSpec            string `json:"portsSpec"`
	Live                 bool   `json:"live"`
	QuietStages          bool   `json:"quietStages"`
	SubsWordlistOverride string `json:"subsWordlistOverride"`
	UrlsWordlistOverride string `json:"urlsWordlistOverride"`
	Full                 bool   `json:"full"`

	// Discovery depth.
	Recursive       bool   `json:"recursive,omitempty"`
	Rounds          int    `json:"rounds,omitempty"`
	WebPorts        string `json:"webPorts,omitempty"`
	VhostMaxTargets int    `json:"vhostMaxTargets,omitempty"`
	ASN             string `json:"asn,omitempty"`
	CIDR            string `json:"cidr,omitempty"`
	MaxRangeIPs     int    `json:"maxRangeIPs,omitempty"`
	Resolvers       string `json:"resolvers,omitempty"`
	MaxStageTime    string `json:"maxStageTime,omitempty"`
	// JS analysis volume (0 = the default cap, negative = no cap).
	MaxJS      int  `json:"maxJS,omitempty"`
	MaxJSSet   bool `json:"maxJSSet,omitempty"` // -max-js was given (older runs stored a default)
	JSVersions int  `json:"jsVersions,omitempty"`
	JSAll      bool `json:"jsAll,omitempty"`

	// Target etiquette (applied to every request sent to the target).
	Rate        float64 `json:"rate,omitempty"`
	Headers     string  `json:"headers,omitempty"` // one "Name: value" per line
	UserAgent   string  `json:"userAgent,omitempty"`
	Proxy       string  `json:"proxy,omitempty"`
	ExcludeFile string  `json:"excludeFile,omitempty"`

	// Optional integrations.
	Related       bool   `json:"related,omitempty"`
	GithubOrg     string `json:"githubOrg,omitempty"`
	Nuclei        bool   `json:"nuclei,omitempty"`
	NucleiArgs    string `json:"nucleiArgs,omitempty"`
	VerifySecrets bool   `json:"verifySecrets,omitempty"`
	Screenshots   bool   `json:"screenshots,omitempty"`
	DiffDir       string `json:"diffDir,omitempty"`
}

// completedPhases tracks which of the pipeline's expensive phases finished
// successfully on a previous run, so -resume can skip them and pick up with
// whatever's left. A phase is only recorded here when it succeeded: one
// that failed or was interrupted runs again on resume. (DNS resolution, the
// port sweep and the HTTP probe keep their own per-host state instead --
// dns.json, open_ports.json, http_probe.json -- and simply continue with
// the hosts they have not covered yet.)
type completedPhases struct {
	Subdomains  bool `json:"subdomains"`
	Ranges      bool `json:"ranges,omitempty"`
	Vhost       bool `json:"vhost"`
	PortScan    bool `json:"portScan"`
	APIDisc     bool `json:"apiDiscovery,omitempty"`
	URLEnum     bool `json:"urlEnum"`
	Secrets     bool `json:"secrets"`
	Followups   int  `json:"followups,omitempty"` // follow-up discovery rounds finished
	Related     bool `json:"related,omitempty"`
	Github      bool `json:"github,omitempty"`
	Nuclei      bool `json:"nuclei,omitempty"`
	Screenshots bool `json:"screenshots,omitempty"`
}

// runState is the on-disk resume checkpoint for one output directory.
// It's saved once up front (so an interruption before any phase
// completes can still be resumed with the right config restored) and
// again after every phase completes.
type runState struct {
	Version   int             `json:"version"`
	Config    runConfig       `json:"config"`
	Completed completedPhases `json:"completed"`
	// Skipped lists the stages the user skipped (see skip.go). They count
	// as done; a few stages also behave differently in later rounds (the
	// full port scan is not started again, for one).
	Skipped []string `json:"skipped,omitempty"`

	path string     // where this state lives; not persisted
	mu   sync.Mutex // the skip watcher saves from its own goroutine
}

func newRunState(outputDir string, cfg runConfig) *runState {
	return &runState{
		Version: stateVersion,
		Config:  cfg,
		path:    filepath.Join(outputDir, stateFileName),
	}
}

// loadRunState reads a previously-saved checkpoint from outputDir.
func loadRunState(outputDir string) (*runState, error) {
	path := filepath.Join(outputDir, stateFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st runState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("could not parse %s: %w", path, err)
	}
	if st.Version != stateVersion {
		return nil, fmt.Errorf("%s was written by a different oneClick version (state v%d, this build uses v%d): start a new run instead of resuming", path, st.Version, stateVersion)
	}
	st.path = path
	return &st, nil
}

// save persists the current state, overwriting any previous save.
func (s *runState) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *runState) saveLocked() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, data)
}

// markDone applies update to the completed-phases record and immediately
// persists it, so progress survives an interruption right after this
// phase finishes rather than only being saved at the very end of the run.
func (s *runState) markDone(update func(*completedPhases)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	update(&s.Completed)
	return s.saveLocked()
}

// addSkipped records that the user skipped the stage key.
func (s *runState) addSkipped(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.Skipped, key) {
		return nil
	}
	s.Skipped = append(s.Skipped, key)
	return s.saveLocked()
}

// wasSkipped reports whether the user skipped the stage key, in this run
// or before it was resumed.
func (s *runState) wasSkipped(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.Skipped, key)
}

// skippedStages returns a copy of the skipped stage keys.
func (s *runState) skippedStages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Skipped)
}
