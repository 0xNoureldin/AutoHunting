package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// EncodeResults encodes the per-URL results as a JSON array ("[]" when
// there are none, never "null").
func EncodeResults(results []ScanResult) ([]byte, error) {
	if results == nil {
		results = []ScanResult{}
	}
	return marshalIndent(results)
}

// marshalIndent is json.MarshalIndent without HTML escaping: endpoints and
// contexts are full of "&", "<" and ">", which are noise as \u0026 etc.
func marshalIndent(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// GroupSecretsByValue collapses per-URL secret matches into one entry per
// distinct (pattern, value) pair, listing every URL it was found in. URLs
// with no secret matches contribute nothing and are dropped entirely,
// rather than appearing as an empty/URL-only entry.
func GroupSecretsByValue(results []ScanResult) []SecretGroup {
	type key struct{ pattern, value string }
	index := make(map[key]int)
	groups := []SecretGroup{}

	for _, r := range results {
		for _, m := range r.SecretMatches {
			k := key{m.PatternName, m.Value}
			if i, ok := index[k]; ok {
				groups[i].URLs = append(groups[i].URLs, r.URL)
				if groups[i].Verified == "" {
					groups[i].Verified = m.Verified
				}
				continue
			}
			index[k] = len(groups)
			groups = append(groups, SecretGroup{
				Pattern:  m.PatternName,
				Value:    m.Value,
				URLs:     []string{r.URL},
				Context:  m.Context,
				Line:     m.Line,
				Source:   m.Source,
				Verified: m.Verified,
			})
		}
	}
	return groups
}

func EncodeSecretGroups(groups []SecretGroup) ([]byte, error) {
	if groups == nil {
		groups = []SecretGroup{}
	}
	return marshalIndent(groups)
}

// EncodeOutput encodes results the way the tool writes them: the per-URL
// array, or -- when secrets are the only thing extracted -- one entry per
// distinct secret. In that mode the per-URL shape isn't useful: most URLs
// have no secret at all, and the same leaked value often shows up verbatim
// across many bundled/minified files.
func EncodeOutput(results []ScanResult, opts AnalyzeOptions) ([]byte, error) {
	if opts.SecretsOnly() {
		return EncodeSecretGroups(GroupSecretsByValue(results))
	}
	return EncodeResults(results)
}

// WriteError is a failure to write the output file.
type WriteError struct {
	Path string
	Err  error
}

func (e *WriteError) Error() string { return fmt.Sprintf("writing %s: %v", e.Path, e.Err) }
func (e *WriteError) Unwrap() error { return e.Err }

// WriteFileAtomic writes data to path through a temporary file in the same
// directory and a rename, so a reader (or an interrupt) never sees a
// half-written file: path holds either the previous content or the new.
func WriteFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o644)
	}
	if err == nil {
		err = os.Rename(tmpName, path)
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	return err
}
