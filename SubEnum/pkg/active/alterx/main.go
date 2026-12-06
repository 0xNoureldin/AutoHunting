package alterx

import (
	"context"

	"github.com/projectdiscovery/alterx"
)

func RunMutator(subdomains []string, maxSize int, enrich bool) ([]string, error) {
	result := []string{}

	opts := &alterx.Options{
		Domains: subdomains,
		MaxSize: maxSize,
		Enrich:  enrich,
	}

	m, err := alterx.New(opts)
	if err != nil {
		return nil, err
	}

	// Cancelled on every way out, so the generator stops producing once the
	// results are no longer wanted.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	subdomainsCh := m.Execute(ctx)

	// Apply count-based limit if maxSize > 0
	// Note: alterx's MaxSize limits data size in bytes, not count
	// So we need to limit by count here
	count := 0
	for subdomain := range subdomainsCh {
		// If maxSize > 0, limit the number of results
		if maxSize > 0 && count >= maxSize {
			// Leaving the loop is not enough: the goroutine feeding the
			// channel blocks on its next send forever (and, with alterx's
			// deduplication on, keeps every generated name in memory and
			// never removes its on-disk store). Cancelling stops the
			// generator; reading the channel to its end lets the sender
			// finish and clean up.
			cancel()
			for range subdomainsCh {
			}
			break
		}
		result = append(result, subdomain)
		count++
	}

	return result, nil

}
