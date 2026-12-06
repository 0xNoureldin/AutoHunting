// Package cloudcheck checks references to third-party resources found
// during recon: cloud storage buckets (is the bucket open, or does it not
// exist any more so that anybody can claim the name?) and npm package names
// (is the name free on the public registry, i.e. a dependency-confusion
// candidate?).
//
// Every request here goes to a cloud provider or to the npm registry, never
// to the target's own hosts. That is why the package uses a plain
// http.Client with normal TLS verification instead of netx: the target
// policy (User-Agent, bug-bounty headers, proxy, resolve overrides) must
// not leak to third parties. All checks are anonymous and read-only.
package cloudcheck

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Endpoints. They are variables so tests (and callers with a mirror) can
// point them somewhere else. {bucket}, {account}, {name} and {region} are
// replaced by the values of the reference being checked.
var (
	// S3URL is the virtual-hosted S3 endpoint of a bucket.
	S3URL = "https://{bucket}.s3.amazonaws.com"
	// S3RegionURL is the path-style regional S3 endpoint. It is used for
	// bucket names containing dots (they do not match the wildcard
	// certificate of the virtual-hosted endpoint) and to follow the
	// "bucket is in another region" redirect.
	S3RegionURL = "https://s3.{region}.amazonaws.com/{bucket}"
	// GCSURL is the Google Cloud Storage JSON API host.
	GCSURL = "https://storage.googleapis.com"
	// AzureURL is the blob endpoint of a storage account.
	AzureURL = "https://{account}.blob.core.windows.net"
	// SpacesURL is the endpoint of a DigitalOcean Space.
	SpacesURL = "https://{bucket}.{region}.digitaloceanspaces.com"
	// FirebaseURL is the endpoint of a Firebase Realtime Database in the
	// default location; FirebaseRegionURL the one of a regional database.
	FirebaseURL       = "https://{name}.firebaseio.com"
	FirebaseRegionURL = "https://{name}.{region}.firebasedatabase.app"
	// FirebaseStorageURL is the Firebase Storage API host.
	FirebaseStorageURL = "https://firebasestorage.googleapis.com"
	// NpmRegistryURL is the public npm registry.
	NpmRegistryURL = "https://registry.npmjs.org"

	// LookupHost resolves a host name; it decides whether an Azure storage
	// account exists.
	LookupHost = func(ctx context.Context, host string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, host)
	}
)

// Options tunes CheckBuckets and CheckNpm.
type Options struct {
	Concurrency int           // references checked in parallel (default 8)
	Timeout     time.Duration // per request (default 10s)
}

func (o Options) withDefaults() Options {
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	return o
}

const maxReply = 256 << 10

// newClient returns the client for third-party endpoints: default transport
// (certificates verified, environment proxy honoured), no automatic
// redirects because a redirect is an answer here (S3 "other region").
func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type reply struct {
	status int
	body   string
	header http.Header
}

func get(ctx context.Context, c *http.Client, rawurl string, header map[string]string) (reply, error) {
	return fetch(ctx, c, rawurl, header, maxReply)
}

// fetch is get with a limit on how much of the body is read; 0 reads none
// of it (only the status matters).
func fetch(ctx context.Context, c *http.Client, rawurl string, header map[string]string, limit int64) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return reply{}, err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	// A cut-off body is fine: the status and the first bytes decide.
	var body []byte
	if limit > 0 {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, limit))
	}
	return reply{status: resp.StatusCode, body: string(body), header: resp.Header}, nil
}

// expand fills the {placeholders} of an endpoint template.
func expand(template string, pairs ...string) string {
	return strings.TrimSuffix(strings.NewReplacer(pairs...).Replace(template), "/")
}

// forEach runs fn(i) for every i in [0,n) on at most workers goroutines.
func forEach(n, workers int, fn func(i int)) {
	if workers > n {
		workers = n
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				fn(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

func errDetail(ctx context.Context, err error) string {
	if cerr := ctx.Err(); cerr != nil {
		return cerr.Error()
	}
	return err.Error()
}
