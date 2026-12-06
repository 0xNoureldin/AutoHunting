package cloudcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Bucket statuses.
const (
	StatusPublicListing = "public-listing" // anybody can list (or, for Firebase RTDB, read) the content
	StatusPublicACL     = "public-acl"     // not listable, but the ACL is world-readable
	StatusExists        = "exists"         // the resource exists and is not open
	StatusNotFound      = "not-found"      // the name is not claimed
	StatusError         = "error"          // the check could not be completed
)

// Bucket is the result of checking one storage reference.
type Bucket struct {
	Ref      string `json:"ref"`      // the input reference
	Provider string `json:"provider"` // s3 | gcs | azure | digitalocean | firebase
	Name     string `json:"name"`     // bucket (azure: account[/container])
	URL      string `json:"url"`      // URL that was checked
	Status   string `json:"status"`   // public-listing | public-acl | exists | not-found | error
	Detail   string `json:"detail,omitempty"`
}

// target is a parsed storage reference.
type target struct {
	provider string
	name     string
	region   string // s3: when the reference names one; digitalocean; regional firebase database
	storage  bool   // firebase: a Storage bucket rather than a Realtime Database
}

func (t target) key() string {
	k := t.provider + "|" + strings.ToLower(t.name)
	if t.provider == "digitalocean" || t.provider == "firebase" {
		k += "|" + t.region
	}
	return k
}

var (
	bucketRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,253}[A-Za-z0-9]$`)
	s3HostRe    = regexp.MustCompile(`^(?:(.+?)\.)?s3(?:-website|-accelerate|-fips)?(?:[.-]dualstack)?(?:[.-]([a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]+|external-1))?(?:\.dualstack)?$`)
	accountRe   = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	containerRe = regexp.MustCompile(`^(\$root|\$web|\$logs|[a-z0-9][a-z0-9-]{1,61}[a-z0-9])$`)
	doRegionRe  = regexp.MustCompile(`^[a-z]{3}[0-9]+$`)
	labelRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	versionRe   = regexp.MustCompile(`^v[0-9]+$`)
	dateRe      = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// ParseBucket recognises a cloud storage reference, given as a host name or
// a URL, and returns its provider and bucket name. Accepted shapes:
//
//	s3            name.s3.amazonaws.com, name.s3.<region>.amazonaws.com,
//	              name.s3-<region>.amazonaws.com,
//	              name.s3-website-<region>.amazonaws.com,
//	              s3.amazonaws.com/name, s3.<region>.amazonaws.com/name,
//	              s3://name
//	gcs           storage.googleapis.com/name, name.storage.googleapis.com,
//	              storage.googleapis.com/storage/v1/b/name, gs://name
//	azure         account.blob.core.windows.net[/container]
//	              (name is "account" or "account/container")
//	digitalocean  name.<region>.digitaloceanspaces.com,
//	              <region>.digitaloceanspaces.com/name
//	firebase      name.firebaseio.com, name.<region>.firebasedatabase.app
//	              (Realtime Database, name is the database);
//	              name.firebasestorage.app and
//	              firebasestorage.googleapis.com/v0/b/<bucket>
//	              (Storage, name is the full bucket name)
func ParseBucket(ref string) (provider, name string, ok bool) {
	t, ok := parse(ref)
	return t.provider, t.name, ok
}

func parse(ref string) (target, bool) {
	s := strings.Trim(strings.TrimSpace(ref), "\"'`<>()[]{},; \t")
	if s == "" {
		return target{}, false
	}
	low := strings.ToLower(s)
	for _, p := range []struct{ scheme, provider string }{
		{"s3://", "s3"}, {"s3a://", "s3"}, {"s3n://", "s3"}, {"gs://", "gcs"},
	} {
		if strings.HasPrefix(low, p.scheme) {
			name := s[len(p.scheme):]
			if i := strings.IndexAny(name, "/?#"); i >= 0 {
				name = name[:i]
			}
			return bucket(p.provider, name, "")
		}
	}
	switch {
	case strings.HasPrefix(s, "//"):
		s = "https:" + s
	case !strings.Contains(s, "://"):
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return target{}, false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	var segs []string
	for _, seg := range strings.Split(u.Path, "/") {
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	seg := func(i int) string {
		if i < len(segs) {
			return segs[i]
		}
		return ""
	}

	switch {
	case strings.HasSuffix(host, ".amazonaws.com"):
		m := s3HostRe.FindStringSubmatch(strings.TrimSuffix(host, ".amazonaws.com"))
		if m == nil {
			return target{}, false
		}
		if m[1] != "" {
			return bucket("s3", m[1], m[2])
		}
		// Path style. "s3.amazonaws.com/doc/2006-03-01/" is the XML
		// namespace of the S3 API, not a bucket.
		if seg(0) == "doc" && dateRe.MatchString(seg(1)) {
			return target{}, false
		}
		return bucket("s3", seg(0), m[2])

	case host == "storage.googleapis.com" || host == "storage.cloud.google.com" ||
		host == "commondatastorage.googleapis.com" || host == "www.googleapis.com":
		// JSON API paths: [download|upload/]storage/v1/b/<bucket>/o/...
		for i := 0; i+3 < len(segs) && i < 2; i++ {
			if segs[i] == "storage" && versionRe.MatchString(segs[i+1]) && segs[i+2] == "b" {
				return bucket("gcs", segs[i+3], "")
			}
		}
		if host == "www.googleapis.com" {
			return target{}, false
		}
		return bucket("gcs", seg(0), "")
	case strings.HasSuffix(host, ".storage.googleapis.com"):
		return bucket("gcs", strings.TrimSuffix(host, ".storage.googleapis.com"), "")
	case strings.HasSuffix(host, ".commondatastorage.googleapis.com"):
		return bucket("gcs", strings.TrimSuffix(host, ".commondatastorage.googleapis.com"), "")

	case strings.HasSuffix(host, ".blob.core.windows.net"):
		account := strings.TrimSuffix(host, ".blob.core.windows.net")
		if !accountRe.MatchString(account) {
			return target{}, false
		}
		if c := strings.ToLower(seg(0)); c == seg(0) && containerRe.MatchString(c) {
			return target{provider: "azure", name: account + "/" + c}, true
		}
		return target{provider: "azure", name: account}, true

	case strings.HasSuffix(host, ".digitaloceanspaces.com"):
		rest := strings.TrimSuffix(strings.TrimSuffix(host, ".digitaloceanspaces.com"), ".cdn")
		name, region := seg(0), rest
		if i := strings.LastIndex(rest, "."); i >= 0 {
			name, region = rest[:i], rest[i+1:]
		}
		if !doRegionRe.MatchString(region) {
			return target{}, false
		}
		return bucket("digitalocean", name, region)

	case strings.HasSuffix(host, ".firebaseio.com"):
		name := strings.TrimSuffix(host, ".firebaseio.com")
		if !labelRe.MatchString(name) {
			return target{}, false
		}
		return target{provider: "firebase", name: name}, true
	case strings.HasSuffix(host, ".firebasedatabase.app"):
		name, region, ok := strings.Cut(strings.TrimSuffix(host, ".firebasedatabase.app"), ".")
		if !ok || !labelRe.MatchString(name) || !labelRe.MatchString(region) {
			return target{}, false
		}
		return target{provider: "firebase", name: name, region: region}, true
	case strings.HasSuffix(host, ".firebasestorage.app"):
		if !labelRe.MatchString(strings.TrimSuffix(host, ".firebasestorage.app")) {
			return target{}, false
		}
		return target{provider: "firebase", name: host, storage: true}, true
	case host == "firebasestorage.googleapis.com":
		if seg(0) != "v0" || seg(1) != "b" || !bucketRe.MatchString(seg(2)) {
			return target{}, false
		}
		return target{provider: "firebase", name: seg(2), storage: true}, true
	}
	return target{}, false
}

func bucket(provider, name, region string) (target, bool) {
	if !bucketRe.MatchString(name) {
		return target{}, false
	}
	return target{provider: provider, name: name, region: region}, true
}

// CheckBuckets checks every storage reference of refs anonymously and
// read-only: does the bucket exist, and can anybody list it? References that
// ParseBucket does not recognise are skipped; references to the same bucket
// are checked once (the first reference is reported). Results keep the input
// order.
func CheckBuckets(ctx context.Context, refs []string, opts Options) []Bucket {
	opts = opts.withDefaults()
	type job struct {
		ref string
		t   target
	}
	var jobs []job
	seen := map[string]bool{}
	for _, ref := range refs {
		t, ok := parse(ref)
		if !ok || seen[t.key()] {
			continue
		}
		seen[t.key()] = true
		jobs = append(jobs, job{ref, t})
	}
	out := make([]Bucket, len(jobs))
	client := newClient(opts.Timeout)
	forEach(len(jobs), opts.Concurrency, func(i int) {
		b := Bucket{Ref: jobs[i].ref, Provider: jobs[i].t.provider, Name: jobs[i].t.name}
		checkBucket(ctx, client, &b, jobs[i].t)
		out[i] = b
	})
	return out
}

func checkBucket(ctx context.Context, c *http.Client, b *Bucket, t target) {
	switch t.provider {
	case "s3":
		base := expand(S3URL, "{bucket}", t.name)
		region := ""
		if strings.Contains(t.name, ".") {
			// A dotted name does not match *.s3.amazonaws.com's certificate.
			region = t.region
			if region == "" || region == "external-1" {
				region = "us-east-1"
			}
			base = expand(S3RegionURL, "{region}", region, "{bucket}", t.name)
		}
		checkS3(ctx, c, b, t.name, base, region)
	case "digitalocean":
		checkS3(ctx, c, b, t.name, expand(SpacesURL, "{bucket}", t.name, "{region}", t.region), "-")
	case "gcs":
		checkGCS(ctx, c, b, t.name)
	case "azure":
		checkAzure(ctx, c, b, t.name)
	case "firebase":
		if t.storage {
			checkFirebaseStorage(ctx, c, b, t.name)
		} else {
			checkFirebaseDB(ctx, c, b, t)
		}
	}
}

func (b *Bucket) set(status, detail string) {
	b.Status, b.Detail = status, detail
}

func (b *Bucket) fail(ctx context.Context, err error) {
	b.set(StatusError, errDetail(ctx, err))
}

const unclaimed = "the name is unclaimed: anything still referencing it can be taken over"

var (
	xmlCodeRe     = regexp.MustCompile(`<Code>([^<]+)</Code>`)
	xmlRegionRe   = regexp.MustCompile(`<(?:Region|BucketRegion)>([^<]+)</`)
	xmlKeyRe      = regexp.MustCompile(`<Key>([^<]*)</Key>`)
	xmlNameRe     = regexp.MustCompile(`<Blob>\s*<Name>([^<]*)</Name>`)
	xmlGrantRe    = regexp.MustCompile(`<Permission>([^<]+)</Permission>`)
	awsRegionRe   = regexp.MustCompile(`^[a-z0-9-]+$`)
	fbRegionURLRe = regexp.MustCompile(`https://[a-z0-9.-]+\.firebasedatabase\.app`)
)

func xmlCode(body string) string {
	if m := xmlCodeRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

// firstMatches returns up to n first-group matches of re, XML-unescaped.
func firstMatches(re *regexp.Regexp, body string, n int) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(body, n) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func listingDetail(what string, names []string) string {
	if len(names) == 0 {
		return "anonymous listing is allowed (" + what + " is empty)"
	}
	return "anonymous listing is allowed; first entries: " + strings.Join(names, ", ")
}

// checkS3 checks a bucket of S3 or of an S3-compatible service. base is the
// bucket's endpoint; region is the region base belongs to ("" for the global
// endpoint, "-" when region redirects do not apply).
func checkS3(ctx context.Context, c *http.Client, b *Bucket, name, base, region string) {
	const list = "/?list-type=2&max-keys=5"
	b.URL = base + list
	r, err := get(ctx, c, b.URL, nil)
	if err != nil {
		b.fail(ctx, err)
		return
	}
	note := ""
	if r.status == http.StatusMovedPermanently || r.status == http.StatusTemporaryRedirect {
		// The bucket exists, in another region than the endpoint asked.
		there := r.header.Get("x-amz-bucket-region")
		if there == "" {
			if m := xmlRegionRe.FindStringSubmatch(r.body); m != nil {
				there = m[1]
			}
		}
		if region == "-" || there == "" || there == region || !awsRegionRe.MatchString(there) {
			b.set(StatusExists, fmt.Sprintf("HTTP %d redirect: the bucket lives on another endpoint (not followed)", r.status))
			return
		}
		note = "bucket is in region " + there + "; "
		base = expand(S3RegionURL, "{region}", there, "{bucket}", name)
		b.URL = base + list
		if r, err = get(ctx, c, b.URL, nil); err != nil {
			b.set(StatusExists, note+"its regional endpoint could not be checked: "+errDetail(ctx, err))
			return
		}
	}

	code := xmlCode(r.body)
	switch {
	case r.status == http.StatusOK && strings.Contains(r.body, "<ListBucketResult"):
		b.set(StatusPublicListing, note+listingDetail("the bucket", firstMatches(xmlKeyRe, r.body, 5)))
		return
	case r.status == http.StatusOK:
		b.set(StatusExists, note+"answers 200 without a listing")
	case r.status == http.StatusNotFound && (code == "NoSuchBucket" || strings.Contains(r.body, "NoSuchBucket")):
		b.set(StatusNotFound, "NoSuchBucket: "+unclaimed)
		return
	case r.status == http.StatusForbidden:
		if code == "" {
			code = "access denied"
		}
		b.set(StatusExists, note+"listing refused ("+code+")")
	case r.status == http.StatusMovedPermanently || r.status == http.StatusTemporaryRedirect:
		b.set(StatusExists, note+"redirected again (not followed)")
		return
	default:
		b.set(StatusError, strings.TrimSpace(fmt.Sprintf("%sunexpected HTTP %d %s", note, r.status, code)))
		return
	}

	// Not listable: is at least the ACL readable?
	if acl, err := get(ctx, c, base+"/?acl", nil); err == nil && acl.status == http.StatusOK && strings.Contains(acl.body, "<AccessControlPolicy") {
		detail := note + "listing refused, but the ACL is readable anonymously"
		if grants := uniqueSorted(firstMatches(xmlGrantRe, acl.body, 50)); len(grants) > 0 {
			detail += " (grants: " + strings.Join(grants, ", ") + ")"
		}
		b.set(StatusPublicACL, detail)
	}
}

func checkGCS(ctx context.Context, c *http.Client, b *Bucket, name string) {
	b.URL = strings.TrimSuffix(GCSURL, "/") + "/storage/v1/b/" + url.PathEscape(name) + "/o?maxResults=5"
	r, err := get(ctx, c, b.URL, nil)
	if err != nil {
		b.fail(ctx, err)
		return
	}
	switch r.status {
	case http.StatusOK:
		b.set(StatusPublicListing, listingDetail("the bucket", jsonItemNames(r.body, 5)))
	case http.StatusNotFound:
		b.set(StatusNotFound, "bucket does not exist: "+unclaimed)
	case http.StatusUnauthorized, http.StatusForbidden:
		b.set(StatusExists, fmt.Sprintf("listing refused (HTTP %d)", r.status))
	default:
		b.set(StatusError, fmt.Sprintf("unexpected HTTP %d", r.status))
	}
}

func checkAzure(ctx context.Context, c *http.Client, b *Bucket, name string) {
	account, container, _ := strings.Cut(name, "/")
	base := expand(AzureURL, "{account}", account)
	b.URL = base + "/"
	if container != "" {
		b.URL = base + "/" + container + "?restype=container&comp=list&maxresults=5"
	}
	const noAccount = "storage account does not exist"
	if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
		if _, err := LookupHost(ctx, u.Hostname()); err != nil {
			if isNoSuchHost(err) {
				b.set(StatusNotFound, noAccount)
			} else {
				b.fail(ctx, err)
			}
			return
		}
	}
	if container == "" {
		b.set(StatusExists, "storage account exists (the reference names no container, so nothing else was checked)")
		return
	}
	r, err := get(ctx, c, b.URL, nil)
	if err != nil {
		if isNoSuchHost(err) {
			b.set(StatusNotFound, noAccount)
		} else {
			b.fail(ctx, err)
		}
		return
	}
	code := xmlCode(r.body)
	switch r.status {
	case http.StatusOK:
		b.set(StatusPublicListing, listingDetail("the container", firstMatches(xmlNameRe, r.body, 5)))
	case http.StatusNotFound:
		// Azure answers 404 both for a missing and for a private container.
		b.set(StatusNotFound, strings.TrimSpace(code+" (the account exists; the container is missing or private, Azure answers 404 for both)"))
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict:
		if code == "" {
			code = fmt.Sprintf("HTTP %d", r.status)
		}
		b.set(StatusExists, "listing refused ("+code+")")
	default:
		b.set(StatusError, strings.TrimSpace(fmt.Sprintf("unexpected HTTP %d %s", r.status, code)))
	}
}

func isNoSuchHost(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// checkFirebaseDB asks a Realtime Database for the names of its top-level
// nodes. "shallow=true" keeps the answer small whatever the database holds.
func checkFirebaseDB(ctx context.Context, c *http.Client, b *Bucket, t target) {
	base := expand(FirebaseURL, "{name}", t.name)
	if t.region != "" {
		base = expand(FirebaseRegionURL, "{name}", t.name, "{region}", t.region)
	}
	b.URL = base + "/.json?shallow=true"
	r, err := get(ctx, c, b.URL, nil)
	if err != nil {
		b.fail(ctx, err)
		return
	}
	switch r.status {
	case http.StatusOK:
		var nodes map[string]json.RawMessage
		_ = json.Unmarshal([]byte(r.body), &nodes)
		keys := make([]string, 0, len(nodes))
		for k := range nodes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > 5 {
			keys = keys[:5]
		}
		if len(keys) == 0 {
			b.set(StatusPublicListing, "database is world-readable (it is empty)")
		} else {
			b.set(StatusPublicListing, "database is world-readable; top-level nodes: "+strings.Join(keys, ", "))
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		b.set(StatusExists, "read refused (permission denied)")
	case http.StatusNotFound:
		if there := fbRegionURLRe.FindString(r.body); there != "" {
			b.set(StatusExists, "database lives in another region: "+there+" (not checked)")
			return
		}
		b.set(StatusNotFound, "database does not exist")
	case http.StatusLocked:
		b.set(StatusExists, "database is disabled (HTTP 423)")
	default:
		b.set(StatusError, fmt.Sprintf("unexpected HTTP %d", r.status))
	}
}

func checkFirebaseStorage(ctx context.Context, c *http.Client, b *Bucket, name string) {
	b.URL = strings.TrimSuffix(FirebaseStorageURL, "/") + "/v0/b/" + url.PathEscape(name) + "/o?maxResults=5"
	r, err := get(ctx, c, b.URL, nil)
	if err != nil {
		b.fail(ctx, err)
		return
	}
	switch r.status {
	case http.StatusOK:
		b.set(StatusPublicListing, listingDetail("the bucket", jsonItemNames(r.body, 5)))
	case http.StatusNotFound:
		b.set(StatusNotFound, "storage bucket does not exist")
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusPreconditionFailed:
		b.set(StatusExists, fmt.Sprintf("listing refused (HTTP %d)", r.status))
	default:
		b.set(StatusError, fmt.Sprintf("unexpected HTTP %d", r.status))
	}
}

// jsonItemNames returns the first n object names of a GCS-style listing.
func jsonItemNames(body string, n int) []string {
	var doc struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
	}
	_ = json.Unmarshal([]byte(body), &doc)
	var out []string
	for _, it := range doc.Items {
		if it.Name != "" && len(out) < n {
			out = append(out, it.Name)
		}
	}
	return out
}

func uniqueSorted(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range list {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
