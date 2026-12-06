package cloudcheck

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseBucket(t *testing.T) {
	tests := []struct {
		ref      string
		provider string
		name     string
		ok       bool
	}{
		// S3, virtual-hosted style
		{"acme-assets.s3.amazonaws.com", "s3", "acme-assets", true},
		{"https://acme-assets.s3.amazonaws.com/img/logo.png?v=1", "s3", "acme-assets", true},
		{"acme-assets.s3.eu-west-1.amazonaws.com", "s3", "acme-assets", true},
		{"acme-assets.s3-eu-west-1.amazonaws.com", "s3", "acme-assets", true},
		{"acme-assets.s3-website-us-east-1.amazonaws.com", "s3", "acme-assets", true},
		{"http://acme-assets.s3-website.eu-central-1.amazonaws.com/", "s3", "acme-assets", true},
		{"acme-assets.s3.dualstack.ap-southeast-2.amazonaws.com", "s3", "acme-assets", true},
		{"acme-assets.s3-accelerate.amazonaws.com", "s3", "acme-assets", true},
		{"acme-assets.s3-external-1.amazonaws.com", "s3", "acme-assets", true},
		{"ACME-Assets.S3.Amazonaws.COM.", "s3", "acme-assets", true},
		{"static.acme.com.s3.amazonaws.com", "s3", "static.acme.com", true},
		{"static.acme.com.s3.us-gov-west-1.amazonaws.com", "s3", "static.acme.com", true},
		{"//acme-assets.s3.amazonaws.com/x.js", "s3", "acme-assets", true},
		{`"acme-assets.s3.amazonaws.com",`, "s3", "acme-assets", true},
		// S3, path style and URI
		{"s3.amazonaws.com/acme-assets", "s3", "acme-assets", true},
		{"https://s3.amazonaws.com/acme-assets/a/b.txt", "s3", "acme-assets", true},
		{"s3.us-west-2.amazonaws.com/acme-assets", "s3", "acme-assets", true},
		{"s3-us-west-2.amazonaws.com/acme-assets/key", "s3", "acme-assets", true},
		{"s3://acme-assets", "s3", "acme-assets", true},
		{"s3://acme-assets/backups/db.sql", "s3", "acme-assets", true},
		{"S3://acme-assets/", "s3", "acme-assets", true},
		// S3, not buckets
		{"s3.amazonaws.com", "", "", false},
		{"http://s3.amazonaws.com/doc/2006-03-01/", "", "", false},
		{"ec2-203-0-113-7.compute-1.amazonaws.com", "", "", false},
		{"abc123.execute-api.us-east-1.amazonaws.com/prod", "", "", false},
		{"s3://x", "", "", false},
		{"s3://bad name", "", "", false},

		// GCS
		{"storage.googleapis.com/acme-bucket", "gcs", "acme-bucket", true},
		{"https://storage.googleapis.com/acme-bucket/path/file.json", "gcs", "acme-bucket", true},
		{"acme-bucket.storage.googleapis.com", "gcs", "acme-bucket", true},
		{"https://storage.cloud.google.com/acme-bucket/file", "gcs", "acme-bucket", true},
		{"gs://acme-bucket/dir/", "gcs", "acme-bucket", true},
		{"gs://acme_bucket.example.com", "gcs", "acme_bucket.example.com", true},
		{"https://storage.googleapis.com/storage/v1/b/acme-bucket/o/file", "gcs", "acme-bucket", true},
		{"https://storage.googleapis.com/download/storage/v1/b/acme-bucket/o/file?alt=media", "gcs", "acme-bucket", true},
		{"https://www.googleapis.com/storage/v1/b/acme-bucket/o", "gcs", "acme-bucket", true},
		{"storage.googleapis.com", "", "", false},
		{"www.googleapis.com/drive/v3/files", "", "", false},

		// Azure blob storage
		{"acmestore.blob.core.windows.net", "azure", "acmestore", true},
		{"https://acmestore.blob.core.windows.net/", "azure", "acmestore", true},
		{"https://acmestore.blob.core.windows.net/public", "azure", "acmestore/public", true},
		{"https://acmestore.blob.core.windows.net/public/img/a.png?sv=2020", "azure", "acmestore/public", true},
		{"acmestore.blob.core.windows.net/$web/index.html", "azure", "acmestore/$web", true},
		{"acmestore.blob.core.windows.net/File.txt", "azure", "acmestore", true},
		{"bad_account.blob.core.windows.net", "", "", false},
		{"acmestore.file.core.windows.net", "", "", false},

		// DigitalOcean Spaces
		{"acme-space.nyc3.digitaloceanspaces.com", "digitalocean", "acme-space", true},
		{"https://acme-space.ams3.cdn.digitaloceanspaces.com/a.js", "digitalocean", "acme-space", true},
		{"https://fra1.digitaloceanspaces.com/acme-space/a.js", "digitalocean", "acme-space", true},
		{"nyc3.digitaloceanspaces.com", "", "", false},
		{"digitaloceanspaces.com", "", "", false},

		// Firebase
		{"acme-app.firebaseio.com", "firebase", "acme-app", true},
		{"https://acme-app-default-rtdb.firebaseio.com/users.json", "firebase", "acme-app-default-rtdb", true},
		{"https://acme-app-default-rtdb.europe-west1.firebasedatabase.app/", "firebase", "acme-app-default-rtdb", true},
		{"acme-app.firebasestorage.app", "firebase", "acme-app.firebasestorage.app", true},
		{"https://firebasestorage.googleapis.com/v0/b/acme-app.appspot.com/o/img%2Fa.png?alt=media", "firebase", "acme-app.appspot.com", true},
		{"firebasestorage.googleapis.com/v0/b/acme-app.firebasestorage.app", "firebase", "acme-app.firebasestorage.app", true},
		{"firebasestorage.googleapis.com", "", "", false},
		{"firebaseio.com", "", "", false},

		// Not storage at all
		{"", "", "", false},
		{"   ", "", "", false},
		{"www.example.com", "", "", false},
		{"https://example.com/s3.amazonaws.com/acme-assets", "", "", false},
		{"amazonaws.com", "", "", false},
		{"http://[::1]:80/", "", "", false},
		{"://nonsense", "", "", false},
	}
	for _, tc := range tests {
		provider, name, ok := ParseBucket(tc.ref)
		if provider != tc.provider || name != tc.name || ok != tc.ok {
			t.Errorf("ParseBucket(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.ref, provider, name, ok, tc.provider, tc.name, tc.ok)
		}
	}
}

// cloud is a fake of the storage providers. Bucket behaviour is selected by
// the bucket name.
type cloud struct {
	t    *testing.T
	srv  *httptest.Server
	mu   sync.Mutex
	hits []string // "METHOD path?query"
}

const (
	s3Listing = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>open</Name><KeyCount>2</KeyCount><IsTruncated>true</IsTruncated>
<Contents><Key>backups/db.sql</Key><Size>1</Size></Contents><Contents><Key>a &amp; b.txt</Key><Size>2</Size></Contents></ListBucketResult>`
	s3Empty  = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>empty</Name><KeyCount>0</KeyCount></ListBucketResult>`
	s3Denied = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`
	s3Gone   = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><BucketName>gone</BucketName></Error>`
	s3Moved  = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>PermanentRedirect</Code><Message>The bucket you are attempting to access must be addressed using the specified endpoint.</Message></Error>`
	s3ACL    = `<?xml version="1.0" encoding="UTF-8"?><AccessControlPolicy><Owner><ID>abc</ID></Owner><AccessControlList>
<Grant><Grantee xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ_ACP</Permission></Grant>
<Grant><Grantee xsi:type="CanonicalUser"><ID>abc</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>`
)

func newCloud(t *testing.T) *cloud {
	t.Helper()
	c := &cloud{t: t}
	c.srv = httptest.NewServer(http.HandlerFunc(c.handle))
	t.Cleanup(c.srv.Close)
	set := func(p *string, v string) {
		old := *p
		*p = v
		t.Cleanup(func() { *p = old })
	}
	set(&S3URL, c.srv.URL+"/s3/{bucket}")
	set(&S3RegionURL, c.srv.URL+"/s3r/{region}/{bucket}")
	set(&GCSURL, c.srv.URL+"/gcs")
	set(&AzureURL, c.srv.URL+"/az/{account}")
	set(&SpacesURL, c.srv.URL+"/do/{region}/{bucket}")
	set(&FirebaseURL, c.srv.URL+"/fb/{name}")
	set(&FirebaseRegionURL, c.srv.URL+"/fbr/{region}/{name}")
	set(&FirebaseStorageURL, c.srv.URL+"/fbs")
	return c
}

func (c *cloud) requests() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.hits...)
}

func (c *cloud) handle(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.hits = append(c.hits, r.Method+" "+r.URL.RequestURI())
	c.mu.Unlock()
	if r.Method != http.MethodGet {
		c.t.Errorf("non read-only request: %s %s", r.Method, r.URL)
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Bug-Bounty") != "" {
		c.t.Errorf("request to a third party carries credentials or target headers: %v", r.Header)
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	q := r.URL.RawQuery
	xml := func(status int, body string) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
	js := func(status int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
	s3 := func(name string, regional bool) {
		switch q {
		case "list-type=2&max-keys=5":
			switch {
			case name == "open" || name == "my.dotted.bucket":
				xml(200, s3Listing)
			case name == "empty":
				xml(200, s3Empty)
			case name == "gone":
				xml(404, s3Gone)
			case name == "private" || name == "aclopen":
				xml(403, s3Denied)
			case name == "elsewhere" && !regional:
				w.Header().Set("x-amz-bucket-region", "eu-west-1")
				xml(301, s3Moved)
			case name == "elsewhere" && regional:
				xml(200, s3Listing)
			case name == "elsewhere-private" && !regional:
				w.Header().Set("x-amz-bucket-region", "ap-south-1")
				xml(301, s3Moved)
			case name == "elsewhere-private" && regional:
				xml(403, s3Denied)
			case name == "noregion":
				xml(301, s3Moved)
			case name == "weird404":
				xml(404, `<Error><Code>NoSuchKey</Code></Error>`)
			default:
				xml(500, `<Error><Code>InternalError</Code></Error>`)
			}
		case "acl":
			if name == "aclopen" {
				xml(200, s3ACL)
			} else {
				xml(403, s3Denied)
			}
		default:
			c.t.Errorf("unexpected S3 query %q", q)
			xml(400, "")
		}
	}
	gcsListing := func(name string) {
		switch name {
		case "open":
			js(200, `{"kind":"storage#objects","items":[{"name":"dump.sql"},{"name":"img/a.png"}]}`)
		case "empty":
			js(200, `{"kind":"storage#objects"}`)
		case "gone":
			js(404, `{"error":{"code":404,"message":"The specified bucket does not exist."}}`)
		case "private":
			js(403, `{"error":{"code":403,"message":"Anonymous caller does not have storage.objects.list access"}}`)
		case "authonly":
			js(401, `{"error":{"code":401,"message":"Anonymous caller does not have storage.objects.list access"}}`)
		case "precondition":
			js(412, `{"error":{"code":412}}`)
		default:
			js(500, `{"error":{"code":500}}`)
		}
	}

	switch {
	case parts[0] == "s3" && len(parts) == 2:
		s3(parts[1], false)
	case parts[0] == "s3r" && len(parts) == 3:
		if parts[1] != "eu-west-1" && parts[1] != "ap-south-1" && parts[1] != "us-east-1" && parts[1] != "eu-central-1" {
			c.t.Errorf("unexpected region %q", parts[1])
		}
		s3(parts[2], true)
	case parts[0] == "do" && len(parts) == 3:
		if parts[1] != "nyc3" {
			c.t.Errorf("unexpected Spaces region %q", parts[1])
		}
		s3(parts[2], false)
	case parts[0] == "gcs" && len(parts) == 6 && strings.Join(parts[1:4], "/") == "storage/v1/b" && parts[5] == "o":
		if q != "maxResults=5" {
			c.t.Errorf("unexpected GCS query %q", q)
		}
		gcsListing(parts[4])
	case parts[0] == "fbs" && len(parts) == 5 && parts[1] == "v0" && parts[2] == "b" && parts[4] == "o":
		if q != "maxResults=5" {
			c.t.Errorf("unexpected Firebase Storage query %q", q)
		}
		gcsListing(strings.TrimSuffix(strings.TrimSuffix(parts[3], ".firebasestorage.app"), ".appspot.com"))
	case parts[0] == "az" && len(parts) == 3:
		if q != "restype=container&comp=list&maxresults=5" {
			c.t.Errorf("unexpected Azure query %q", q)
		}
		switch parts[2] {
		case "public":
			xml(200, `<?xml version="1.0" encoding="utf-8"?><EnumerationResults ServiceEndpoint="https://x.blob.core.windows.net/" ContainerName="public"><Blobs><Blob><Name>backup.zip</Name><Properties/></Blob><Blob><Name>notes.txt</Name></Blob></Blobs></EnumerationResults>`)
		case "missing":
			xml(404, `<?xml version="1.0" encoding="utf-8"?><Error><Code>ResourceNotFound</Code><Message>The specified resource does not exist.</Message></Error>`)
		case "noaccess":
			xml(409, `<?xml version="1.0" encoding="utf-8"?><Error><Code>PublicAccessNotPermitted</Code><Message>Public access is not permitted on this storage account.</Message></Error>`)
		case "authfail":
			xml(403, `<?xml version="1.0" encoding="utf-8"?><Error><Code>AuthenticationFailed</Code></Error>`)
		default:
			xml(500, `<Error><Code>InternalError</Code></Error>`)
		}
	case (parts[0] == "fb" && len(parts) == 3 || parts[0] == "fbr" && len(parts) == 4) && parts[len(parts)-1] == ".json":
		if q != "shallow=true" {
			c.t.Errorf("unexpected Firebase query %q", q)
		}
		if parts[0] == "fbr" && parts[1] != "europe-west1" {
			c.t.Errorf("unexpected Firebase region %q", parts[1])
		}
		switch parts[len(parts)-2] {
		case "open":
			js(200, `{"users":true,"config":true,"orders":true}`)
		case "empty":
			js(200, `null`)
		case "private":
			js(401, `{"error":"Permission denied"}`)
		case "gone":
			js(404, `{"error":"404 Not Found"}`)
		case "moved":
			js(404, `{"error":"Database lives in a different region. Please change your database URL to https://moved-default-rtdb.europe-west1.firebasedatabase.app"}`)
		case "locked":
			js(423, `{"error":"The Firebase database 'locked' has been deactivated."}`)
		default:
			js(500, `{}`)
		}
	default:
		c.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

type wantBucket struct {
	ref      string
	provider string
	name     string
	status   string
	urlPart  string // must be contained in URL
	detail   string // must be contained in Detail ("" = not checked)
}

func runBucketCases(t *testing.T, cases []wantBucket) {
	t.Helper()
	var refs []string
	for _, c := range cases {
		refs = append(refs, c.ref)
	}
	got := CheckBuckets(context.Background(), refs, Options{Concurrency: 4, Timeout: 5 * time.Second})
	if len(got) != len(cases) {
		t.Fatalf("got %d results, want %d: %+v", len(got), len(cases), got)
	}
	for i, want := range cases {
		b := got[i]
		if b.Ref != want.ref || b.Provider != want.provider || b.Name != want.name || b.Status != want.status {
			t.Errorf("%s:\n got  ref=%q provider=%q name=%q status=%q detail=%q\n want provider=%q name=%q status=%q",
				want.ref, b.Ref, b.Provider, b.Name, b.Status, b.Detail, want.provider, want.name, want.status)
			continue
		}
		if !strings.Contains(b.URL, want.urlPart) {
			t.Errorf("%s: URL = %q, want it to contain %q", want.ref, b.URL, want.urlPart)
		}
		if want.detail != "" && !strings.Contains(b.Detail, want.detail) {
			t.Errorf("%s: Detail = %q, want it to contain %q", want.ref, b.Detail, want.detail)
		}
	}
}

func TestCheckBucketsS3(t *testing.T) {
	c := newCloud(t)
	runBucketCases(t, []wantBucket{
		{"open.s3.amazonaws.com", "s3", "open", StatusPublicListing, "/s3/open/?list-type=2&max-keys=5", "backups/db.sql, a & b.txt"},
		{"https://empty.s3.eu-west-1.amazonaws.com/x", "s3", "empty", StatusPublicListing, "/s3/empty/", "empty"},
		{"s3://gone/some/key", "s3", "gone", StatusNotFound, "/s3/gone/", "unclaimed"},
		{"s3.amazonaws.com/private", "s3", "private", StatusExists, "/s3/private/", "AccessDenied"},
		{"aclopen.s3-us-west-2.amazonaws.com", "s3", "aclopen", StatusPublicACL, "/s3/aclopen/", "FULL_CONTROL, READ_ACP"},
		{"elsewhere.s3.amazonaws.com", "s3", "elsewhere", StatusPublicListing, "/s3r/eu-west-1/elsewhere/?list-type=2&max-keys=5", "region eu-west-1"},
		{"elsewhere-private.s3.amazonaws.com", "s3", "elsewhere-private", StatusExists, "/s3r/ap-south-1/elsewhere-private/", "region ap-south-1"},
		{"noregion.s3.amazonaws.com", "s3", "noregion", StatusExists, "/s3/noregion/", "redirect"},
		{"broken.s3.amazonaws.com", "s3", "broken", StatusError, "/s3/broken/", "500"},
		{"weird404.s3.amazonaws.com", "s3", "weird404", StatusError, "/s3/weird404/", "404"},
		// A dotted name goes to the path-style regional endpoint.
		{"my.dotted.bucket.s3.eu-central-1.amazonaws.com", "s3", "my.dotted.bucket", StatusPublicListing, "/s3r/eu-central-1/my.dotted.bucket/", ""},
	})

	// The ACL is only asked for buckets that exist and are not listable.
	acl := map[string]bool{}
	for _, h := range c.requests() {
		if strings.HasSuffix(h, "?acl") {
			acl[h] = true
		}
	}
	wantACL := []string{"GET /s3/private/?acl", "GET /s3/aclopen/?acl", "GET /s3r/ap-south-1/elsewhere-private/?acl"}
	if len(acl) != len(wantACL) {
		t.Errorf("ACL requests = %v, want %v", acl, wantACL)
	}
	for _, w := range wantACL {
		if !acl[w] {
			t.Errorf("missing ACL request %q (got %v)", w, acl)
		}
	}
}

func TestCheckBucketsGCS(t *testing.T) {
	newCloud(t)
	runBucketCases(t, []wantBucket{
		{"storage.googleapis.com/open", "gcs", "open", StatusPublicListing, "/gcs/storage/v1/b/open/o?maxResults=5", "dump.sql, img/a.png"},
		{"gs://empty", "gcs", "empty", StatusPublicListing, "/b/empty/o", "empty"},
		{"gone.storage.googleapis.com", "gcs", "gone", StatusNotFound, "/b/gone/o", "unclaimed"},
		{"https://storage.googleapis.com/private/file.txt", "gcs", "private", StatusExists, "/b/private/o", "403"},
		{"gs://authonly", "gcs", "authonly", StatusExists, "/b/authonly/o", "401"},
		{"gs://broken", "gcs", "broken", StatusError, "/b/broken/o", "500"},
	})
}

func TestCheckBucketsAzure(t *testing.T) {
	c := newCloud(t)
	runBucketCases(t, []wantBucket{
		{"https://acmestore.blob.core.windows.net/public/a.png", "azure", "acmestore/public", StatusPublicListing, "/az/acmestore/public?restype=container&comp=list&maxresults=5", "backup.zip, notes.txt"},
		{"acmestore.blob.core.windows.net/missing", "azure", "acmestore/missing", StatusNotFound, "/az/acmestore/missing?", "ResourceNotFound"},
		{"acmestore.blob.core.windows.net/noaccess", "azure", "acmestore/noaccess", StatusExists, "/az/acmestore/noaccess?", "PublicAccessNotPermitted"},
		{"acmestore.blob.core.windows.net/authfail", "azure", "acmestore/authfail", StatusExists, "/az/acmestore/authfail?", "AuthenticationFailed"},
		{"acmestore.blob.core.windows.net/broken", "azure", "acmestore/broken", StatusError, "/az/acmestore/broken?", "500"},
		// No container: only the account is checked, without any HTTP request.
		{"otherstore.blob.core.windows.net", "azure", "otherstore", StatusExists, "/az/otherstore/", "storage account exists"},
	})
	for _, h := range c.requests() {
		if strings.Contains(h, "otherstore") {
			t.Errorf("account-only reference caused a request: %s", h)
		}
	}

	// The account does not resolve.
	old := LookupHost
	t.Cleanup(func() { LookupHost = old })
	var asked []string
	var mu sync.Mutex
	LookupHost = func(ctx context.Context, host string) ([]string, error) {
		mu.Lock()
		asked = append(asked, host)
		mu.Unlock()
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	before := len(c.requests())
	runBucketCases(t, []wantBucket{
		{"ghoststore.blob.core.windows.net/public", "azure", "ghoststore/public", StatusNotFound, "/az/ghoststore/public?", "storage account does not exist"},
		{"ghoststore2.blob.core.windows.net", "azure", "ghoststore2", StatusNotFound, "/az/ghoststore2/", "storage account does not exist"},
	})
	if len(asked) != 2 {
		t.Errorf("LookupHost calls = %v, want 2", asked)
	}
	if n := len(c.requests()) - before; n != 0 {
		t.Errorf("%d HTTP requests for accounts that do not resolve", n)
	}

	// A resolver failure that is not NXDOMAIN is an error, not "not-found".
	LookupHost = func(ctx context.Context, host string) ([]string, error) {
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	runBucketCases(t, []wantBucket{
		{"flakystore.blob.core.windows.net/public", "azure", "flakystore/public", StatusError, "/az/flakystore/public?", "server misbehaving"},
	})
}

func TestAzureAccountHostIsResolved(t *testing.T) {
	// With the real endpoint template the host handed to the resolver is
	// the account's blob host.
	old := LookupHost
	t.Cleanup(func() { LookupHost = old })
	var asked string
	LookupHost = func(ctx context.Context, host string) ([]string, error) {
		asked = host
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	got := CheckBuckets(context.Background(), []string{"acmestore.blob.core.windows.net"}, Options{})
	if len(got) != 1 || got[0].Status != StatusNotFound || got[0].URL != "https://acmestore.blob.core.windows.net/" {
		t.Errorf("got %+v", got)
	}
	if asked != "acmestore.blob.core.windows.net" {
		t.Errorf("resolved %q", asked)
	}
}

func TestCheckBucketsSpacesAndFirebase(t *testing.T) {
	newCloud(t)
	runBucketCases(t, []wantBucket{
		{"open.nyc3.digitaloceanspaces.com", "digitalocean", "open", StatusPublicListing, "/do/nyc3/open/?list-type=2&max-keys=5", "backups/db.sql"},
		{"https://nyc3.digitaloceanspaces.com/gone/x", "digitalocean", "gone", StatusNotFound, "/do/nyc3/gone/", "unclaimed"},
		{"private.nyc3.cdn.digitaloceanspaces.com", "digitalocean", "private", StatusExists, "/do/nyc3/private/", ""},
		{"aclopen.nyc3.digitaloceanspaces.com", "digitalocean", "aclopen", StatusPublicACL, "/do/nyc3/aclopen/", ""},
		// A redirect is not chased on an S3-compatible service.
		{"elsewhere.nyc3.digitaloceanspaces.com", "digitalocean", "elsewhere", StatusExists, "/do/nyc3/elsewhere/", "redirect"},

		{"open.firebaseio.com", "firebase", "open", StatusPublicListing, "/fb/open/.json?shallow=true", "config, orders, users"},
		{"https://empty.firebaseio.com/x.json", "firebase", "empty", StatusPublicListing, "/fb/empty/.json", "empty"},
		{"private.firebaseio.com", "firebase", "private", StatusExists, "/fb/private/.json", "denied"},
		{"gone.firebaseio.com", "firebase", "gone", StatusNotFound, "/fb/gone/.json", ""},
		{"moved.firebaseio.com", "firebase", "moved", StatusExists, "/fb/moved/.json", "https://moved-default-rtdb.europe-west1.firebasedatabase.app"},
		{"locked.firebaseio.com", "firebase", "locked", StatusExists, "/fb/locked/.json", "423"},
		{"broken.firebaseio.com", "firebase", "broken", StatusError, "/fb/broken/.json", "500"},
		{"https://open.europe-west1.firebasedatabase.app", "firebase", "open", StatusPublicListing, "/fbr/europe-west1/open/.json?shallow=true", "users"},

		{"open.firebasestorage.app", "firebase", "open.firebasestorage.app", StatusPublicListing, "/fbs/v0/b/open.firebasestorage.app/o?maxResults=5", "dump.sql"},
		{"https://firebasestorage.googleapis.com/v0/b/private.appspot.com/o/a.png", "firebase", "private.appspot.com", StatusExists, "/fbs/v0/b/private.appspot.com/o", "403"},
		{"firebasestorage.googleapis.com/v0/b/gone.appspot.com", "firebase", "gone.appspot.com", StatusNotFound, "/fbs/v0/b/gone.appspot.com/o", ""},
		{"firebasestorage.googleapis.com/v0/b/precondition.appspot.com", "firebase", "precondition.appspot.com", StatusExists, "/fbs/v0/b/precondition.appspot.com/o", "412"},
	})
}

func TestCheckBucketsDedupeOrderAndSkips(t *testing.T) {
	c := newCloud(t)
	refs := []string{
		"gs://open",
		"not a bucket",
		"open.s3.amazonaws.com",
		"https://s3.amazonaws.com/open/key.txt", // same S3 bucket again
		"www.example.com",
		"s3://OPEN",                               // and again, different case
		"https://storage.googleapis.com/open/x",   // same GCS bucket again
		"open.s3.eu-west-1.amazonaws.com",         // same S3 bucket, with a region
		"acmestore.blob.core.windows.net/public",  // azure container
		"acmestore.blob.core.windows.net/public/", // same
		"acmestore.blob.core.windows.net",         // the account alone is another entry
	}
	got := CheckBuckets(context.Background(), refs, Options{})
	var summary []string
	for _, b := range got {
		summary = append(summary, b.Provider+":"+b.Name+":"+b.Ref)
	}
	want := []string{
		"gcs:open:gs://open",
		"s3:open:open.s3.amazonaws.com",
		"azure:acmestore/public:acmestore.blob.core.windows.net/public",
		"azure:acmestore:acmestore.blob.core.windows.net",
	}
	if strings.Join(summary, "\n") != strings.Join(want, "\n") {
		t.Errorf("results:\n%s\nwant:\n%s", strings.Join(summary, "\n"), strings.Join(want, "\n"))
	}
	if n := len(c.requests()); n != 3 {
		t.Errorf("%d requests, want 3 (one per distinct bucket with something to fetch): %v", n, c.requests())
	}

	if got := CheckBuckets(context.Background(), nil, Options{}); len(got) != 0 {
		t.Errorf("no refs: got %+v", got)
	}
}

func TestCheckBucketsTransportErrors(t *testing.T) {
	newCloud(t)
	// An endpoint nobody listens on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + ln.Addr().String()
	ln.Close()
	S3URL = dead + "/{bucket}" // restored by newCloud's cleanup
	GCSURL = dead

	got := CheckBuckets(context.Background(), []string{"s3://some-bucket", "gs://some-bucket"}, Options{Timeout: 2 * time.Second})
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, b := range got {
		if b.Status != StatusError || b.Detail == "" {
			t.Errorf("%s: status=%q detail=%q, want an error with a detail", b.Ref, b.Status, b.Detail)
		}
	}

	// A cancelled context ends everything as errors, quickly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	got = CheckBuckets(ctx, []string{"s3://bucket-one", "gs://bucket-two", "x.firebaseio.com"}, Options{})
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	for _, b := range got {
		if b.Status != StatusError || !strings.Contains(b.Detail, "context canceled") {
			t.Errorf("%s: status=%q detail=%q", b.Ref, b.Status, b.Detail)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("cancelled run took %v", d)
	}
}

func TestCheckBucketsSlowEndpointTimesOut(t *testing.T) {
	newCloud(t)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)
	GCSURL = slow.URL // restored by newCloud's cleanup

	start := time.Now()
	got := CheckBuckets(context.Background(), []string{"gs://slow-bucket"}, Options{Timeout: 200 * time.Millisecond})
	if len(got) != 1 || got[0].Status != StatusError {
		t.Fatalf("got %+v", got)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("timeout not honoured: %v", d)
	}
}
