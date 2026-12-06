package main

import (
	"encoding/json"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// URL intelligence: offline analysis of urls.txt into the lists a hunter
// actually starts testing from -- every parameter name, URLs grouped by the
// vulnerability class their parameter names suggest (the gf patterns most
// hunters pipe their URL lists through), and files that should never be
// public (backups, configs, keys, database dumps, logs...).

// gfClass describes which parameters suggest one vulnerability class
// (after tomnomnom/gf and 1ndianl33t/Gf-Patterns, with one change: those
// lists match on the parameter name alone, which puts a URL like ?id=7 in
// four lists at once and buries the real candidates).
//
//   - strong names are specific enough on their own (redirect_uri, cmd);
//   - weak names are generic (id, page, view, to): they only count when the
//     value has the shape the class needs -- a URL for SSRF/redirect, a path
//     or file name for LFI, a number/UUID for IDOR and SQLi.
//
// A weak name with no value at all (parameter names learned from a form or
// a script, where no value is known) counts for one class only: the first
// in gfEmptyValueOrder that lists it.
type gfClass struct {
	strong []string
	weak   []string
	shape  func(value string) bool
}

var gfPatterns = map[string]gfClass{
	"xss": {
		strong: []string{"q", "s", "search", "query", "keyword", "keywords", "terms", "term", "callback", "jsonp", "message", "msg", "text", "title", "content", "comment", "desc", "description", "html", "input", "value", "name", "error", "err", "alert", "label", "subject", "body", "note"},
	},
	"ssrf": {
		strong: []string{"url", "uri", "dest", "webhook", "webhook_url", "proxy", "fetch", "feed", "image_url", "img_url", "imgurl", "src", "source", "endpoint", "server", "host", "domain", "site", "reference", "remote", "upstream", "avatar_url", "link", "import_url", "request_url", "api_url"},
		weak:   []string{"path", "continue", "window", "next", "data", "val", "validate", "page", "to", "out", "view", "dir", "show", "navigation", "open", "load", "image", "img", "target", "return", "callback", "file", "document", "doc"},
		shape:  looksLikeURL,
	},
	"redirect": {
		strong: []string{"redirect", "redirect_uri", "redirect_url", "redirecturl", "redirecturi", "redirect_to", "redir", "forward", "destination", "dest", "continue", "next", "return", "returnto", "return_to", "returnurl", "return_url", "goto", "go", "rurl", "checkout_url", "login_url", "callback_url", "jump", "jump_url", "backurl", "back_url", "relaystate", "success_url", "failure_url", "cancel_url", "target_url"},
		weak:   []string{"url", "uri", "window", "to", "out", "target", "success", "logout", "callback", "back", "ref", "referer", "referrer", "service", "location", "link", "u", "r"},
		shape:  looksLikeURL,
	},
	"sqli": {
		strong: []string{"select", "where", "sort", "sortby", "sort_by", "order", "orderby", "order_by", "column", "field", "fields", "table", "from", "filter", "sel", "sleep", "limit", "offset", "group", "groupby", "having"},
		weak:   []string{"id", "pid", "uid", "item", "cat", "category", "number", "row", "report", "role", "user", "year", "month", "page", "p", "num", "nid", "aid", "cid", "sid", "tid", "gid", "product", "article", "news", "post", "thread", "topic"},
		shape:  looksNumeric,
	},
	"lfi": {
		strong: []string{"file", "filename", "filepath", "path", "folder", "include", "inc", "template", "tpl", "doc", "document", "pdf", "conf", "config", "layout", "mod", "style", "stylesheet", "locate", "download", "read", "load", "dir", "prefix", "root", "require", "skin", "theme"},
		weak:   []string{"page", "view", "content", "type", "lang", "language", "locale", "cat", "action", "board", "date", "detail", "show", "site", "img", "image", "name", "p", "module", "section"},
		shape:  looksLikePath,
	},
	"rce": {
		strong: []string{"cmd", "exec", "command", "execute", "ping", "code", "func", "function", "arg", "args", "exe", "payload", "run", "daemon", "shell", "eval", "cli", "system", "process", "script"},
	},
	"idor": {
		strong: []string{"user_id", "userid", "account_id", "accountid", "order_id", "orderid", "doc_id", "docid", "group_id", "groupid", "profile_id", "invoice_id", "customer_id", "customerid", "member_id", "org_id", "orgid", "team_id", "project_id", "file_id", "fileid", "ticket_id", "uuid", "guid", "owner_id", "tenant_id", "tenantid", "company_id", "message_id", "transaction_id"},
		weak:   []string{"id", "uid", "pid", "user", "account", "number", "order", "no", "doc", "key", "group", "profile", "invoice", "customer", "member", "org", "ticket", "report", "edit", "owner", "tenant", "ref"},
		shape:  looksLikeID,
	},
	"ssti": {
		strong: []string{"template", "preview", "tpl", "render", "expression", "expr"},
	},
	"debug": {
		strong: []string{"debug", "test", "dbg", "admin", "access", "grant", "enable", "disable", "toggle", "cfg", "config", "env", "verbose", "trace", "dev", "internal"},
	},
}

// gfEmptyValueOrder decides which single class a weak parameter name with
// no value goes to.
var gfEmptyValueOrder = []string{"idor", "redirect", "ssrf", "lfi", "sqli"}

var (
	numericValueRe = regexp.MustCompile(`^-?\d{1,19}$`)
	uuidValueRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexValueRe     = regexp.MustCompile(`(?i)^[0-9a-f]{16,64}$`)
	hostValueRe    = regexp.MustCompile(`(?i)^[a-z0-9][a-z0-9.-]*\.[a-z]{2,24}(:\d+)?(/.*)?$`)
	fileExtValueRe = regexp.MustCompile(`(?i)\.[a-z0-9]{2,5}$`)
)

func looksNumeric(v string) bool { return numericValueRe.MatchString(v) }

func looksLikeID(v string) bool {
	return numericValueRe.MatchString(v) || uuidValueRe.MatchString(v) || hexValueRe.MatchString(v)
}

func looksLikeURL(v string) bool {
	l := strings.ToLower(v)
	return strings.Contains(l, "://") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, "/") ||
		strings.HasPrefix(l, "http") || strings.Contains(l, "%2f") || strings.Contains(l, "%3a") || hostValueRe.MatchString(v)
}

func looksLikePath(v string) bool {
	l := strings.ToLower(v)
	return strings.ContainsAny(v, `/\\`) || strings.Contains(l, "..") || strings.Contains(l, "%2f") ||
		strings.Contains(l, "%5c") || fileExtValueRe.MatchString(v)
}

// gfClassesFor returns the vulnerability classes a parameter suggests.
func gfClassesFor(name, value string) []string {
	name = strings.ToLower(name)
	var out []string
	weakEmpty := ""
	if value == "" {
		for _, class := range gfEmptyValueOrder {
			if containsStr(gfPatterns[class].weak, name) {
				weakEmpty = class
				break
			}
		}
	}
	for class, def := range gfPatterns {
		switch {
		case containsStr(def.strong, name):
			out = append(out, class)
		case value == "":
			if class == weakEmpty {
				out = append(out, class)
			}
		case def.shape != nil && containsStr(def.weak, name) && def.shape(value):
			out = append(out, class)
		}
	}
	sort.Strings(out)
	return out
}

// sensitiveExt are extensions of files that are a finding whenever they're
// publicly reachable.
var sensitiveExt = set(
	".bak", ".backup", ".bkp", ".old", ".orig", ".save", ".swp", ".tmp", ".temp", ".copy",
	".sql", ".db", ".sqlite", ".sqlite3", ".mdb", ".dump",
	".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".bz2", ".war", ".jar", ".ear",
	".env", ".log", ".conf", ".config", ".cfg", ".ini", ".yml", ".yaml", ".toml", ".properties",
	".pem", ".key", ".crt", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".ovpn",
	".htpasswd", ".htaccess", ".git", ".svn", ".ds_store", ".npmrc", ".dockercfg",
	".sh", ".ps1", ".bat", ".py", ".rb", ".pl",
)

// sensitivePaths are path fragments that are interesting on any extension.
var sensitivePaths = []string{
	"/.git/", "/.svn/", "/.hg/", "/.env", "/.aws/", "/.ssh/", "/.docker", "/.kube",
	"id_rsa", "wp-config", "web.config", "phpinfo", "/server-status", "/server-info",
	"/actuator", "/heapdump", "/jolokia", "/debug/", "/_debug", "/console",
	"/swagger", "/api-docs", "/openapi", "/graphql", "/graphiql", "/v2/api-docs",
	"/backup", "/dump", "/admin/", "/phpmyadmin", "/adminer", "/elmah.axd", "/trace.axd",
}

// documentExt are documents that can leak internal data.
var documentExt = set(".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx", ".odt", ".ods", ".rtf", ".txt", ".xml", ".json")

type urlIntel struct {
	Params         []string            // unique parameter names
	URLsWithParams []string            // every URL that has a query string
	GF             map[string][]string // class -> URLs
	Sensitive      []string
	Documents      []string
}

func analyzeURLs(urls []string) urlIntel {
	in := urlIntel{GF: map[string][]string{}}
	params := map[string]struct{}{}
	gfSeen := map[string]map[string]struct{}{}
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		lowerPath := strings.ToLower(u.Path)

		if u.RawQuery != "" {
			in.URLsWithParams = append(in.URLsWithParams, raw)
			for name, values := range u.Query() {
				name = strings.TrimSpace(name)
				if name == "" {
					continue
				}
				params[name] = struct{}{}
				value := ""
				for _, v := range values {
					if v != "" {
						value = v
						break
					}
				}
				for _, class := range gfClassesFor(name, value) {
					if gfSeen[class] == nil {
						gfSeen[class] = map[string]struct{}{}
					}
					if _, dup := gfSeen[class][raw]; !dup {
						gfSeen[class][raw] = struct{}{}
						in.GF[class] = append(in.GF[class], raw)
					}
				}
			}
		}

		ext := strings.ToLower(path.Ext(lowerPath))
		switch {
		case isSensitive(lowerPath, ext):
			in.Sensitive = append(in.Sensitive, raw)
		case ext != "" && contains(documentExt, ext):
			in.Documents = append(in.Documents, raw)
		}
	}
	for p := range params {
		in.Params = append(in.Params, p)
	}
	sort.Strings(in.Params)
	sort.Strings(in.URLsWithParams)
	sort.Strings(in.Sensitive)
	sort.Strings(in.Documents)
	for c := range in.GF {
		sort.Strings(in.GF[c])
	}
	return in
}

func isSensitive(lowerPath, ext string) bool {
	if ext != "" && contains(sensitiveExt, ext) {
		return true
	}
	for _, p := range sensitivePaths {
		if strings.Contains(lowerPath, p) {
			return true
		}
	}
	return false
}

func contains(m map[string]struct{}, k string) bool {
	_, ok := m[k]
	return ok
}

// writeURLIntel writes params.txt, urls_with_params.txt, gf/<class>.txt,
// sensitive_files.txt and documents.txt into outputDir. Returns the counts
// per output, for the summary and the stats report.
func writeURLIntel(outputDir string, in urlIntel) map[string]int {
	counts := map[string]int{}
	write := func(name string, lines []string) {
		_ = writeLines(filepath.Join(outputDir, name), lines)
		counts[name] = len(lines)
	}
	write("params.txt", in.Params)
	write("urls_with_params.txt", in.URLsWithParams)
	write("sensitive_files.txt", in.Sensitive)
	write("documents.txt", in.Documents)
	gfDir := filepath.Join(outputDir, "gf")
	_ = os.MkdirAll(gfDir, 0o755)
	classes := make([]string, 0, len(gfPatterns))
	for c := range gfPatterns {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	for _, c := range classes {
		write(filepath.Join("gf", c+".txt"), in.GF[c])
	}
	return counts
}

// ---------------------------------------------------------------------
// JS analysis post-processing
// ---------------------------------------------------------------------

// jsScanResult mirrors jsAnalyzer's per-URL output (runner.ScanResult).
type jsScanResult struct {
	URL           string   `json:"url"`
	Subdomains    []string `json:"subdomains"`
	CloudBuckets  []string `json:"cloud_buckets"`
	Endpoints     []string `json:"endpoints"`
	Parameters    []string `json:"parameters"`
	NpmPackages   []string `json:"npm_packages"`
	SourceFiles   []string `json:"source_files"`
	SecretMatches []struct {
		Pattern  string `json:"pattern"`
		Value    string `json:"value"`
		Context  string `json:"context"`
		Line     int    `json:"line"`
		Source   string `json:"source"`
		Verified string `json:"verified"`
		File     string `json:"file"`
		Details  string `json:"details"`
	} `json:"secret_matches"`
}

// secretGroup is the secrets.json entry shape (same as jsAnalyzer's
// "-only secrets" output): one entry per distinct secret, with every file
// it was found in.
type secretGroup struct {
	Pattern string   `json:"pattern"`
	Value   string   `json:"value"`
	URLs    []string `json:"urls"`
	// Context is the code around the first occurrence, Verified the result
	// of a live check ("valid", "invalid", "error") when -verify-secrets ran.
	Context  string `json:"context,omitempty"`
	Verified string `json:"verified,omitempty"`
	// Source says where it was found: "live", "archive" (a file that only
	// exists in the Wayback Machine now) or "sourcemap".
	Source string `json:"source,omitempty"`
	// Line is the line of the first occurrence (in the beautified file, or
	// in File when the match came from a source map); Details carries
	// decoded information such as a JWT's header and payload.
	Line    int    `json:"line,omitempty"`
	File    string `json:"file,omitempty"`
	Details string `json:"details,omitempty"`
}

type jsFindings struct {
	Secrets    []secretGroup
	Endpoints  []string
	Params     []string
	Buckets    []string
	Subdomains []string // in scope
	NpmPkgs    []string
	// SourceFiles are original source paths recovered from source maps.
	SourceFiles []string
}

func parseJSAnalysis(path string, roots []string) (jsFindings, error) {
	var f jsFindings
	data, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	var results []jsScanResult
	if err := json.Unmarshal(data, &results); err != nil {
		return f, err
	}
	type key struct{ p, v string }
	idx := map[key]int{}
	ep, pa, bu, sd, np, sf := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, r := range results {
		for _, m := range r.SecretMatches {
			k := key{m.Pattern, m.Value}
			if i, ok := idx[k]; ok {
				if !containsStr(f.Secrets[i].URLs, r.URL) {
					f.Secrets[i].URLs = append(f.Secrets[i].URLs, r.URL)
				}
				if f.Secrets[i].Verified == "" || m.Verified == "valid" {
					if m.Verified != "" {
						f.Secrets[i].Verified = m.Verified
					}
				}
				continue
			}
			idx[k] = len(f.Secrets)
			f.Secrets = append(f.Secrets, secretGroup{Pattern: m.Pattern, Value: m.Value, URLs: []string{r.URL}, Context: m.Context, Verified: m.Verified, Source: m.Source, Line: m.Line, File: m.File, Details: m.Details})
		}
		addAll(ep, r.Endpoints)
		addAll(pa, r.Parameters)
		addAll(bu, r.CloudBuckets)
		addAll(np, r.NpmPackages)
		addAll(sf, r.SourceFiles)
		for _, s := range r.Subdomains {
			h := strings.TrimSuffix(strings.TrimLeft(strings.ToLower(strings.TrimSpace(s)), "*."), ".")
			if h != "" && hostnameRe.MatchString(h) && inScope(h, roots) {
				sd[h] = struct{}{}
			}
		}
	}
	f.Endpoints, f.Params, f.Buckets, f.Subdomains, f.NpmPkgs = keys(ep), keys(pa), keys(bu), keys(sd), keys(np)
	f.SourceFiles = keys(sf)
	return f, nil
}

func addAll(m map[string]struct{}, vals []string) {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			m[v] = struct{}{}
		}
	}
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
