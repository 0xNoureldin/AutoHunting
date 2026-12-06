package main

import (
	"encoding/json"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// URL intelligence: offline analysis of urls.txt into the lists a hunter
// actually starts testing from -- every parameter name, URLs grouped by the
// vulnerability class their parameter names suggest (the gf patterns most
// hunters pipe their URL lists through), and files that should never be
// public (backups, configs, keys, database dumps, logs...).

// gfPatterns maps a vulnerability class to parameter names that commonly
// carry it (after tomnomnom/gf and 1ndianl33t/Gf-Patterns).
var gfPatterns = map[string][]string{
	"xss":      {"q", "s", "search", "query", "keyword", "keywords", "lang", "id", "page", "view", "email", "type", "name", "p", "url", "terms", "key", "l", "callback", "return", "redirect", "message", "msg", "text", "title", "content", "comment", "desc", "description", "value", "input", "html", "data"},
	"ssrf":     {"dest", "redirect", "uri", "path", "continue", "url", "window", "next", "data", "reference", "site", "html", "val", "validate", "domain", "callback", "return", "page", "feed", "host", "port", "to", "out", "view", "dir", "show", "navigation", "open", "proxy", "fetch", "load", "image", "image_url", "img", "src", "source", "target", "webhook", "endpoint", "server"},
	"redirect": {"forward", "dest", "destination", "redir", "redirect", "redirect_uri", "redirect_url", "redirecturl", "redirecturi", "url", "uri", "continue", "window", "to", "out", "next", "return", "returnto", "return_to", "returnurl", "return_url", "checkout_url", "go", "goto", "target", "rurl", "success", "login_url", "logout", "callback", "callback_url", "jump", "jump_url", "location", "back", "backurl", "ref", "referer", "relaystate", "service"},
	"sqli":     {"id", "select", "report", "role", "update", "query", "user", "name", "sort", "where", "search", "params", "process", "row", "view", "table", "from", "sel", "results", "sleep", "fetch", "order", "orderby", "keyword", "column", "field", "delete", "string", "number", "filter", "category", "cat", "item", "pid", "uid", "limit", "offset", "group", "dir"},
	"lfi":      {"cat", "dir", "action", "board", "date", "detail", "file", "filename", "download", "path", "folder", "prefix", "include", "inc", "page", "locate", "show", "doc", "document", "site", "type", "view", "content", "layout", "mod", "conf", "config", "template", "lang", "style", "pdf", "img", "image", "read", "load"},
	"rce":      {"cmd", "exec", "command", "execute", "ping", "query", "jump", "code", "reg", "do", "func", "function", "arg", "args", "option", "load", "process", "step", "read", "req", "feature", "exe", "module", "payload", "run", "print", "daemon", "upload", "log", "ip", "cli", "shell", "eval"},
	"idor":     {"id", "uid", "user", "user_id", "userid", "account", "account_id", "accountid", "number", "order", "order_id", "orderid", "no", "doc", "doc_id", "key", "email", "group", "group_id", "profile", "profile_id", "edit", "report", "invoice", "invoice_id", "customer", "customer_id", "pid", "member", "member_id", "org", "org_id", "team_id", "project_id", "file_id", "ticket", "ticket_id", "uuid", "guid"},
	"ssti":     {"template", "preview", "id", "view", "activity", "name", "content", "redirect", "message", "msg", "text", "lang"},
	"debug":    {"debug", "test", "dbg", "admin", "access", "grant", "enable", "disable", "toggle", "cfg", "config", "env", "verbose", "trace", "dev", "internal"},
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
	"/actuator", "/heapdump", "/jolokia", "/.well-known/", "/debug/", "/_debug", "/console",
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
	classOf := map[string][]string{}
	for class, names := range gfPatterns {
		for _, n := range names {
			classOf[n] = append(classOf[n], class)
		}
	}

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
			for name := range u.Query() {
				name = strings.TrimSpace(name)
				if name == "" {
					continue
				}
				params[name] = struct{}{}
				for _, class := range classOf[strings.ToLower(name)] {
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
	SecretMatches []struct {
		Pattern string `json:"pattern"`
		Value   string `json:"value"`
	} `json:"secret_matches"`
}

// secretGroup is the secrets.json entry shape (same as jsAnalyzer's
// "-only secrets" output): one entry per distinct secret, with every file
// it was found in.
type secretGroup struct {
	Pattern string   `json:"pattern"`
	Value   string   `json:"value"`
	URLs    []string `json:"urls"`
}

type jsFindings struct {
	Secrets    []secretGroup
	Endpoints  []string
	Params     []string
	Buckets    []string
	Subdomains []string // in scope
	NpmPkgs    []string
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
	ep, pa, bu, sd, np := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, r := range results {
		for _, m := range r.SecretMatches {
			k := key{m.Pattern, m.Value}
			if i, ok := idx[k]; ok {
				f.Secrets[i].URLs = append(f.Secrets[i].URLs, r.URL)
				continue
			}
			idx[k] = len(f.Secrets)
			f.Secrets = append(f.Secrets, secretGroup{Pattern: m.Pattern, Value: m.Value, URLs: []string{r.URL}})
		}
		addAll(ep, r.Endpoints)
		addAll(pa, r.Parameters)
		addAll(bu, r.CloudBuckets)
		addAll(np, r.NpmPackages)
		for _, s := range r.Subdomains {
			h := strings.TrimSuffix(strings.TrimLeft(strings.ToLower(strings.TrimSpace(s)), "*."), ".")
			if h != "" && hostnameRe.MatchString(h) && inScope(h, roots) {
				sd[h] = struct{}{}
			}
		}
	}
	f.Endpoints, f.Params, f.Buckets, f.Subdomains, f.NpmPkgs = keys(ep), keys(pa), keys(bu), keys(sd), keys(np)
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
