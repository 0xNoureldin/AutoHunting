package apidisc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"path"
	"regexp"
	"strings"
)

// classification is what the content of an answer was recognised as.
type classification struct {
	kind  string
	title string
	// strong: the content itself proves the kind (a spec, a Swagger UI
	// page). Not strong: plausible only because of where it was found (some
	// JSON at /api).
	strong bool
	// marker: the kind was recognised by a marker string in a page, not by
	// parsing a structured document.
	marker    bool
	endpoints []string
	methods   []string
	params    []string
	follow    []string // documents the content points at (as written in it)
	scripts   []string // scripts that may hold the configuration of a Swagger UI
}

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	spaceRe = regexp.MustCompile(`\s+`)

	yamlSpecRe  = regexp.MustCompile(`(?m)^["']?(openapi|swagger)["']?[ \t]*:[ \t]*\S`)
	yamlPathsRe = regexp.MustCompile(`(?m)^["']?paths["']?[ \t]*:`)

	// url: "..." as written in a SwaggerUIBundle({...}) call or in its
	// JSON configuration; also matches the entries of urls: [{url: ...}].
	uiURLRe         = regexp.MustCompile(`(?:^|[\s{,(])["']?url["']?\s*:\s*["']([^"'\s]+)["']`)
	uiConfigURLRe   = regexp.MustCompile(`["']?configUrl["']?\s*:\s*["']([^"'\s]+)["']`)
	swaggerConfigRe = regexp.MustCompile(`["']([^"'\s<>]*swagger-config[^"'\s<>]*)["']`)
	initializerRe   = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']*swagger-initializer[^"']*)["']`)
	docsSpecRe      = regexp.MustCompile(`(?i)(?:spec-url|apiDescriptionUrl|data-url)\s*=\s*["']([^"']+)["']`)
	redocInitRe     = regexp.MustCompile(`Redoc\.init\(\s*["']([^"']+)["']`)

	wsdlServiceRe  = regexp.MustCompile(`<(?:[A-Za-z0-9_]+:)?service\s[^>]*\bname\s*=\s*["']([^"']+)["']`)
	wadlResourceRe = regexp.MustCompile(`<(?:[A-Za-z0-9_]+:)?resource\s`)
	mappingRe      = regexp.MustCompile(`"patterns"\s*:\s*\[`)
)

// jsUnescape undoes the escaping of a JSON document embedded in a script or
// an attribute, so the URL patterns see plain quotes and slashes.
var jsUnescape = strings.NewReplacer(`\"`, `"`, `\/`, `/`, `&`, `&`, `/`, `/`, `&quot;`, `"`, `&#34;`, `"`, `&amp;`, `&`)

// htmlTitle returns the <title> of a page, whitespace collapsed.
func htmlTitle(body []byte) string {
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return clip(html.UnescapeString(strings.TrimSpace(spaceRe.ReplaceAllString(string(m[1]), " "))), 120)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 { // do not split a UTF-8 sequence
		cut--
	}
	return s[:cut] + "..."
}

// classify decides what an answer to a GET is. index says the location is
// one where any JSON answer counts as an API index.
func classify(r *response, index bool) (classification, bool) {
	if r.status < 200 || r.status > 299 {
		return classification{}, false
	}
	body := bytes.TrimSpace(bytes.TrimPrefix(r.body, []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return classification{}, false
	}
	switch body[0] {
	case '{', '[':
		return classifyJSON(body, r, index)
	case '<':
		return classifyMarkup(body)
	}
	if strings.Contains(r.ctype, "html") {
		return classifyMarkup(body)
	}
	if yamlSpecRe.Match(body) && yamlPathsRe.Match(body) {
		return parseYAMLSpec(body, r.url), true
	}
	return classification{}, false
}

func classifyJSON(body []byte, r *response, index bool) (classification, bool) {
	urlPath := strings.ToLower(r.url.Path)
	if body[0] == '[' {
		var list []json.RawMessage
		if json.Unmarshal(body, &list) != nil || len(list) == 0 {
			return classification{}, false
		}
		// springfox: [{"name":"default","url":"/v2/api-docs","swaggerVersion":"2.0"}]
		var resources []struct {
			URL      string `json:"url"`
			Location string `json:"location"`
			Version  string `json:"swaggerVersion"`
		}
		if json.Unmarshal(body, &resources) == nil {
			var follow []string
			for _, res := range resources {
				if res.Version == "" {
					continue
				}
				if ref := firstNonEmpty(res.URL, res.Location); ref != "" {
					follow = appendUnique(follow, ref)
				}
			}
			if len(follow) > 0 {
				return classification{kind: KindSwaggerUI, strong: true, follow: follow,
					title: fmt.Sprintf("swagger-resources: %d document(s)", len(follow))}, true
			}
		}
		if index {
			return classification{kind: KindAPIIndex, title: fmt.Sprintf("JSON array, %d item(s)", len(list))}, true
		}
		return classification{}, false
	}

	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil || len(top) == 0 {
		return classification{}, false
	}
	has := func(key string) bool { _, ok := top[key]; return ok }

	// OpenAPI 3 / Swagger 2.
	if (has("openapi") || has("swagger")) && isObject(top["paths"]) {
		return parseSpec(top, r.url), true
	}
	// Swagger 1.x resource listing / API declaration.
	if has("swaggerVersion") && has("apis") {
		return parseSwagger1(top, r.url), true
	}
	// OpenID Connect discovery document.
	if issuer := jsonString(top["issuer"]); issuer != "" &&
		(has("authorization_endpoint") || has("token_endpoint") || has("jwks_uri")) {
		return classification{kind: KindOpenIDConfiguration, strong: true, title: issuer}, true
	}
	// Spring Boot actuator: the index is a HAL document of its endpoints.
	if isObject(top["_links"]) {
		names, known := linkNames(top["_links"])
		if strings.Contains(urlPath, "actuator") || known >= 2 {
			return classification{kind: KindActuator, strong: true, title: listTitle("endpoints", names, 12)}, true
		}
		if index {
			return classification{kind: KindAPIIndex, title: listTitle("links", names, 8)}, true
		}
		return classification{}, false
	}
	if isObject(top["contexts"]) && strings.Contains(urlPath, "mappings") {
		return classification{kind: KindActuator, strong: true,
			title: fmt.Sprintf("mappings: %d handler(s)", len(mappingRe.FindAllIndex(body, -1)))}, true
	}
	// Swagger UI configuration (springdoc's /v3/api-docs/swagger-config).
	if follow := swaggerConfigRefs(top); len(follow) > 0 &&
		(has("configUrl") || has("urls") || has("validatorUrl") || has("oauth2RedirectUrl") || strings.Contains(urlPath, "swagger-config")) {
		return classification{kind: KindSwaggerUI, strong: true, follow: follow,
			title: fmt.Sprintf("swagger-config: %d document(s)", len(follow))}, true
	}
	if index && !looksLikeError(top) {
		return classification{kind: KindAPIIndex, title: indexTitle(body, top)}, true
	}
	return classification{}, false
}

// swaggerConfigRefs returns the spec URLs of a Swagger UI configuration
// object: "url" and "urls[].url".
func swaggerConfigRefs(top map[string]json.RawMessage) []string {
	var refs []string
	if u := jsonString(top["url"]); specCandidate(u) {
		refs = append(refs, u)
	}
	var urls []struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(top["urls"], &urls) == nil {
		for _, u := range urls {
			if specCandidate(u.URL) {
				refs = appendUnique(refs, u.URL)
			}
		}
	}
	return refs
}

var actuatorIDs = map[string]bool{
	"health": true, "info": true, "env": true, "beans": true, "metrics": true, "mappings": true,
	"heapdump": true, "threaddump": true, "loggers": true, "configprops": true, "conditions": true,
	"scheduledtasks": true, "httptrace": true, "httpexchanges": true, "caches": true, "prometheus": true,
	"auditevents": true, "sessions": true, "shutdown": true, "logfile": true, "jolokia": true,
	"flyway": true, "liquibase": true, "integrationgraph": true, "startup": true, "refresh": true,
	"gateway": true, "quartz": true, "sbom": true,
}

// linkNames lists the relations of a HAL "_links" object (without "self")
// and counts the ones that are actuator endpoint ids.
func linkNames(raw json.RawMessage) (names []string, actuator int) {
	walkObject(raw, func(key string, _ json.RawMessage) bool {
		if key != "self" {
			names = append(names, key)
		}
		if actuatorIDs[strings.ToLower(key)] {
			actuator++
		}
		return true
	})
	return names, actuator
}

func listTitle(label string, names []string, n int) string {
	if len(names) == 0 {
		return ""
	}
	more := ""
	if len(names) > n {
		more = fmt.Sprintf(" (+%d)", len(names)-n)
		names = names[:n]
	}
	return label + ": " + strings.Join(names, ", ") + more
}

var errorWordsRe = regexp.MustCompile(`(?i)not found|unauthori[sz]ed|forbidden|denied|invalid|missing|no route|not allowed|bad request|unsupported`)

// looksLikeError reports whether a JSON object is an error message served
// with status 200 rather than an API index.
func looksLikeError(top map[string]json.RawMessage) bool {
	for _, key := range []string{"error", "errors", "exception", "fault"} {
		if raw, ok := top[key]; ok && string(raw) != "null" && string(raw) != "false" {
			return true
		}
	}
	if string(top["success"]) == "false" || string(top["ok"]) == "false" {
		return true
	}
	for _, key := range []string{"code", "status", "statusCode"} {
		var n float64
		if json.Unmarshal(top[key], &n) == nil && n >= 400 {
			return true
		}
	}
	for _, key := range []string{"message", "msg", "detail", "title"} {
		if errorWordsRe.MatchString(jsonString(top[key])) {
			return true
		}
	}
	return false
}

// indexTitle describes a JSON API index: its name and version when it has
// them, its top-level keys otherwise.
func indexTitle(body []byte, top map[string]json.RawMessage) string {
	name := firstNonEmpty(jsonString(top["title"]), jsonString(top["name"]), jsonString(top["service"]), jsonString(top["application"]))
	if name != "" {
		return clip(strings.TrimSpace(name+" "+jsonString(top["version"])), 120)
	}
	var keys []string
	walkObject(body, func(key string, _ json.RawMessage) bool {
		keys = append(keys, key)
		return len(keys) < 64
	})
	return clip(listTitle("keys", keys, 8), 160)
}

func classifyMarkup(body []byte) (classification, bool) {
	text := string(body)
	head := text
	if len(head) > 4096 {
		head = head[:4096]
	}
	// WADL and WSDL are XML documents with a well-known namespace.
	if strings.Contains(text, "wadl.dev.java.net") && strings.Contains(text, "application") {
		return classification{kind: KindWADL, strong: true,
			title: fmt.Sprintf("%d resource(s)", len(wadlResourceRe.FindAllStringIndex(text, -1)))}, true
	}
	if strings.Contains(text, "definitions") && !strings.Contains(strings.ToLower(head), "<html") &&
		(strings.Contains(text, "schemas.xmlsoap.org/wsdl") || strings.Contains(text, "www.w3.org/ns/wsdl")) {
		title := ""
		if m := wsdlServiceRe.FindStringSubmatch(text); m != nil {
			title = "service " + m[1]
		}
		return classification{kind: KindWSDL, strong: true, title: title}, true
	}

	low := strings.ToLower(text)
	if strings.Contains(low, "swagger-ui") {
		c := classification{kind: KindSwaggerUI, strong: true, marker: true, title: firstNonEmpty(htmlTitle(body), "Swagger UI")}
		c.follow = specReferences(text)
		for _, m := range initializerRe.FindAllStringSubmatch(text, 3) {
			c.scripts = appendUnique(c.scripts, m[1])
		}
		return c, true
	}
	// Other documentation front ends: ReDoc, RapiDoc, Stoplight Elements,
	// Scalar. They are reported as an index and their spec is followed.
	for _, mark := range []string{"<redoc", "redoc.standalone", "redoc.init(", "<rapi-doc", "<elements-api", "@scalar/api-reference"} {
		if !strings.Contains(low, mark) {
			continue
		}
		c := classification{kind: KindAPIIndex, strong: true, marker: true, title: firstNonEmpty(htmlTitle(body), "API documentation")}
		clean := jsUnescape.Replace(text)
		for _, re := range []*regexp.Regexp{docsSpecRe, redocInitRe} {
			for _, m := range re.FindAllStringSubmatch(clean, 5) {
				if specCandidate(m[1]) {
					c.follow = appendUnique(c.follow, m[1])
				}
			}
		}
		return c, true
	}
	return classification{}, false
}

// specReferences extracts the spec and configuration URLs a Swagger UI page
// (or its initializer script) is configured with: url: "...", the entries of
// urls: [...], configUrl and anything naming a swagger-config.
func specReferences(text string) []string {
	clean := jsUnescape.Replace(text)
	var refs []string
	for _, re := range []*regexp.Regexp{uiConfigURLRe, swaggerConfigRe, uiURLRe} {
		for _, m := range re.FindAllStringSubmatch(clean, 20) {
			if specCandidate(m[1]) {
				refs = appendUnique(refs, m[1])
			}
		}
	}
	if len(refs) > 8 {
		refs = refs[:8]
	}
	return refs
}

var assetExt = map[string]bool{
	".js": true, ".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".woff": true, ".woff2": true, ".ttf": true, ".map": true, ".html": true, ".htm": true,
}

// specCandidate filters what the URL patterns catch down to things that can
// be the address of a document.
func specCandidate(ref string) bool {
	if ref == "" || len(ref) > 2048 || strings.ContainsAny(ref, "<>{}$\\ ") {
		return false
	}
	low := strings.ToLower(ref)
	for _, prefix := range []string{"data:", "javascript:", "mailto:", "#", "blob:"} {
		if strings.HasPrefix(low, prefix) {
			return false
		}
	}
	if i := strings.IndexAny(low, "?#"); i >= 0 {
		low = low[:i]
	}
	return !assetExt[path.Ext(low)]
}

// ---- small JSON helpers ----

func isObject(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] == '{'
}

// jsonString returns raw as text when it is a JSON string or number.
func jsonString(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9') {
		return string(raw)
	}
	return ""
}

// walkObject calls fn for every member of the JSON object raw, in document
// order, until fn returns false.
func walkObject(raw json.RawMessage, fn func(key string, value json.RawMessage) bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return
		}
		key, ok := t.(string)
		if !ok {
			return
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil || !fn(key, value) {
			return
		}
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
