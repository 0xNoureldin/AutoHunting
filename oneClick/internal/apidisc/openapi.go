package apidisc

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"
)

const (
	maxEndpoints = 5000
	maxMethods   = 5000
	maxParams    = 2000
	maxServers   = 5
	maxRefHops   = 5
)

var httpMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true,
}

// spec is an OpenAPI/Swagger document being read.
type spec struct {
	top     map[string]json.RawMessage
	objects map[string]map[string]json.RawMessage // JSON pointer -> decoded object, for $ref lookups

	params    []string
	seenParam map[string]bool
}

// parseSpec reads an OpenAPI 3 or Swagger 2 document that was served at
// specURL: title, endpoints (server URL + path), operations and parameter
// names. Paths and operations keep the order of the document.
func parseSpec(top map[string]json.RawMessage, specURL *url.URL) classification {
	d := &spec{top: top, objects: map[string]map[string]json.RawMessage{}, seenParam: map[string]bool{}}
	c := classification{kind: KindOpenAPI, strong: true}

	version := "OpenAPI " + jsonString(top["openapi"])
	if _, ok := top["openapi"]; !ok {
		version = "Swagger " + jsonString(top["swagger"])
	}
	var info struct {
		Title   json.RawMessage `json:"title"`
		Version json.RawMessage `json:"version"`
	}
	_ = json.Unmarshal(top["info"], &info)
	c.title = clip(firstNonEmpty(strings.TrimSpace(jsonString(info.Title)+" "+jsonString(info.Version)), strings.TrimSpace(version)), 160)

	bases := serverBases(top, specURL)
	prefix := basePath(bases[0])

	var paths []string
	seenEndpoint := map[string]bool{}
	walkObject(top["paths"], func(p string, item json.RawMessage) bool {
		if !strings.HasPrefix(p, "/") {
			return true // "x-..." extensions
		}
		paths = append(paths, p)
		item = d.deref(item)
		walkObject(item, func(key string, value json.RawMessage) bool {
			key = strings.ToLower(key)
			switch {
			case key == "parameters":
				d.parameters(value)
			case httpMethods[key]:
				if len(c.methods) < maxMethods {
					c.methods = append(c.methods, strings.ToUpper(key)+" "+prefix+p)
				}
				d.operation(value)
			}
			return true
		})
		return true
	})
	for _, base := range bases {
		for _, p := range paths {
			if e := base + p; !seenEndpoint[e] && len(c.endpoints) < maxEndpoints {
				seenEndpoint[e] = true
				c.endpoints = append(c.endpoints, e)
			}
		}
	}
	c.params = d.params
	return c
}

// operation collects the parameter names of one operation: its parameters
// and the properties of its request body.
func (d *spec) operation(raw json.RawMessage) {
	var op struct {
		Parameters  json.RawMessage `json:"parameters"`
		RequestBody json.RawMessage `json:"requestBody"`
	}
	if json.Unmarshal(raw, &op) != nil {
		return
	}
	d.parameters(op.Parameters)
	if len(op.RequestBody) == 0 {
		return
	}
	var body struct {
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(d.deref(op.RequestBody), &body) != nil {
		return
	}
	walkObject(body.Content, func(_ string, media json.RawMessage) bool {
		var m struct {
			Schema json.RawMessage `json:"schema"`
		}
		if json.Unmarshal(media, &m) == nil {
			d.schemaProperties(m.Schema, 0)
		}
		return true
	})
}

// parameters reads a "parameters" array. A Swagger 2 body parameter
// contributes the properties of its schema instead of its own name.
func (d *spec) parameters(raw json.RawMessage) {
	var list []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil {
		return
	}
	for _, item := range list {
		var p struct {
			Name   string          `json:"name"`
			In     string          `json:"in"`
			Schema json.RawMessage `json:"schema"`
		}
		if json.Unmarshal(d.deref(item), &p) != nil {
			continue
		}
		if strings.EqualFold(p.In, "body") {
			d.schemaProperties(p.Schema, 0)
			continue
		}
		d.addParam(p.Name)
	}
}

// schemaProperties adds the property names of a schema, one level deep.
// Array items and allOf/oneOf/anyOf members are looked through, as they are
// the same level of the payload.
func (d *spec) schemaProperties(raw json.RawMessage, depth int) {
	if len(raw) == 0 || depth > 3 {
		return
	}
	var s struct {
		Properties json.RawMessage   `json:"properties"`
		Items      json.RawMessage   `json:"items"`
		AllOf      []json.RawMessage `json:"allOf"`
		OneOf      []json.RawMessage `json:"oneOf"`
		AnyOf      []json.RawMessage `json:"anyOf"`
	}
	if json.Unmarshal(d.deref(raw), &s) != nil {
		return
	}
	walkObject(s.Properties, func(name string, _ json.RawMessage) bool {
		d.addParam(name)
		return true
	})
	d.schemaProperties(s.Items, depth+1)
	for _, group := range [][]json.RawMessage{s.AllOf, s.OneOf, s.AnyOf} {
		for _, member := range group {
			d.schemaProperties(member, depth+1)
		}
	}
}

func (d *spec) addParam(name string) {
	name = strings.TrimSpace(name)
	if name == "" || d.seenParam[name] || len(d.params) >= maxParams {
		return
	}
	d.seenParam[name] = true
	d.params = append(d.params, name)
}

// deref follows local references ({"$ref": "#/components/..."}) and returns
// the object they lead to; raw itself when it is not a reference or the
// reference cannot be resolved inside the document.
func (d *spec) deref(raw json.RawMessage) json.RawMessage {
	for hop := 0; hop < maxRefHops; hop++ {
		var ref struct {
			Ref string `json:"$ref"`
		}
		if json.Unmarshal(raw, &ref) != nil || !strings.HasPrefix(ref.Ref, "#/") {
			return raw
		}
		tokens := strings.Split(ref.Ref[2:], "/")
		parent := d.object(tokens[:len(tokens)-1])
		target, ok := parent[pointerToken(tokens[len(tokens)-1])]
		if !ok {
			return raw
		}
		raw = target
	}
	return raw
}

// object returns the object a JSON pointer (as tokens) designates, decoding
// each level of the document once.
func (d *spec) object(tokens []string) map[string]json.RawMessage {
	cur := d.top
	key := "#"
	for _, t := range tokens {
		key += "/" + t
		next, ok := d.objects[key]
		if !ok {
			next = map[string]json.RawMessage{}
			if cur != nil {
				_ = json.Unmarshal(cur[pointerToken(t)], &next)
			}
			d.objects[key] = next
		}
		cur = next
	}
	return cur
}

func pointerToken(t string) string {
	if u, err := url.PathUnescape(t); err == nil {
		t = u
	}
	return strings.NewReplacer("~1", "/", "~0", "~").Replace(t)
}

// serverBases returns the base URLs the paths of a document are relative
// to, without a trailing slash: the "servers" of OpenAPI 3 (variables
// replaced by their defaults), or schemes/host/basePath of Swagger 2. There
// is always at least one: the origin the document was served from.
func serverBases(top map[string]json.RawMessage, specURL *url.URL) []string {
	var bases []string
	var servers []struct {
		URL       string `json:"url"`
		Variables map[string]struct {
			Default json.RawMessage `json:"default"`
		} `json:"variables"`
	}
	_ = json.Unmarshal(top["servers"], &servers)
	for _, s := range servers {
		raw := strings.TrimSpace(s.URL)
		for name, v := range s.Variables {
			raw = strings.ReplaceAll(raw, "{"+name+"}", jsonString(v.Default))
		}
		if b := serverBase(raw, specURL); b != "" {
			bases = appendUnique(bases, b)
		}
		if len(bases) >= maxServers {
			break
		}
	}
	if len(bases) == 0 && (jsonString(top["host"]) != "" || jsonString(top["basePath"]) != "") {
		bases = append(bases, swagger2Base(top, specURL))
	}
	if len(bases) == 0 {
		bases = append(bases, origin(specURL))
	}
	return bases
}

func swagger2Base(top map[string]json.RawMessage, specURL *url.URL) string {
	scheme := specURL.Scheme
	var schemes []string
	_ = json.Unmarshal(top["schemes"], &schemes)
	offered := false
	first := ""
	for _, s := range schemes {
		s = strings.ToLower(s)
		if s != "http" && s != "https" {
			continue
		}
		if first == "" {
			first = s
		}
		if s == scheme {
			offered = true
		}
	}
	if !offered && first != "" {
		scheme = first
	}
	host := jsonString(top["host"])
	if host == "" {
		host = specURL.Host
		scheme = specURL.Scheme
	}
	base := strings.Trim(jsonString(top["basePath"]), "/")
	if base != "" {
		base = "/" + base
	}
	if b := serverBase(scheme+"://"+host+base, specURL); b != "" {
		return b
	}
	return origin(specURL)
}

var templateRe = regexp.MustCompile(`\{[^{}/]*\}`)

// serverBase resolves a server URL against the address of the document. A
// server on localhost is a development leftover: the document is then taken
// to describe the host it is served from.
func serverBase(raw string, specURL *url.URL) string {
	if raw == "" {
		raw = "/"
	}
	if strings.Contains(templateRe.ReplaceAllString(raw, ""), "{") || templateRe.MatchString(hostPart(raw)) {
		return "" // unresolved variable in the host
	}
	u, err := specURL.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	if isLoopback(u.Hostname()) && !strings.EqualFold(u.Hostname(), specURL.Hostname()) {
		u.Scheme, u.Host = specURL.Scheme, specURL.Host
	}
	// Built by hand: url.String would escape the braces of path templates.
	p := strings.TrimRight(u.EscapedPath(), "/")
	p = strings.NewReplacer("%7B", "{", "%7D", "}", "%7b", "{", "%7d", "}").Replace(p)
	return u.Scheme + "://" + u.Host + p
}

// hostPart returns the authority of an absolute URL, "" for a relative one.
func hostPart(raw string) string {
	rest := ""
	if i := strings.Index(raw, "://"); i >= 0 {
		rest = raw[i+3:]
	} else if strings.HasPrefix(raw, "//") {
		rest = raw[2:]
	}
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

func isLoopback(host string) bool {
	host = strings.ToLower(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func origin(u *url.URL) string {
	return u.Scheme + "://" + u.Host
}

// basePath returns the path of a base URL produced by serverBase.
func basePath(base string) string {
	if i := strings.Index(base, "://"); i >= 0 {
		if j := strings.Index(base[i+3:], "/"); j >= 0 {
			return base[i+3+j:]
		}
	}
	return ""
}

// parseSwagger1 reads a Swagger 1.x resource listing or API declaration.
func parseSwagger1(top map[string]json.RawMessage, specURL *url.URL) classification {
	c := classification{kind: KindOpenAPI, strong: true}
	c.title = strings.TrimSpace("Swagger " + jsonString(top["swaggerVersion"]) + " " + jsonString(top["apiVersion"]))
	base := serverBase(jsonString(top["basePath"]), specURL)
	if base == "" {
		base = origin(specURL)
	}
	var apis []struct {
		Path       string `json:"path"`
		Operations []struct {
			Method     string `json:"method"`
			HTTPMethod string `json:"httpMethod"`
			Parameters []struct {
				Name string `json:"name"`
			} `json:"parameters"`
		} `json:"operations"`
	}
	_ = json.Unmarshal(top["apis"], &apis)
	seen := map[string]bool{}
	for _, api := range apis {
		p := strings.TrimSpace(api.Path)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if e := base + p; len(c.endpoints) < maxEndpoints {
			c.endpoints = appendUnique(c.endpoints, e)
		}
		for _, op := range api.Operations {
			if m := strings.ToUpper(firstNonEmpty(op.Method, op.HTTPMethod)); m != "" && len(c.methods) < maxMethods {
				c.methods = append(c.methods, m+" "+basePath(base)+p)
			}
			for _, param := range op.Parameters {
				if n := strings.TrimSpace(param.Name); n != "" && !seen[n] {
					seen[n] = true
					c.params = append(c.params, n)
				}
			}
		}
	}
	return c
}

// parseYAMLSpec records an OpenAPI/Swagger document written in YAML. There
// is no YAML parser here: a line scan finds the title, the first server (or
// host/basePath), the path keys and the operations below them.
func parseYAMLSpec(body []byte, specURL *url.URL) classification {
	c := classification{kind: KindOpenAPI, strong: true}
	var (
		section                     string
		version, title, docVersion  string
		host, basePathValue, server string
		current                     string
		pathIndent, methodIndent    = -1, -1
		paths                       []string
		operations                  [][2]string // method, path
	)
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimRight(line, "\r \t")
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(trimmed)
		key, value := yamlKeyValue(trimmed)
		if indent == 0 {
			if trimmed == "---" || trimmed == "..." {
				continue
			}
			section = key
			switch key {
			case "openapi":
				version = "OpenAPI " + value
			case "swagger":
				version = "Swagger " + value
			case "host":
				host = value
			case "basePath":
				basePathValue = value
			}
			continue
		}
		switch section {
		case "info":
			switch key {
			case "title":
				title = firstNonEmpty(title, value)
			case "version":
				docVersion = firstNonEmpty(docVersion, value)
			}
		case "servers":
			if server == "" {
				if k, v := yamlKeyValue(strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))); k == "url" {
					server = v
				}
			}
		case "paths":
			if pathIndent < 0 {
				pathIndent = indent
			}
			switch {
			case indent == pathIndent:
				current = ""
				if strings.HasPrefix(key, "/") {
					current = key
					paths = append(paths, key)
				}
			case indent > pathIndent && current != "":
				if methodIndent < 0 {
					methodIndent = indent
				}
				if indent == methodIndent && httpMethods[strings.ToLower(key)] {
					operations = append(operations, [2]string{strings.ToUpper(key), current})
				}
			}
		}
	}

	c.title = clip(firstNonEmpty(strings.TrimSpace(title+" "+docVersion), strings.TrimSpace(version)), 160)
	base := ""
	switch {
	case server != "":
		base = serverBase(server, specURL)
	case host != "" || basePathValue != "":
		raw := strings.Trim(basePathValue, "/")
		if raw != "" {
			raw = "/" + raw
		}
		if host != "" {
			raw = specURL.Scheme + "://" + host + raw
		}
		base = serverBase(raw, specURL)
	}
	if base == "" {
		base = origin(specURL)
	}
	prefix := basePath(base)
	for _, p := range paths {
		if len(c.endpoints) < maxEndpoints {
			c.endpoints = appendUnique(c.endpoints, base+p)
		}
	}
	for _, op := range operations {
		if len(c.methods) < maxMethods {
			c.methods = append(c.methods, op[0]+" "+prefix+op[1])
		}
	}
	return c
}

// yamlKeyValue splits a "key: value" line of block-style YAML. Quotes
// around either side and a trailing comment are removed; value is empty for
// "key:".
func yamlKeyValue(line string) (key, value string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	if q := line[0]; q == '"' || q == '\'' {
		end := strings.IndexByte(line[1:], q)
		if end < 0 {
			return "", ""
		}
		key = line[1 : 1+end]
		rest := strings.TrimSpace(line[2+end:])
		if !strings.HasPrefix(rest, ":") {
			return "", ""
		}
		return key, yamlScalar(rest[1:])
	}
	if i := strings.Index(line, ": "); i >= 0 {
		return strings.TrimSpace(line[:i]), yamlScalar(line[i+1:])
	}
	if strings.HasSuffix(line, ":") {
		return strings.TrimSpace(line[:len(line)-1]), ""
	}
	return "", ""
}

func yamlScalar(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if q := v[0]; q == '"' || q == '\'' {
		if end := strings.IndexByte(v[1:], q); end >= 0 {
			return v[1 : 1+end]
		}
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}
