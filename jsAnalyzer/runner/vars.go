package runner

import "regexp"

// RE2 (Go regexp) does NOT support lookbehind/lookahead.
// So patterns must avoid (?<=...), (?<!...), etc.

// paramName is the shape of a parameter name (see validParamName).
const paramName = `[A-Za-z_][A-Za-z0-9_\-\[\]\.]{0,63}`

// urlTail is what may follow the path in a URL: a query and/or a fragment.
const urlTail = `(?:\?[^"'<>\\^|` + "`" + `]*)?(?:#[^"'<>\\^|` + "`" + `]*)?`

var (
	// SubdomainRegex matches domains/subdomains appearing in text.
	SubdomainRegex = regexp.MustCompile(
		`(?i)\b(?:` +
			`(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+` +
			`[a-z]{2,63}` +
			`)\b`,
	)

	// CloudBucketRegex matches common bucket/object storage URL styles (S3/GCS/Azure).
	CloudBucketRegex = regexp.MustCompile(
		`(?i)\b(?:` +
			// AWS S3
			`(?:s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:/[^\s"'<>]*)?)` +
			`|(?:https?://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.(?:s3(?:[.-][a-z0-9-]+)?|s3-website(?:[.-][a-z0-9-]+)?)\.amazonaws\.com(?:/[^\s"'<>]*)?)` +
			`|(?:https?://(?:s3(?:[.-][a-z0-9-]+)?|s3-website(?:[.-][a-z0-9-]+)?)\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:/[^\s"'<>]*)?)` +
			// GCS
			`|(?:gs://([a-z0-9][a-z0-9._-]{1,221}[a-z0-9])(?:/[^\s"'<>]*)?)` +
			`|(?:https?://(?:storage\.googleapis\.com|storage\.cloud\.google\.com)/([a-z0-9][a-z0-9._-]{1,221}[a-z0-9])(?:/[^\s"'<>]*)?)` +
			// Azure Blob Storage
			`|(?:https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?)(?:/[^\s"'<>]*)?)` +
			`)\b`,
	)

	// ---- endpoints (see endpoints.go) ------------------------------------
	//
	// Endpoints are read LinkFinder-style from string literals: a literal is
	// an endpoint when the WHOLE literal has one of the shapes below. The
	// literals come from the lexer in lexer.go, so the values never carry
	// their quotes and "${...}" in a template literal is already "{var}".

	// EndpointURLRegex: absolute http(s)/ws(s) URL, userinfo included.
	EndpointURLRegex = regexp.MustCompile(`^(?i:https?|wss?)://[A-Za-z0-9{\[][^\s"'<>\\^|` + "`" + `]*$`)

	// EndpointProtoRelRegex: protocol-relative URL (//host.tld/path).
	EndpointProtoRelRegex = regexp.MustCompile(`^//[A-Za-z0-9{][A-Za-z0-9.\-{}]*(?::[0-9]{1,5})?(?:/[^\s"'<>\\^|?#` + "`" + `]*)?` + urlTail + `$`)

	// EndpointAbsPathRegex: absolute path (/a/b, /users/:id, /v1/{var}?x=1).
	EndpointAbsPathRegex = regexp.MustCompile(`^/[A-Za-z0-9_\-.~%{:@!$][A-Za-z0-9_\-.~%{}:@!+=*$/]*` + urlTail + `$`)

	// EndpointRelPathRegex: relative path (api/users, ../x.php, v2/items.json,
	// data.json). Whether it is kept depends on the checks in endpoints.go:
	// it needs a slash or a known extension.
	EndpointRelPathRegex = regexp.MustCompile(`^(?:\.{1,2}/)*[A-Za-z0-9_\-{][A-Za-z0-9_\-.~%{}@$]*(?:/[A-Za-z0-9_\-.~%{}:@!+=*$]*)*` + urlTail + `$`)

	// EndpointURLInTextRegex finds absolute URLs anywhere in the text
	// (comments, longer strings); the match is cleaned by cleanEndpointURL.
	EndpointURLInTextRegex = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s"'<>\\^|` + "`" + `]+`)

	// ---- parameters (see params.go) --------------------------------------

	// QueryParamRegex: a parameter name in a query string ("?id=5&sort=asc").
	QueryParamRegex = regexp.MustCompile(`[?&](` + paramName + `)=`)

	// FormEncodedRegex: a literal that is a whole form-encoded body ("a=1&b=2").
	FormEncodedRegex = regexp.MustCompile(`^` + paramName + `=[^&=\s]*(?:&` + paramName + `=[^&=\s]*)+$`)

	// RequestObjectRegex ends on the "{" of an object literal passed as
	// request data: params:/data:/body: ..., JSON.stringify({, new
	// URLSearchParams({, qs.stringify({, $.param({, .send({.
	RequestObjectRegex = regexp.MustCompile(
		`(?:` +
			`\b(?:params|data|body|query|form|json|qs|searchParams|queryParams|formData|variables|payload)["']?\s*:\s*(?:JSON\.stringify\(\s*)?` +
			`|\bJSON\.stringify\(\s*` +
			`|\bnew\s+URLSearchParams\(\s*` +
			`|\b(?:qs|Qs|querystring|queryString)\.stringify\(\s*` +
			`|\$\.param\(\s*` +
			`|\.send\(\s*(?:JSON\.stringify\(\s*)?` +
			`)\{`,
	)

	// RequestCallRegex ends after the "(" of a call whose second argument is
	// the request body: axios.post(url, {...}), $.post(url, {...}).
	RequestCallRegex = regexp.MustCompile(`\.(?:post|put|patch)\(`)

	// AppendParamRegex: FormData/URLSearchParams .append("name", value).
	AppendParamRegex = regexp.MustCompile(`\.append\(\s*["'` + "`" + `](` + paramName + `)["'` + "`" + `]\s*,`)

	// SearchParamCallRegex: .get("name") / .set("name", ...) and friends on
	// something that is recognisably a search-params or form-data object.
	SearchParamCallRegex = regexp.MustCompile(
		`(?:` +
			`\b[\w$]*(?:[pP]arams|[pP]aramMap|[fF]ormData|[qQ]uery)` +
			`|\b(?:URLSearchParams|FormData)\((?:[^()]|\([^()]*\))*\)` +
			`)\s*\.\s*(?:get|getAll|has|set|append|delete)\(\s*["'` + "`" + `](` + paramName + `)["'` + "`" + `]`,
	)

	// SearchParamVarRegex: a variable that holds search params / form data.
	SearchParamVarRegex = regexp.MustCompile(
		`([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+(?:URLSearchParams|FormData)\b|[\w$.]+\.searchParams\b)`,
	)

	// MethodCallRegex: <ident>.get("name") etc.; used with SearchParamVarRegex.
	MethodCallRegex = regexp.MustCompile(
		`(?:^|[^\w$.])([A-Za-z_$][\w$]*)\.(?:get|getAll|has|set|append|delete)\(\s*["'` + "`" + `](` + paramName + `)["'` + "`" + `]`,
	)

	// HTMLNameRegex: name="..." of a form control in an HTML string. The
	// quotes may be escaped (the HTML sits inside a JS string).
	HTMLNameRegex = regexp.MustCompile(
		`(?i)<(?:input|select|textarea|button)\b[^<>]{0,400}?[\s"']name\s*=\s*(?:\\*["'])?(` + paramName + `)(?:\\*["']|[\s>/])`,
	)

	// ---- npm (see npm.go) -------------------------------------------------

	// NodeModulesRegex captures the package name (group 1: "name" or
	// "@scope/name") that follows node_modules in POSIX, Windows (also
	// JS-escaped "\\") and URL-encoded paths, e.g.
	// "webpack:///./node_modules/@babel/runtime/helpers/esm/extends.js".
	NodeModulesRegex = regexp.MustCompile(
		`node_modules(?:[/\\]+|%2[fF])` +
			`((?:@[A-Za-z0-9][A-Za-z0-9._~-]*(?:[/\\]+|%2[fF]))?[A-Za-z0-9][A-Za-z0-9._~-]*)`,
	)
)
