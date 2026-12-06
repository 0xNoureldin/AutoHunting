package runner

import (
	"regexp"
	"strings"
	"testing"
)

var allOn = AnalyzeOptions{Subdomains: true, Cloud: true, Endpoints: true, Params: true, Npm: true, Secrets: true}

func analyzeSample(t *testing.T) ScanResult {
	t.Helper()
	res, err := AnalyzeJSContent(sampleJS, allOn)
	if err != nil {
		t.Fatalf("AnalyzeJSContent: %v", err)
	}
	return res
}

func secretByValue(res ScanResult, value string) *SecretMatch {
	for _, m := range res.SecretMatches {
		if m.Value == value {
			return m
		}
	}
	return nil
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// Bug 1: isPlausibleSecret refused every value starting with http(s)://
// and every value CONTAINING "test", "example", "0000", "true", "null"...
// so Slack webhooks, credentials in URLs and Stripe test keys were never
// reported.
func TestBug1StructuredSecretsSurviveTheFilters(t *testing.T) {
	res := analyzeSample(t)
	want := map[string]string{
		synthSlackHook:   "Slack Webhook URL",
		synthCredURL:     "Credentials in URL",
		synthStripeTest:  "Stripe Secret Key",
		synthGitHubToken: "GitHub Personal Access Token", // contains null, TRUE, false, 0000, test, EXAMPLE, sample
		"https://user:pass@files.internal.example": "Credentials in URL",
	}
	for value, pattern := range want {
		m := secretByValue(res, value)
		if m == nil {
			t.Errorf("secret %q (%s) was not reported; got %v", value, pattern, secretValues(res))
			continue
		}
		if m.PatternName != pattern {
			t.Errorf("secret %q reported as %q, want %q", value, m.PatternName, pattern)
		}
	}
}

func secretValues(res ScanResult) []string {
	var out []string
	for _, m := range res.SecretMatches {
		out = append(out, m.PatternName+"="+m.Value)
	}
	return out
}

// The placeholder filter still applies where it makes sense: to generic
// key/value patterns, and to the value as a whole.
func TestBug1PlaceholdersFilteredOnGenericPatternsOnly(t *testing.T) {
	res := analyzeSample(t)
	for _, placeholder := range []string{"your_api_key_here", "xxxxxxxxxxxxxxxxxxxx", "example_api_key_1"} {
		if m := secretByValue(res, placeholder); m != nil {
			t.Errorf("placeholder %q reported as a secret (%s)", placeholder, m.PatternName)
		}
	}
	if m := secretByValue(res, synthGeneric); m == nil || m.PatternName != "Generic API Key/Secret" {
		t.Errorf("generic secret %q not reported as Generic API Key/Secret: %v", synthGeneric, secretValues(res))
	}

	// One finding per value: the generic pattern must not repeat what a
	// specific pattern already named.
	seen := map[string]string{}
	for _, m := range res.SecretMatches {
		if prev, dup := seen[m.Value]; dup {
			t.Errorf("value %q reported twice (%s and %s)", m.Value, prev, m.PatternName)
		}
		seen[m.Value] = m.PatternName
	}
}

func TestIsPlausibleSecretIsNotASubstringBlacklist(t *testing.T) {
	for _, v := range []string{
		synthSlackHook, synthCredURL, synthStripeTest, synthGitHubToken,
		"http://deploy:" + "Synth3ticPassw0rd" + "@10.0.0.1",
		"sk_live_" + "undefinedNull1111Dummy0000", // words of the old blacklist inside a token
	} {
		if !isPlausibleSecret(v) {
			t.Errorf("isPlausibleSecret(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"", "short", "xxxxxxxxxxxxxxxxxxxxxxxx", "AKIAIOSFODNN7EXAMPLE"} {
		if isPlausibleSecret(v) {
			t.Errorf("isPlausibleSecret(%q) = true, want false", v)
		}
	}
}

func TestGenericValueFilter(t *testing.T) {
	reject := []string{
		"your_api_key_here", "YOUR-SECRET-TOKEN", "changeme", "<your-api-key>", "${API_KEY}", "{{secret}}",
		"example_token", "insert_token_here", "xxxxxxxxxxxxxxxx", "passwordRequired",
		"https://example.test/get-key", "/api/v1/token/refresh", "uploads/avatars/default.png",
		"Enter your password", "undefined",
	}
	for _, v := range reject {
		if isPlausibleGenericValue(v, true) {
			t.Errorf("isPlausibleGenericValue(%q) = true, want false", v)
		}
	}
	accept := []string{synthGeneric, "aB3dE6gH9jK2mN5pQ8sT", "Zx9-Qw7_Er5.Ty3+Ui1="}
	for _, v := range accept {
		if !isPlausibleGenericValue(v, true) {
			t.Errorf("isPlausibleGenericValue(%q) = false, want true", v)
		}
	}
	// Not quoted: in JavaScript that is code, so it must look like a token.
	for _, v := range []string{"process.env.API_KEY", "this.config.apiSecretValue", "someIdentifierName"} {
		if isPlausibleGenericValue(v, false) {
			t.Errorf("isPlausibleGenericValue(%q, unquoted) = true, want false", v)
		}
	}
}

// Bug 2: npm packages were never extracted (the regex had no capture
// group and the code read group 1).
func TestBug2NpmPackages(t *testing.T) {
	res := analyzeSample(t)
	want := []string{"@scope-synth/ui-kit", "left-pad", "lodash", "react"}
	if strings.Join(res.NpmPackages, ",") != strings.Join(want, ",") {
		t.Errorf("npm_packages = %v, want %v", res.NpmPackages, want)
	}
}

func TestExtractNpmPackages(t *testing.T) {
	cases := map[string][]string{
		`webpack:///./node_modules/@babel/runtime/helpers/esm/extends.js`:         {"@babel/runtime"},
		`"C:\\Users\\ci\\app\\node_modules\\lodash\\lodash.js"`:                   {"lodash"},
		`D:\src\node_modules\@types\node\index.d.ts`:                              {"@types/node"},
		`../node_modules/chart.js/dist/chart.js and ./node_modules/chart.js/auto`: {"chart.js"},
		`node_modules/.pnpm/react-dom@18.2.0/node_modules/react-dom/index.js`:     {"react-dom"},
		`/app/node_modules/a/node_modules/b/index.js`:                             {"a", "b"},
		`webpack://app/./node_modules%2F@scope%2Fpkg%2Findex.js`:                  {"@scope/pkg"},
		`see node_modules/ and node_modules/.bin/tool, node_modules/@scope/`:      nil,
		`no modules here`: nil,
	}
	for in, want := range cases {
		got := ExtractNpmPackages(in)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("ExtractNpmPackages(%q) = %v, want %v", in, got, want)
		}
	}
}

// Bug 3: "parameters" held every assignment of the code ("count = 0",
// "cfg = {") and whole secret strings. It must hold parameter names only.
func TestBug3ParametersAreNamesOnly(t *testing.T) {
	res := analyzeSample(t)
	want := []string{
		"id", "sort", // query string of a path
		"limit", "offset", // query string in a template literal
		"username", "remember_me", // body: JSON.stringify({...})
		"page", "per_page", // params: {...}
		"product_id", "quantity", // axios.post(url, {...})
		"csrf_token", "comment", // data: {...}
		"ref", "utm_source", // URLSearchParams .get / .set
		"avatar",             // FormData.append
		"email", "pass_word", // <input name="...">
		"grant_type", "client_id", // xhr.send("a=1&b=2")
	}
	for _, w := range want {
		if !contains(res.Parameters, w) {
			t.Errorf("parameter %q missing; got %v", w, res.Parameters)
		}
	}
	if len(res.Parameters) != len(want) {
		t.Errorf("got %d parameters, want %d: %v", len(res.Parameters), len(want), res.Parameters)
	}

	nameRe := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_\-\[\]\.]{0,63}$`)
	for _, p := range res.Parameters {
		if !nameRe.MatchString(p) || len(p) < 2 {
			t.Errorf("parameter %q is not a parameter name", p)
		}
	}
	for _, bad := range []string{
		"count", "cfg", "mode", "count = 0", "cfg = {", // assignments
		"method", "headers", "body", "params", "data", "url", "type", // request config keys
		"Content-Type",                            // a header, not a parameter
		"slackHook", "stripe", "apiKey", "u", "p", // config keys, one-letter names
	} {
		if contains(res.Parameters, bad) {
			t.Errorf("parameters contains %q: %v", bad, res.Parameters)
		}
	}
	for _, p := range res.Parameters {
		if strings.Contains(p, "sk_test_") || strings.Contains(p, "hooks.slack.com") || strings.ContainsAny(p, " ={\"'") {
			t.Errorf("parameters contains code or a secret: %q", p)
		}
	}
}

func TestExtractParameters(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"query string", `var u = "https://api.example.test/v1/list?page=2&per_page=50&filter[status]=open#top";`, []string{"filter[status]", "page", "per_page"}},
		{"concatenated", `u = base + "?token=" + t + "&redirect_uri=" + r;`, []string{"redirect_uri", "token"}},
		{"html entity", `a = "/x?aa=1&amp;bb=2";`, []string{"aa", "bb"}},
		{"keywords and single letters dropped", `s = "?a=1&return=2&class=3&ok=4";`, []string{"ok"}},
		{"fetch body", `fetch(u, {method: "POST", body: JSON.stringify({ email, "display-name": n, nested: {inner: 1}, ...rest, [k]: 2, save() {} })})`, []string{"display-name", "email", "nested"}},
		{"params object, minified", `e.get(t,{params:{q:n,order_by:"id",limit:10}})`, []string{"limit", "order_by"}},
		{"URLSearchParams object", `new URLSearchParams({ client_id: c, scope: "openid" })`, []string{"client_id", "scope"}},
		{"search params calls", `const v = new URL(location.href).searchParams.get("return_to"); url.searchParams.set('lang', l); new URLSearchParams(location.search).has("debug_mode")`, []string{"debug_mode", "lang", "return_to"}},
		{"tracked variable", `var t=new URLSearchParams(e);t.append("state",s);var r=t.get("code");cache.get("not_a_param")`, []string{"code", "state"}},
		{"form data", `var f = new FormData(); f.append("file", blob, "a.png"); f.append('description', d);`, []string{"description", "file"}},
		{"headers are not parameters", `h.append("Content-Type", "application/json"); h.append("X-Requested-With", "x"); headers.append("Authorization", t)`, nil},
		{"html template", "var t = `<input type=\"hidden\" name=\"csrf\"><select name='country'></select><textarea name=bio></textarea><div name=\"nope\"></div>`;", []string{"bio", "country", "csrf"}},
		{"escaped html", `var t = "<input type=\"text\" name=\"first_name\">";`, []string{"first_name"}},
		{"assignments are not parameters", `var count = 0; let cfg = { retries: 3, name: "x" }; a.b = c; total += 1;`, nil},
		{"request config is not data", `client.post(url, {headers: {Accept: "x"}, timeout: 5})`, nil},
		{"form encoded body", `xhr.send("user_name=" + u); xhr.send("aa=1&bb=2");`, []string{"aa", "bb"}},
	}
	for _, c := range cases {
		got := ExtractParameters(c.src)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: ExtractParameters = %v, want %v", c.name, got, c.want)
		}
	}
}

// Bug 4: endpoints only matched full URLs and paths under /api, /v1,
// /auth...; matches kept a leading quote; "https://user:pass@host/x" was
// cut to "https://user".
func TestBug4Endpoints(t *testing.T) {
	res := analyzeSample(t)
	want := []string{
		"/users/me/settings",     // was missed: not under /api, /v1 ...
		"/internal/admin/export", // was missed
		"/api/search?id=5&sort=asc",
		"/v1/items", "/v1/orders", "/legacy/submit.php",
		"/api/users/{var}/posts?limit={var}&offset={var}", // template literal
		"api/users", "../x.php", "v2/items.json", // relative: slash or known extension
		"wss://rt.internal.example/socket",
		"//cdn.internal.example/lib.js",              // protocol-relative
		"https://user:pass@files.internal.example/x", // was cut to "https://user"
		synthSlackHook,
		synthCredURL + "/app.git",
	}
	for _, w := range want {
		if !contains(res.Endpoints, w) {
			t.Errorf("endpoint %q missing; got %v", w, res.Endpoints)
		}
	}
	if len(res.Endpoints) != len(want) {
		t.Errorf("got %d endpoints, want %d: %v", len(res.Endpoints), len(want), res.Endpoints)
	}
	for _, e := range res.Endpoints {
		if strings.ContainsAny(e, "\"'`") {
			t.Errorf("endpoint %q carries a quote", e)
		}
		if strings.Contains(e, "${") {
			t.Errorf("endpoint %q carries a template expression", e)
		}
	}
	for _, noise := range []string{
		"text/html", "application/json", "image/png", "MM/DD/YYYY", "/", "//", "N/A", "1/2",
		"^/api/(\\d+)$", "https://user", "/not/a/string",
	} {
		if contains(res.Endpoints, noise) {
			t.Errorf("endpoints contains noise %q", noise)
		}
	}
	for _, e := range res.Endpoints {
		if strings.Contains(e, "node_modules") {
			t.Errorf("node_modules path %q belongs to npm_packages, not endpoints", e)
		}
	}
}

func TestClassifyEndpoint(t *testing.T) {
	keep := map[string]string{
		"/a/b":                        "/a/b",
		"/users/:id/avatar":           "/users/:id/avatar",
		"/files/*":                    "/files/*",
		"/odata/$metadata":            "/odata/$metadata",
		"/graphql":                    "/graphql",
		"/search?q=x&page=2#results":  "/search?q=x&page=2#results",
		"api/users":                   "api/users",
		"api/v2/users/{var}":          "api/v2/users/{var}",
		"{var}/users":                 "{var}/users",
		"../x.php":                    "../x.php",
		"./assets/data.json":          "./assets/data.json",
		"v2/items.json":               "v2/items.json",
		"export.aspx?id=1":            "export.aspx?id=1",
		"bundle.mjs":                  "bundle.mjs",
		"image/upload":                "image/upload",
		"HTTPS://Api.Example.test/V1": "HTTPS://Api.Example.test/V1",
		"ws://127.0.0.1:8080/live":    "ws://127.0.0.1:8080/live",
		"https://{var}/api/v1":        "https://{var}/api/v1",
		"https://a.example.test/x.":   "https://a.example.test/x", // trailing punctuation
		"//static.example.test":       "//static.example.test",
		"  /trimmed/path  ":           "/trimmed/path",
	}
	for in, want := range keep {
		got, ok := classifyEndpoint(in)
		if !ok || got != want {
			t.Errorf("classifyEndpoint(%q) = %q, %v; want %q, true", in, got, ok, want)
		}
	}
	drop := []string{
		"", "/", "//", "///", "/.", "/*", "//div", "hello", "hello world", "/has space/x",
		"text/html", "application/json", "application/x-www-form-urlencoded", "image/svg+xml",
		"multipart/form-data", "application/vnd.api+json", "font/woff2",
		"MM/DD/YYYY", "DD/MM/YYYY", "yyyy/MM/dd", "M/D/YY", "HH/mm",
		"1/2", "24/7", "12/25/2020", "N/A", "n/a", "km/h", "and/or", "true/false", "I/O",
		"America/New_York", "Europe/London", "Etc/GMT+1",
		"^/api/(\\d+)$", "/^[a-z]+$/", "/foo$", "/(.*)", "\\/", "/[^/]+/",
		"./node_modules/react/index.js", "@scope/pkg/file", "a//b",
		"http://www.w3.org/2000/svg", "http://", "https://{var}", "ftp://files.example.test/x",
		"e.target.value", "index", "jquery", "<div>/x</div>", "a.b", "{var}/{var}",
		"data:image/png;base64,AAAA", "javascript:void(0)",
	}
	for _, in := range drop {
		if got, ok := classifyEndpoint(in); ok {
			t.Errorf("classifyEndpoint(%q) = %q, true; want it dropped", in, got)
		}
	}
}

func TestExtractEndpoints(t *testing.T) {
	src := "" +
		"// docs: https://docs.example.test/guide (see https://docs.example.test/faq).\n" +
		"const a = `https://api.example.test/v1/users/${user.id}/keys`;\n" +
		"const b = `${BASE}/orders/${id}?expand=${x ? 'items' : \"none\"}`;\n" +
		"const c = JSON.parse('{\"upload\":\"/internal/upload\",\"cdn\":\"https:\\/\\/cdn.example.test\\/a.js\"}');\n" +
		"const d = '<a href=\"/account/settings\">x</a>';\n" +
		"const e = 'it\\'s \"/quoted/path\" here';\n" +
		"var f = x / y / z; var g = /\"\\/in\\/regex\"/.test(s);\n" +
		"/* \"/in/comment\" */ // '/in/line/comment'\n" +
		"msg = \"Visit https://help.example.test/start for more\";\n"
	got := ExtractEndpoints(src)
	want := []string{
		"/account/settings",
		"/internal/upload",
		"/quoted/path",
		"https://api.example.test/v1/users/{var}/keys",
		"https://cdn.example.test/a.js",
		"https://docs.example.test/faq",
		"https://docs.example.test/guide",
		"https://help.example.test/start",
		"{var}/orders/{var}?expand={var}",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("ExtractEndpoints:\n got %q\nwant %q", got, want)
	}
}
