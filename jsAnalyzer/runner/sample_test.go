package runner

// Synthetic fixtures shared by the tests. Every "secret" below is made up
// and assembled from fragments (see secrets_test.go for why): none is, or
// ever was, a valid credential.

const (
	synthSlackHook   = "https://hooks.slack.com/services/" + "TSYNTH0001/BSYNTH0002/" + "syntheticSyntheticSyn1"
	synthStripeTest  = "sk_test_" + "SyntheticKeyForTests0001"
	synthCredURL     = "https://deploy:" + "Synth3ticPassw0rd" + "@git.internal.example"
	synthGitHubToken = "ghp_" + "nullTRUEfalse0000testEXAMPLEsample11"
	synthGeneric     = "9fK2mQ7xLp4Zt8Vb3Nc6"
)

// sampleJS is a synthetic bundle exercising secrets, npm paths, parameters
// and endpoints at once.
const sampleJS = `
/* synthetic test bundle */
var count = 0;
var cfg = {
    mode: "x",
    slackHook: "` + synthSlackHook + `",
    stripe: "` + synthStripeTest + `",
    repo: "` + synthCredURL + `/app.git",
    gh: "` + synthGitHubToken + `",
    apiKey: "your_api_key_here",
    secret_key: "xxxxxxxxxxxxxxxxxxxx",
    auth_token: "example_api_key_1",
    client_secret: "` + synthGeneric + `"
};
__webpack_require__("./node_modules/@scope-synth/ui-kit/dist/index.js");
__webpack_require__("./node_modules/react/index.js");
// webpack:///./node_modules/lodash/lodash.js
var win = "C:\\build\\node_modules\\left-pad\\index.js";
var again = "../node_modules/react/cjs/react.production.min.js";

fetch("/api/search?id=5&sort=asc", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({username: u, remember_me: true})});
axios.get("/v1/items", {params: {page: 1, per_page: 20}});
axios.post("/v1/orders", {product_id: p, quantity: q});
$.ajax({url: "/legacy/submit.php", type: "POST", data: {csrf_token: t, comment: c}});
var sp = new URLSearchParams(location.search);
var ref = sp.get("ref");
sp.set("utm_source", "x");
var fd = new FormData();
fd.append("avatar", file);
h.append("Content-Type", "text/html");
var html = '<form><input type="text" name="email"><input type="password" name="pass_word"></form>';
xhr.open("POST", "/internal/admin/export");
xhr.send("grant_type=password&client_id=web");
const u2 = ` + "`/api/users/${id}/posts?limit=${n}&offset=${o}`" + `;
var settings = "/users/me/settings", rel = "api/users", up = "../x.php", ver = "v2/items.json";
var sock = "wss://rt.internal.example/socket", cdn = "//cdn.internal.example/lib.js";
var withCreds = "https://user:pass@files.internal.example/x";
var noise = ["text/html", "application/json", "image/png", "MM/DD/YYYY", "/", "//", "^/api/(\\d+)$", "N/A", "1/2"];
var re = /"\/not\/a\/string"/g;
`
