# AutoHunting

**Recon automation for bug bounty hunting.** One command, **oneClick**, runs the whole recon of a
target. It is built on a set of tools that also work on their own.

![Go](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white)
![License: PolyForm Noncommercial](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue)

**Contents:** [oneClick](#oneclick) · [Quick start](#quick-start) · [How it works](#how-it-works) ·
[Pipeline](#pipeline) · [Flags](#flags) · [The tools](#the-tools) ·
[Using the tools on their own](#using-the-tools-on-their-own) ·
[Traffic policy](#target-traffic-policy-all-tools) · [License](#license)

---

## oneClick

The whole recon in one command: `oneclick -d example.com -full`

- **17 stages**, from subdomains to the report. Every stage builds on what the earlier ones found.
- **Nothing found late is left behind**: new hosts go through every stage in follow-up rounds.
- **Safe to stop**: results are saved as it goes. Resume a run, or skip a slow stage.
- **Nothing hides**: every source reports how many results it found, so a broken one shows.
- **One scope, one traffic policy** for every tool: rate limit, headers, proxy, exclusions.

### The flow at a glance

Every stage, what it needs and gives, the follow-up loop, and which stage uses which.
Click the poster for full size ([HTML version](docs/poster/oneclick-flow.html)).

[![oneClick flow poster](docs/poster/oneclick-flow.png)](docs/poster/oneclick-flow.png)

### Quick start

Needs Go 1.25 or newer. Optional: `nuclei` (for `-nuclei`), Chrome/Chromium (for `-screenshots`).

```bash
git clone https://github.com/0xNoureldin/AutoHunting.git
cd AutoHunting
go install ./oneClick/cmd/oneclick     # puts oneclick in $(go env GOPATH)/bin: keep it on your PATH

oneclick -d example.com -full          # everything
```

`-full` (alias `-all`) turns on every discovery technique: `-active -mutations -recursive
-fuzz-subs -fuzz-urls -vhost -port-scan`. Each can still be tuned with its own flag. Without
`-full` the run is fast and passive-first; the "always on" stages still run. A polite,
program-compliant full run:

```bash
oneclick -d example.com -full -rate 10 -H "X-Bug-Bounty: yourhandle" -exclude out-of-scope.txt
```

- **Where results go:** `./<target>_<timestamp>/` in the folder you run it from. **Open
  `report.html` first.**
- **Sub-tools** are compiled once into `<repo>/bin` on first use. Set `AUTOHUNTING_HOME` if you
  move the clone, or `AUTOHUNTING_BIN` to run from prebuilt binaries without Go.
- **Without installing:** `go run . <flags>` from `oneClick/cmd/oneclick` works the same.
- **API keys, once:** copy the entries you have from `SubEnum/cmd/subenum/config.example.yaml`
  into `SubEnum/cmd/subenum/config.yaml` (not tracked by git). URLEnum reads the same file. Keys
  are removed from logs, errors and the stats report. `GITHUB_TOKEN` (for `-github-org`) and
  `ONECLICK_NOTIFY_URL` (for notifications) come from the environment and are never written to
  the run directory.

### How it works

SubEnum, URLEnum, jsAnalyzer and vhoster are run as separate programs (with a per-stage time
limit: a tool that hangs is stopped and the run continues with what it wrote). DNS, port
discovery, HTTP probing, the takeover check and all analysis run inside oneClick itself, on one
shared model of the target that is saved under `state/` as it grows. Consequences:

- **Nothing found late is left behind.** A host that first shows up in a URL, a JS file, a TLS
  certificate, a CSP header, a redirect or an address range goes through DNS, the port sweep,
  the HTTP probe, URL enumeration and JS analysis in a follow-up round (`-rounds`, default 2).
  What is still unprocessed when the rounds run out is listed in `unprocessed_hosts.txt`.
- **Resume continues, it does not restart.** `oneclick -resume <dir>` restores the settings,
  skips finished stages and carries on with the hosts, ports and JS files not covered yet. A
  stage whose tool failed is *not* marked done and runs again. Ctrl+C stops the running tool
  (and its headless browser), saves, and prints the resume command. A tool stopped by
  `-max-stage-time` still writes its results and per-source counts, so the report shows which
  source was slow.
- **Skip a stage that takes too long.** Type `s` and Enter in the terminal (or create a file
  named `SKIP` in the output folder) and the running stage stops, keeps everything it found so
  far, and the run continues with the next stage. A skipped stage counts as done (it is not run
  again on `-resume`) and is listed in `SUMMARY.txt`. A tool gets up to 90 seconds to save
  what it found, and the run says every 10 seconds what it is waiting for; `s` and Enter again
  stops the tool at once. `h` and Enter prints the controls. The banner at the start shows a
  `controls` line: a run started without it is an older version that ignores `s`.
- **Interruptions don't corrupt results.** Every file oneClick and its tools write is written
  to a temporary file and renamed over the old one, so a crash, Ctrl+C or power loss leaves
  either the old or the new version, never half a file. Tools are stopped gracefully (on
  Windows with Ctrl+Break) and get 90 seconds to save before they are killed. Synced folders
  (OneDrive, Dropbox, Google Drive, iCloud) can lock files while uploading: oneClick retries,
  but warns at the start; prefer an output folder outside them (`-o C:\recon\target`).
- **Nothing a tool found is lost.** SubEnum and URLEnum write to their own files in `state/`,
  which are merged into `subdomains.txt` and `urls.txt` (URLs of any length, millions of them).
  A merge that fails is tried again before every later stage, a tool that runs again never
  writes over output that is not merged yet, every run starts by merging what an earlier one
  could not, and the report checks once more. Anything that still makes the results incomplete
  is listed in red at the end, at the top of `SUMMARY.txt` and `report.html`, with what to do,
  and the exit code is 2.
- **Scope is enforced everywhere.** The targets given with `-d`/`-f` are the scope: nothing
  outside them or their subdomains is resolved, probed or crawled. `-exclude` removes hosts,
  wildcards, IPs or CIDRs from it for every tool.
- **One traffic policy.** `-rate`, `-H`, `-ua`, `-proxy` and `-exclude` apply to every request
  any tool sends to the target (HTTP clients, the headless browser, port and vhost probes).
  Requests to third-party APIs never carry the target headers.

### Pipeline

| # | Stage | What it does | Main outputs |
|---|---|---|---|
| 1 | Subdomains | SubEnum: passive sources; with flags zone transfer, DNS brute-force, permutations, recursion below found subdomains. Wildcard zones are handled: names that only match the wildcard are kept when the web server answers them differently. | `subdomains.txt` |
| 2 | Address ranges (`-asn`, `-cidr`) | Sweeps the target's own prefixes for web servers and collects the names on their certificates and PTR records. | `range_hosts.txt`, `range_prefixes.txt` |
| 3 | DNS | A/AAAA with the full CNAME chain, CDN detection, NXDOMAIN vs SERVFAIL vs dangling alias; zone records (NS, SOA, MX, TXT, CAA, DMARC) and registration data. SPF addresses are added as the target's own servers. | `resolved.txt`, `ips.txt`, `cnames.txt`, `unresolved.txt`, `dns_records.txt`, `whois.txt` |
| 4 | Ports | Always: a sweep of 29 common web ports per address (so `:8080`, `:8443`, `:9000`... are found). With `-port-scan`: top 100 / `-ports` / `-all-ports` on the target's own addresses; CDN addresses and tarpits are skipped. Before the first sweep a self-test connects to addresses that cannot exist (RFC 5737): if that succeeds, something on your network (firewall, VPN, antivirus, proxy) answers every connection itself and port discovery is skipped with a warning, because every port would look open. Addresses that accept nearly every port are listed once in `tarpits.txt` and ignored. | `ports.txt`, `ports_by_ip.txt` (ports other than 80/443/8080/8443; every open web port is in `live_hosts.txt`), `tarpits.txt` |
| 5 | HTTP probe | Every open web port of every host: status, title, server, technologies, redirect, certificate names, CSP hosts, favicon hash, body hash, `<script src>` URLs. Identical pages and shared favicons are grouped; generic WAF block pages are separated from real 403s. | `live_hosts.txt`, `http_probe.txt/.json`, `403.txt`, `403_generic.txt`, `favicons.txt`, `page_clusters.txt`, `tls_related_names.txt` |
| 6 | Takeover check | Every hop of every CNAME chain against the can-i-take-over-xyz fingerprints (refreshed weekly, built-in fallback): unclaimed-service pages, dangling aliases, unregistered alias targets, broken NS delegations, NS/MX of the root domains. Also lists hosts that resolve to a cloud address where nothing answers. | `takeovers.txt`, `dangling_cnames.txt`, `no_web_service.txt` |
| 7 | NemesIIS (CVE-2026-142748) | Every service that shows IIS / ASP.NET (Server header, `X-Powered-By`, `X-AspNet-Version`, the ASP.NET session cookie) or hides its Server header: iisniper's header-marker request, then one body-marker request per known WinSxS web-admin directory. A hit needs the injected code to have run: a random marker in the `X-Marker` response header, or `NEMESIIS-RCE:<machine name>` in the body (written in two pieces, so a server that echoes the URL never matches). The injected code only sets a header or writes text: nothing is written to the target and no command runs. | `iis_nemesiis.txt` |
| 8 | CVE checks | Drupal (CVE-2026-132165, CVE-2026-136716: only when `/core/install.php` is reachable), GeoServer (CVE-2026-120705, CVE-2026-129243), WordPress (CVE-2026-119977), Roundcube (CVE-2025-49113), SharePoint Server (CVE-2026-20963, -45659, -58644, -50522) and Rejetto HFS 3 (CVE-2026-61500) on every service. Only pages any visitor can open are fetched, redirects are followed on the same host only, and the verdict comes from the version the server itself discloses compared with the vendor's fixed versions: **VULNERABLE** (affected version), **UNVERIFIED** (product confirmed, version hidden or ambiguous: check by hand), nothing (absent or fixed). Version checks cannot see fixes a Linux distribution backported. | `vuln_findings.txt`, `vuln_unverified.txt` |
| 9 | Vhosts / origins (`-vhost`) | Asks the target's **own** web servers (never a CDN's addresses) for names by Host header *and* SNI: wordlist names, stale names, and the names that sit behind a CDN. Finds hosts without a DNS record and origin servers that answer directly (CDN/WAF bypass, confirmed by comparing with the page served through the CDN). Found names are pinned to their address so every later stage can reach them. | `vhost_subdomains.txt`, `vhost_details.txt`, `vhost_403.txt`, `origin_ips.txt`, `resolve_overrides.txt` |
| 10 | API discovery (`-active`) | OpenAPI/Swagger documents, doc pages, GraphQL (and introspection), OpenID configuration, WADL/WSDL, Spring actuators on every live service; endpoints and parameters are extracted from the documents. | `api_docs.txt/.json`, `api_endpoints.txt`, `api_methods.txt`, `api_params.txt`, `graphql.txt` |
| 11 | URLs | URLEnum: Wayback Machine, Common Crawl, urlscan, OTX, VirusTotal, robots.txt, sitemaps on every live service (including non-standard ports); with `-active` crawling and a headless browser, with `-fuzz-urls` path fuzzing. | `urls.txt`, `urls_meta.jsonl` |
| 12 | JS analysis | jsAnalyzer on every `.js/.mjs/.cjs` file and source map: secrets (with surrounding code), endpoints, parameters, cloud buckets, subdomains, npm packages; original sources recovered from source maps; archived copies of files that are gone. `-verify-secrets` checks keys against their API. Every JS file is analyzed (no cap unless you set `-max-js` or `-js-versions`), in the order that makes stopping early cost least: scripts on live pages, then files on live hosts, then files known only from archives; every file's first version (another build hash, cache buster, store id or query) before any file's second. To stop early, skip the stage (`s` + Enter): the rest is analyzed in the next round or on `-resume`. A file that is gone (404, 403, an HTML page) is not tried again; one that timed out is retried once. | `secrets.json`, `js_endpoints.txt`, `js_params.txt`, `cloud_buckets.txt`, `npm_packages.txt`, `js_subdomains.txt`, `js_source_files.txt`, `js_not_analyzed.txt`, `js_failed.txt` |
| 13 | Follow-up rounds | Resolves, probes, enumerates and analyzes everything stages 5-12 discovered, until nothing new appears; the takeover, NemesIIS and CVE checks then run on the new services. | `unprocessed_hosts.txt` |
| 14 | Checks | Every bucket reference (from JS and CNAMEs) for public listing / public ACL / non-existence; every npm package name for being unclaimed on the public registry (dependency confusion). | `cloud_buckets_checked.txt`, `npm_unclaimed.txt` |
| 15 | URL intel | Parameters, gf-style candidates per vulnerability class (by parameter name *and* value shape), sensitive files, documents. | `params.txt`, `urls_with_params.txt`, `gf/*.txt`, `sensitive_files.txt`, `documents.txt` |
| 16 | Categories | Admin, dev/test and API hosts and URLs (admin, administrator, dashboard, backstage, internal, intranet, superadmin, panel, manage...). The files are written from the first stage on and updated after every stage, so they can be used while the run goes on; this stage writes the final version. | `admin.txt`, `dev.txt`, `api.txt` |
| 17 | Extras | `-related` (other domains of the same owner: leads only, never tested), `-github-org` (secrets in public repositories), `-nuclei`, `-screenshots`. | `related_domains.txt`, `github_leaks.txt`, `nuclei_findings.txt`, `screenshots/` |
| | Report | Everything on one page, the machine-readable inventory, the diff with a previous run, the notification. | `report.html`, `inventory.json/.jsonl`, `SUMMARY.txt`, `diff.txt/.json`, `source_stats.txt/.json` |

Stages 3-8 and 11-16 always run. The NemesIIS and CVE checks remember the services they finished: `-resume` does not ask them again, a skipped check stays skipped, and services found by the vhost stage and the follow-up rounds are checked too. **Open `report.html` first**: findings sorted by priority
(confirmed NemesIIS hosts, vulnerable product versions, takeover leads, confirmed origin servers, open or unclaimed buckets, unclaimed npm packages,
verified secrets, nuclei results), a filterable host table with tags and screenshots, the
secrets, and the per-source statistics.

### Flags

```text
Targets and output
  -d <domain[,domain]>   target domain(s) = the scope        -f <file>   file of domains
  -o <dir>               output directory                    -resume <dir>  continue a run

Discovery depth
  -full                  everything below
  -active                zone transfer, crawling, headless browser, API discovery
  -mutations             permutation-based subdomain guessing
  -recursive             enumerate again below found subdomains
  -fuzz-subs / -sw <f>   DNS brute-force (downloaded wordlist, or your own)
  -fuzz-urls / -uw <f>   path fuzzing (downloaded wordlist, or your own)
  -vhost                 virtual hosts and origin servers   (-vhost-max-targets, default 25)
  -port-scan             top 100 ports; -all-ports, -ports 1-1000,8443; -web-ports for the sweep
  -asn AS64500 / -cidr 198.51.100.0/24   the target's own address space (-max-range-ips)
  -rounds <n>            follow-up rounds (default 2)

Target etiquette (every request to the target, from every tool)
  -rate <n>              requests per second per host
  -H "Name: value"       extra header, repeatable (the bug bounty header a program requires)
  -ua <ua>               User-Agent (default: a current browser's)
  -proxy <url>           http:// or socks5:// proxy, e.g. Burp (port scanning is skipped)
  -exclude <file>        out-of-scope hosts, wildcards, IPs, CIDRs

Optional integrations
  -related               other domains of the same owner (DomEnum)
  -github-org <org>      secrets in the org's public repositories (needs GITHUB_TOKEN)
  -verify-secrets        check found keys against their own API (read-only calls)
  -nuclei / -nuclei-args "<args>"   run nuclei on the live services (must be installed)
  -screenshots           screenshot every live service (needs Chrome/Chromium)
  -diff <previous run>   what is new since an earlier run
  -notify <webhook>      digest to Slack/Discord/Mattermost/Google Chat (or ONECLICK_NOTIFY_URL)

Performance and output
  -c <n>                 concurrency (default 10)
  -t / -ut <seconds>     request timeout / URL-enumeration timeout (60; 300 with deep flags)
  -max-stage-time <dur>  stop a tool after this long and continue (default 6h, 0 = no limit)
  -max-js <n>            at most n JS files per run (default: all); -js-versions <n>: at most n
                         versions of each file (default: all); -js-all ignores both
  -resolvers <ip,ip>     DNS servers to use (default: the system's, on Windows those of the network adapters)
  -live / -quiet-stages  stream the tools' output to the terminal / only banners and summaries

While it runs
  s + Enter              skip the running stage (keeps its results); or create a file named SKIP in the output folder
  s + Enter again        while it stops: stop its tool at once (without the 90s to save)
  Ctrl+C                 stop and save (continue with -resume <dir>); twice = exit at once
```
`oneclick -h` prints the full description of every flag.

**Monitoring a target.** Run the same command on a schedule and point each run at the previous
one: `oneclick -d example.com -diff ./example.com_<previous> -notify <webhook>`. `diff.txt`
lists what appeared and disappeared per result file, and the notification carries the counts
and the high-priority findings (never secret values).

### Results per source

Every passive source and every active method reports:

| column | meaning |
|---|---|
| `raw` | everything the source returned |
| `valid` | usable, in-scope results |
| `new` | results no earlier source had already found |
| `status` | `ok`, `partial` (some queries failed), `empty` (ran, returned nothing), `error` (failed), `none` (a check that found nothing -- normal), `skipped` (no API key, or the feature is off) |

The table is printed at the end of the run, saved as `source_stats.txt` / `.json`, shown in
`report.html` and appended to `oneclick.log`; after SubEnum and URLEnum finish a one-line
digest is printed right away. Sources that returned 0 results or failed are listed under
`RETEST` with their last error (with any API key removed).

### Things to know

- `-verify-secrets` *uses* the keys it finds (read-only identity calls). Only enable it where
  the program allows that.
- `-related` and the names in `tls_related_names.txt` are leads to check against the program's
  scope; oneClick never tests them.
- A run directory written by an older oneClick version cannot be resumed by this one (the
  pipeline changed); start a new run.
- **`urls.txt` much smaller than `state/urlenum_out.txt`?** Versions before this fix lost all
  of URLEnum's URLs when one of them was longer than 1 MB. `oneclick -resume <dir>` with this
  version adds them to `urls.txt` and analyzes the JS files that were missed.
- With `-proxy`, raw port scanning is skipped (it cannot go through an HTTP proxy) and the
  default web ports are probed instead.

---

## The tools

Each tool works on its own. "oneClick" says where the pipeline uses it.

**Discovery**

| Tool | What it does | oneClick |
|---|---|---|
| [SubEnum](SubEnum) | Subdomains: passive sources, brute-force, permutations, recursion | stage 1 |
| [DomEnum](DomEnum) | Other domains of the same company (crt.sh, WHOIS APIs) | `-related` |
| [asn2cidr](asn2cidr) | ASN to IP ranges (CIDR) | |
| [cidr2ips](cidr2ips) | IP ranges to single addresses | |
| [dnsenum](dnsenum) | DNS records of hosts | |
| [whois](whois) | WHOIS lookup: owner and registration data | |
| [portScanner](portScanner) | Port scanner: top 100, ranges or all ports | stage 4 |
| [vhosts](vhosts) (vhoster) | Hidden virtual hosts and origin servers behind a CDN | stage 9 |

**Content**

| Tool | What it does | oneClick |
|---|---|---|
| [URLEnum](URLEnum) | URLs: web archives, crawler, headless browser, path fuzzing | stage 11 |
| [jsAnalyzer](jsAnalyzer) | Secrets, endpoints, params, buckets, npm names in JS and source maps | stage 12 |
| [fuzzing](fuzzing) | HTTP path fuzzer that compares against a baseline | |

**Secrets and supply chain**

| Tool | What it does | oneClick |
|---|---|---|
| [GithubScanner](GithubScanner) (ghscan) | Secrets in an organization's GitHub repositories and commits | `-github-org` |
| [DockerScanner](DockerScanner) (dockerhunter) | Secrets inside Docker images | |
| [npm](npm) | Secrets inside an npm package's latest version | |
| [s3](s3) | What an S3 bucket allows: listing, policy, ACL | |
| [AI_Validator](AI_Validator) | AI service that tells whether a text is a real API key | |
| [regex](regex) | Patterns for endpoints, parameters, emails, IPs | |

**Testing**

| Tool | What it does | oneClick |
|---|---|---|
| [jwt](jwt) | Decodes a JWT and tries to crack its HMAC secret | |
| [nuclei](nuclei) | Runs nuclei templates by tag or ID and parses the results | |

**Shared**

| Tool | What it does | oneClick |
|---|---|---|
| [netx](netx) | One layer for every request to the target: rate, headers, proxy, scope | every stage |

oneClick does DNS, HTTP probing, takeover checks, bucket and npm checks itself, and runs the
`nuclei` binary directly for `-nuclei`.

---

## Using the tools on their own

Click a tool to open its usage.

<details>
<summary><b>SubEnum: subdomains</b></summary>

Enumerates subdomains. In `SubEnum/cmd/subenum`:
```bash
go run . -h
go run . -i domains.txt -o subs.txt -stats stats.json                    # passive sources
go run . -active -c 10 -i domains.txt -o subs.txt                        # + zone transfer
go run . -mutations -c 20 -i domains.txt -o subs.txt                     # + permutation guessing
go run . -w wordlist.txt -i domains.txt -o subs.txt                      # + DNS brute-force
go run . -recursive -w wordlist.txt -i domains.txt -o subs.txt           # + enumerate below found subdomains
```
`-active` (zone transfer against every name server), `-mutations` (alterx permutations),
`-w <wordlist>` (DNS brute-force) and `-recursive` (passive sources and brute-force again below
the subdomains that were found; `-recursive-words`, `-recursive-max` bound it) are independent
and combine freely. Things worth knowing:
- **Wildcard zones.** A name that only matches the zone's wildcard is not thrown away: it is
  requested over HTTP next to random sibling names and kept when the server answers it
  differently. Dangling aliases (NXDOMAIN with a CNAME) are kept too -- they are the takeover
  candidates.
- **Results are written as the run goes** (`-o` is rewritten atomically after every step, and
  DNS brute-force keeps names as they resolve), so an interrupted run keeps what it found. On
  Ctrl+C or SIGTERM the names and the `-stats` report are written before exiting (code 130):
  sources that were still running are listed as stopped, later steps as not reached. The exit
  code is 1 only for a fatal problem (unreadable input/wordlist/config); a failed source is
  recorded in `-stats` and the run continues.
- **API keys** go in `config.yaml` next to the binary's source (template:
  `config.example.yaml`), or in the directory named by the `F` environment variable. Key values
  are removed from every log line, error and the stats file. Requests to the sources verify TLS
  certificates (`SUBENUM_INSECURE_TLS=1` turns that off).

</details>

<details>
<summary><b>URLEnum: URLs</b></summary>

Enumerates URLs. In `URLEnum/cmd/URLEnum`:
```bash
go run . -i subs.txt -subs -o urls.txt -pc 20 -ac 50 -timeout 400 -active      # passive + crawl + headless
go run . -i subs.txt -subs -o urls.txt -w wordlist.txt                          # + path fuzzing
go run . -i subs.txt -subs -o urls.txt -scope roots.txt -seeds live.txt -stats stats.json -meta meta.jsonl
go run . -seeds live.txt -scope roots.txt -no-passive -active -o urls.txt       # active methods only, given seeds
```
- **Passive sources**: Wayback Machine (paged with the resume key, so large sites are not cut
  off), Common Crawl (the four most recent indexes), urlscan, AlienVault OTX, VirusTotal.
  `-meta <file>` saves the capture timestamp, status and MIME type per archived URL.
- **Always on for live hosts**: `robots.txt` and sitemaps (nested indexes included).
- **`-active`**: a crawler (stays on the seed host, records every in-scope link and every
  form as `action?field=&field=`; forms are never submitted) and a headless browser (one
  browser, one tab per seed: every request the page makes is captured, POST bodies become
  `url?name=&name=`).
- **`-w <wordlist>`**: path fuzzing with a baseline per path shape (plain, dotfile, trailing
  slash, extension) and a live control request for every hit; it stops on a run of 429/503
  instead of hammering a host that is rate-limiting.
- **`-scope <file>`** (root domains) limits every source and method; **`-seeds <file>`** takes
  live base URLs (`http://host:8080`) from the caller instead of probing; **`-no-passive`** skips
  the archives.
- Results are written to `-o` as the run goes (atomic rewrite after every phase), URLs are
  de-duplicated across scheme and across numeric/UUID path segments, and the exit code is 1 on
  a fatal error. API keys never appear in logs or the stats file.
- On Ctrl+C or SIGTERM the URLs and the `-stats` report are written before exiting (code 130):
  sources still running are listed with what they had returned, later methods as not reached.
- A passive source that fails 6 queries in a row without returning a single URL is given up on
  for the rest of the run (and listed as failed), instead of costing one timeout per subdomain.
- Passive enumeration takes a few minutes; active enumeration can take much longer -- give
  headless browsing a reasonable `-timeout`.

</details>

<details>
<summary><b>jsAnalyzer: JavaScript and source maps</b></summary>

Analyzes JavaScript files (`.js`, `.mjs`, `.cjs`) and source maps (`.map`): secrets, endpoints,
parameter names, cloud buckets, subdomains and npm package names.
```bash
go run . -i js.txt -o output.json -c 10 -timeout 60 -archive -sourcemaps
```
| flag | meaning |
|---|---|
| `-i <file>` | URLs to analyze, one per line (see `jsAnalyzer/GetJSOnlyCMD.txt` for a filter) |
| `-o <file>` | results (JSON). Written while running (every 100 URLs or 60s) and replaced atomically, so an interrupt keeps what was done; `""` prints to stdout at the end |
| `-only <list>` | any of `secrets,endpoints,params,cloud,subdomains,npm`; everything else is turned off |
| `-archive` | when a file is gone from the live site, analyze its latest Wayback Machine copy. When the archive stops answering it is paused (5 minutes, doubling up to 1 hour) instead of being switched off for the rest of the run |
| `-archive-max <n>` | at most n archive lookups per run (0 = no limit) |
| `-failed <file>` | write the URLs that could not be fetched, with the reason and `permanent` (404, 410, 403, an HTML page instead of JS, a name that does not exist) or `transient` (timeout, 429, 5xx, connection reset): a caller can retry only the transient ones |
| `-sourcemaps` | fetch each file's source map and analyze the original sources inside it |
| `-verify` | check found tokens of supported types with one read-only identity call each (GitHub, GitLab, Slack, Stripe, SendGrid, DigitalOcean, npm, Telegram, Hugging Face). This *uses* the token: only where the program allows it |
| `-patterns <file>` | extra secret signatures (YAML, same format as `runner/patterns/regexes.yaml`) |
| `-c`, `-timeout` | concurrent workers; per-request timeout in seconds |

Minified code is beautified before it is scanned, so every secret comes with the code around it
(`context`), its `line`, where it was found (`source`: `live`, `archive` or `sourcemap`, plus
`file` for source-map matches) and, when `-verify` ran, `verified` (`valid`, `invalid`,
`error`). JWTs are decoded (`details`). Secret signatures are the built-in ones plus the
signature file shared with GithubScanner.

Output: one entry per URL (`url`, `subdomains`, `endpoints`, `parameters`, `cloud_buckets`,
`npm_packages`, `source_files`, `secret_matches`). With `-only secrets` the output is grouped
by secret instead: each distinct `(pattern, value)` appears once with a `urls` array of every
file it was found in, and files without a secret are left out.

Requests to the target follow the [traffic policy](#target-traffic-policy-all-tools) below.

</details>

<details>
<summary><b>vhoster: virtual hosts and origin servers</b></summary>

In `vhosts/cmd/vhoster`, two modes depending on whether `-targets` (alias `-ips`) is given:
```bash
# Mode 1: group known hosts by the IP(s) they resolve to
go run . -hosts subs.txt -output vhostedSubs

# Mode 2: ask chosen addresses for names -- finds hosts with NO DNS record, and origin
# servers that answer for names that are publicly served through a CDN
go run . -hosts candidates.txt -targets targets.txt -output vhostResults -concurrency 10
```
`targets.txt` has one target per line, optionally followed by the zones it should be asked
about: `203.0.113.10 example.com,example.org`, `203.0.113.10:8443`, `https://203.0.113.10:8443`.
`candidates.txt` holds full hostnames (`admin.example.com`); a candidate is only sent to targets
of its zone. For every candidate the request goes to `scheme://<candidate>/` over a connection
pinned to the target address, so the name is in the **TLS SNI as well as the Host header**
(servers that route on SNI are invisible to Host-header-only fuzzing). A candidate is reported
when its answer differs -- status, length beyond a tolerance, title or redirect target -- from
what a random sibling name in the same zone gets *at that moment*, so a server that answers
every unknown name the same way, or a WAF that starts blocking mid-scan, yields nothing.
Outputs: `<output>.json` (target -> hosts), `<output>_403.json` (hosts with their own, distinct
403) and `<output>_details.json` (base URL, status, length, title per hit). A target that fails
30 times in a row is given up instead of stalling the run (`-target-concurrency` targets are
scanned in parallel).

</details>

<details>
<summary><b>portScanner: ports</b></summary>

Performs TCP (or UDP) port scanning:
```bash
go run . -host-file subs.txt -host-threads 52 -threads 86 -output-file ports.txt -timeout 3       # top 100 ports (default)
go run . -host example.com -all-ports -output-file ports.txt                                       # all 65535 ports
go run . -host example.com -ports 80,443,8000-8100 -output-file ports.txt                           # specific ports/ranges
```
`-ports` (comma-separated ports and/or ranges, e.g. `80,443,1000-2000`) takes precedence over
`-all-ports` if both are given; with neither, it scans `Top100Ports`, the built-in list of the
100 most commonly open ports.
Open ports are appended to `-output-file` as they are found (Ctrl+C keeps them). The scanner
itself is the importable package `portScanner/scan` (`scan.Run(ctx, hosts, opts)`), which is
what oneClick calls in-process.

</details>

<details>
<summary><b>DomEnum: related domains</b></summary>

Enumerate all domains related to a company by name (passive or active). From `DomEnum/cmd/DomEnum`:
```bash
go run . -h
go run . -q Swisscom -o swisscomDomains.txt                # passive
go run . -q Swisscom -o swisscomDomains.txt -active       # passive + active
go run . -q Swisscom -o swisscomDomains.txt -active -t 60 # set timeout in seconds
```
Passive enumeration uses three sources:
1. `crtsh` – no API key required.
2. `whoisfreaks` – free with API key; results are paginated (50 domains per page). To fetch all pages automatically, modify `ro.CurrentPage >= 1` to `ro.TotalPages >= ro.TotalPages` in `whoisfreaks.go`. A paid plan removes rate limits.
3. `whoisxmlapi` – paid.

API keys go in `DomEnum/cmd/DomEnum/config.yaml` (copy [`config.example.yaml`](DomEnum/cmd/DomEnum/config.example.yaml); not tracked by git). Provide keys for `whoisfreaks` or `whoisxmlapi` to enable those sources.

</details>

<details>
<summary><b>dnsenum: DNS records</b></summary>

Checks DNS records (A, AAAA, CNAME, etc.) for a target:
```bash
go run .
# or display help
go run ./main.go -h
```

</details>

<details>
<summary><b>asn2cidr and cidr2ips: address ranges</b></summary>

**asn2cidr** Converts autonomous system numbers (ASNs) into CIDR ranges. Navigate to the `asn2cidr` directory and run:
```bash
./asnmap -asn AS32934   # ASN for Facebook
```

**cidr2ips** Transforms a list of CIDR blocks into individual IP addresses. Place your CIDRs in a `list.txt` file and run:
```bash
cat list.txt | go run .
```

**Both together** Combine both modules by piping output from `asn2cidr` into `cidr2ips`:
```bash
./asn2cidr/asnmap -asn AS32934 | go run .
```
Use `wc -l` to count the resulting IPs.

</details>

### Target traffic policy (all tools)

Every request a tool sends **to the target** goes through one shared layer (`netx`), configured
with environment variables. oneClick sets them from its flags; set them yourself when running
a tool on its own:

| variable | effect |
|---|---|
| `AUTOHUNTING_RATE` | maximum requests per second per host |
| `AUTOHUNTING_HEADERS` | extra request headers, one `Name: value` per line (e.g. `X-Bug-Bounty: handle`) |
| `AUTOHUNTING_UA` | User-Agent (default: a current browser's -- Go's own is blocked by many WAFs) |
| `AUTOHUNTING_PROXY` | `http://`, `https://` or `socks5://` proxy, e.g. Burp |
| `AUTOHUNTING_EXCLUDE` | file of out-of-scope hosts, `*.wildcards`, IPs and CIDRs: nothing is sent to them |
| `AUTOHUNTING_RESOLVE` | file of `host ip` lines: connect to `ip` for `host` (reaches vhosts that have no DNS record) |

Requests to third-party APIs (passive sources, registries) do not use this layer: they keep
certificate verification on and never receive the target headers.

---

## Contributing

Contributions are welcome! To add a module, improve performance or fix a bug, open an issue or a
pull request. Follow Go best practices (`go fmt`) and include tests where it makes sense.

The code follows the patterns in the [Go Syntax & Notes](https://github.com/noureldinSAF/GoLearning)
repository: goroutines, HTTP clients and parsing for recon.

## Disclaimer

This project is for educational use and authorized security testing only.
Do not use these tools against systems without permission.

## License

AutoHunting is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).

- **Allowed:** personal use, research, learning, hobby projects, and use by non-profits,
  schools and public institutions. You may change and share it under the
  same license.
- **Not allowed:** any commercial use. That includes selling it, offering it as a paid service,
  or using it in a company's work.

For commercial use, ask the author for a separate license. Third-party libraries and data used
by the tools keep their own licenses.
