**New in 4.10 (weekly improvement, 2026-12-28):** two checks from
this week's disclosures, both proof-guarded. **Adminer pre-auth
RCE (GHSA-ppcf-545x-q33p, CVSS 9.8, disclosed 25 Dec 2026)** —
every Adminer release through 6.3.3 connects to the database
server named in the login request before checking credentials,
and a NUL byte in the database name turns the username field into
PostgreSQL connection options, so a visitor with no account can
run code on the server (fixed in 6.3.4; the 5.x line has no fixed
release). The exploit is never sent: the check reports only when
the login page answers anonymously with a real Adminer form, the
disclosed version is in the affected range, the PostgreSQL driver
option is offered (the one attack condition visible from
outside), and a random control path does not serve the same page.
An undisclosed version, or an affected version without the
PostgreSQL driver, is never claimed. **authentik nginx
forward-auth bypass (CVE-2026-160086, CVSS 9.1, CVE published
26 Dec 2026)** — the proxy outpost exempts its own
`/outpost.goauthentik.io` endpoints from the session check while
nginx resolves encoded traversal sequences it does not, so
`/outpost.goauthentik.io/..%2f<protected>` reaches protected
apps with no login (fixed in 2026.5.9 / 2026.8.7; 2026.11 line
not affected). Proof is a differential: a protected path must
refuse a plain request (with an authentik marker on the gate),
still refuse the same traversal under a random control prefix,
open with real content under the outpost prefix, and refuse
again afterwards.

**New in 4.9 (weekly improvement, 2026-12-21):** two checks from this
week's CISA KEV batch, both proof-guarded. **Next.js middleware
authorization bypass (CVE-2025-29927, CVSS 9.1, KEV 16 Dec 2026)** —
Next.js trusted its own internal `x-middleware-subrequest` header from
any sender, so one extra header skips middleware and any login check
that lives only there (self-hosted 11.1.4–<12.3.5, 13.0.0–<13.5.9,
14.0.0–<14.2.25, 15.0.0–<15.2.3). The check never claims it from a
version: a protected path (crawled routes first, then common
admin/dashboard/account paths) must refuse a plain request, still
refuse a random control header value, open with real content for a
middleware name (`middleware`, `src/middleware`, the five-times repeat
15.x wants, `pages/_middleware`), and refuse again afterwards.
**Drupal JSON:API access bypass (CVE-2026-154269, SA-CORE-2026-020,
Critical, exploited, KEV 17 Dec 2026)** — JSON:API does not
sufficiently check access to restricted data, so anonymous visitors
can learn values from content they cannot view. The check does not
read restricted data: it reports only when a disclosed core version
is in the affected ranges (before 10.6.24, 11.0.0–<11.4.15, 11.5.0,
12.0.0; 8/9 and 11.0–11.3 have no fix) AND `/jsonapi` actually answers
anonymously with a real JSON:API document, with a random control path
that must not answer the same way. An unknown version is never
claimed. The Drupal installer remediation now also points at the
newer fixed releases (10.6.24 / 11.4.15 / 11.5.1 / 12.0.1).

**New in 4.8 (weekly improvement, 2026-12-14):** two genuinely missing
checks, both proof-guarded. **Apache mod_http2 RCE — CVE-2026-137827
(critical, CWE-820)** — disclosed 9 Dec 2026, fixed in httpd 2.4.72:
missing synchronization when concurrent HTTP/2 requests hit a resource
that makes the server look up the client's hostname in DNS (`Require
host`, `HostnameLookups On`, Allow/Deny naming a host) can corrupt heap
memory and possibly run commands. Affected 2.4.17–2.4.71 — note 2.4.71,
last month's fix for CVE-2026-119618, is inside this range, so a server
patched in November still needs 2.4.72. The hostname-lookup condition
lives in server config and cannot be seen from outside, so the check
reports possible exposure only when the banner version is in range AND
HTTP/2 is actually negotiated, with the config condition stated plainly
in the finding. **Exposed Vite dev server (CVE-2026-140097, CVSS 9.1,
CISA KEV 11 Dec 2026)** — a code-injection flaw in the Vite development
server (fixed 9 Nov 2026 in 6.4.6 / 7.3.8 / 8.1.7 / 8.2.5 / 8.3.7) is
being exploited against dev servers exposed to the network. The check
never sends the exploit: it fetches `/@vite/client` — the HMR script a
dev server serves and a production build never does — requires Vite's
own markers in the body, and a random control path must not return the
same markers, so an SPA catch-all never flags. The proven fact is the
reachable dev server (High); it is Critical only when a disclosed
version is inside the affected ranges, and the finding says plainly
when the version is not disclosed.
Tests: 16 new, full suite 398 tests OK (2 skipped).

**New in 4.7.2 (redesign, 2026-12-07):** the Scan section now uses Devil's supplied dark card design — Target and Crawl settings cards, collapsible Authentication / Access control / Integrations / Nuclei cards, a Scan behaviour card, and a bottom Start Scan button. Every field, button and ID is unchanged, so scans run exactly as before; only the layout changed. The VAPT section and the rest of the dashboard are untouched.

**New in 4.7.1 (fix, 2026-12-07):** report downloads work again. Every download link (HTML/PDF/JSON/CSV/DOCX/XLSX/HAR) and the VAPT auto-download used to get `401 API token required`, because a plain browser navigation cannot send the `X-Api-Key` header the loopback token check wants. Download routes now also accept the same token as `?token=` — JSON API routes and POSTs stay header-only.

**New in 4.7 (weekly improvement, 2026-12-07):** two genuinely missing
checks, both proof-guarded. **vBulletin unauthenticated RCE —
\"vBulletin2Shell\" (CVE-2026-137330, CVSS 3.1 9.8)** — disclosed 1 Dec
2026, fixed in vBulletin 6.2.2 / 6.2.3 / 6.2.4 Patch Level 1: PHP
object injection in BBCode attachment settings — one guest POST to
`/ajax/render/contententry_editor` reaches `unserialize()` with no
class restriction, and the bundled Guzzle classes turn the crafted
object into `shell_exec()`. The version banner cannot tell a patched
build from an unpatched one (the generator tag shows no patch level),
so this check never reports on version alone — it sends the published
gadget chain with one harmless canary command (`echo` + a random
word) and only reports when the server itself runs it and returns
exactly that word back, base64-encoded in the error reply. The two
sibling flaws from the same patch (CVE-2026-137328 / CVE-2026-137329,
private-message and search disclosure) are not probed: proving them
would mean reading other users' private messages. **CSP directive
audit (ZAP passive rules v80, 2 Dec 2026)** — the engine only flagged
a missing Content-Security-Policy header, never a weak one that is
present. It now audits the policy itself: a missing or wildcard
`base-uri` (an injected `<base>` tag can redirect every relative link
and form), a missing `form-action` (forms can post to any site), and
`'wasm-unsafe-eval'` in `script-src` (informational). Passive only —
no new requests, and only header policies are read (a `<meta>` CSP is
a known gap).
Tests: 26 new, full suite 375/375 green.

**New in 4.6 (weekly improvement, 2026-11-30):** two genuinely missing
checks, both proof-guarded. **NGINX HTTP/2 RCE exposure — "nginx2root"
(CVE-2026-123007, CVSS 4.0 9.2)** — disclosed 18 Nov 2026, fixed in
nginx 1.30.7 (stable) / 1.31.9 (mainline): an integer underflow in
HTTP/2 flow-control accounting can corrupt memory and run commands,
and it only bites when HTTP/2 is switched on. The public proof needs
~128 GB of crafted HTTP/2 traffic against one exact build, so this
check never sends it — it only reports when BOTH conditions are
observed from outside: a banner version in the affected range
(1.9.5–1.30.6 or 1.31.0–1.31.8; the fixed releases sit inside the
naive span, so the range test excludes them) AND a negotiated HTTP/2
session (ALPN `h2` on TLS, or a 101 answer to an `h2c` upgrade on
cleartext). A second flaw in the same release (CVE-2026-123633, also
9.2) is noted when the version is in its range too. **PHP session RCE
exposure — "phpAfterShell" (CVE-2026-126714, CVSS 4.0 9.2)** — disclosed
19 Nov 2026, fixed in PHP 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 / 8.6.0: a
race in the default file-based session handler splices old and new
session data, and the spliced data is then deserialized — object
injection that runs code in the web worker. Proving it needs
corrupting live session files, so this check never probes it — it
only reports a disclosed PHP version in the affected ranges (8.2.0–
8.2.35, 8.3.0–8.3.36, 8.4.0–8.4.27, 8.5.0–8.5.12, 8.6.0 release
candidates; 8.1 is affected with no fix). Both findings carry the
usual banner-based confidence note (distro backports possible).
**Drupal installer exposure (CVE-2026-136716, CVSS 9.8, CISA KEV,
actively exploited)** — disclosed 25 Nov 2026, fixed in Drupal
10.6.23 / 11.3.23 / 11.4.14: sites left in unusual or incomplete
install states stay open to full takeover through the installer, even
after last week's fix. The check runs only on Drupal-fingerprinted
sites and only reports when a read-only GET of `install.php` returns
the live installer UI (profile/database/site setup steps) — a healthy
site redirects to the front page or answers "already installed", and
a known-patched version never flags. Nothing is ever submitted to the
installer.
Tests: 25 new, full suite 349/349 green.

**New in 4.5 (weekly improvement, 2026-11-23):** two genuinely missing
checks, both proof-guarded. **Apache HTTP/2 RCE exposure
(CVE-2026-119618, CVSS 9.8)** — disclosed 11 Nov 2026, fixed in httpd
2.4.71: a race in mod_http2 can corrupt memory and run commands, but
only when HTTP/2 is switched on. The trigger request itself can crash
the server, so this check never sends it — it only reports when BOTH
conditions are observed from outside: a banner version in the affected
range (2.4.55–2.4.70) AND a negotiated HTTP/2 session (ALPN `h2` on
TLS, or a 101 answer to an `h2c` upgrade on cleartext). A version
match with HTTP/2 off never flags, and the finding carries the usual
banner-based confidence note (distro backports possible). **Secrets
in public API specs** — the engine already flagged a reachable
OpenAPI/Swagger spec as Info but never read what was inside it. The
new check fetches the usual spec locations, verifies the body really
is a spec (`openapi`/`swagger` marker), and runs the same masked
secret scan as the JavaScript check — a match is reported masked,
with file and line number. A 404 page or unrelated JSON never
qualifies, and example/placeholder values never flag.
Tests: 16 new, full suite 324/324 green.

**New in 4.4 (weekly improvement, 2026-11-16):** two genuinely missing
checks, both proof-guarded. **React Server Components RCE — React2Shell
(CVE-2025-55182, CVSS 10.0, CISA KEV)** — the year's biggest web RCE was
not covered: a crafted Flight-protocol POST can make a vulnerable Next.js
server run commands with no login. The new check sends the public scanner
probe (one benign `echo $((A*B))` with random operands) and only reports
when the exact pre-computed product comes back in the `x-action-redirect`
header — a patched server answers with an error and no redirect, so patched
apps never flag; the probe runs only after the target fingerprints as
Next.js, so other apps never see it. **HTTP Parameter Pollution (CWE-235)**
— sending the same query parameter twice can make a filter check one copy
while the app uses the other. The check sends an inert marker alone and
duplicated; it only reports when the marker comes back raw (unencoded) in
a duplicated request while the single-value request encodes it, confirmed
on re-request. Consistently using the first or last value is normal
framework behaviour and never flags.
Tests: 8 new, full suite 308/308 green.

**New in 4.3 (weekly improvement, 2026-11-09):** two genuinely missing
checks, both proof-guarded. **Mass assignment (BOPLA, CWE-915)** — the
API fuzzer now tries to smuggle undeclared fields (`role`, `is_admin`,
`price`) into JSON write bodies, and only reports when a read-back
after the write returns the injected value — a write response that
merely echoes the request is not proof, so echo-only endpoints never
flag; fields already in the endpoint's schema are never tried.
**Cloud-metadata SSRF: IBM + OpenStack** — the metadata probe that
only covered AWS now also tries IBM Cloud
(`169.254.169.254/metadata/v1/instance`, proved by the `crn` /
`network_interfaces` fields only IBM returns) and OpenStack
(`openstack/latest/meta_data.json`, proved by `availability_zone`).
GCP/Azure are deliberately not probed: their metadata services need a
special request header no SSRF probe can make the server send.
Tests: 8 new, full suite green (see below).

**New in 4.2 (2026-11-02):** a phone-shell redesign, built from a
phone mockup. The Android app's Home now has a risk-gauge ring (number
+ Low/Medium/High/Critical band) with a findings-by-severity breakdown,
Scan has mode pills bound to the real profile select, Findings has
severity filter pills with real counts plus finding cards carrying a
path tag and a one-line plain description, and the More menu is grouped
— Assess (VAPT, Attack surface, 403 assessment, HTTP repeater),
Automate (Schedules, Custom rules), App (Settings). The VAPT tab stays
separate (not merged into Scan); the mint accent is phone-only and the
desktop UI is unchanged. Suite still 292/292.

Since the last published engine (3.31), the unpublished range is: **3.32**
— four AI features, all local-only via Ollama and off by default, under
the rule that AI suggests and the engine proves (report writing, payload
ideas, logic-test ideas, finding ranking); **3.33** — the scanner view
split into SCAN and VAPT SCAN cards; **4.0** — fourteen features in
full (subdomain takeover, JS secrets, GraphQL, WebSocket, CMS packs,
Nuclei templates, exposed cloud storage, CVE matching, scan diff,
Word/Excel/JSON/Jira/GitHub reports, false-positive marking with reason,
custom check builder, login recorder, AI phase 2) plus a major
professional redesign; **4.1** — Scan and VAPT as entirely separate
tabs. Proof-before-reporting is untouched throughout: Nuclei matches
and CVE advisories are labelled advisory-only, never findings.

# Reconix 4.7.2 — Deep Web Vulnerability Scanner + EASM

**New in 3.31 (weekly improvement, 2026-11-02):** two genuinely missing
checks, both proof-guarded. **Third-party Subresource Integrity** —
a passive scan of every crawled page for cross-origin scripts and
stylesheets loaded without a usable `integrity` hash (missing, malformed,
or present without `crossorigin`, which makes the browser skip the
check) — OWASP Top 10:2025 A03/A08 supply-chain coverage, CWE-829;
same-origin assets are skipped and no third-party file is fetched.
**XPath injection** — error-based (parser error absent from the
baseline) and boolean-differential (TRUE/FALSE probes must diverge
sharply, so mere payload reflection cannot qualify) — CWE-643, the
one injection family the engine lacked alongside SQL, NoSQL and LDAP.
Tests: 6 new, full suite green (see below).

3.5 renames the tool to **Reconix** and adds two analyst-experience
features: every finding now carries a plain-language "What is it?"
explanation (1-2 simple lines per vulnerability type, shown in the UI,
HTML and DOCX reports), and scans report real progress — the UI shows a
live progress bar with percentage and current activity, driven by the
engine's crawl/check completion counters.

3.4 is a full-codebase audit release: ~50 bugs found by a three-way
parallel audit + runtime probing and fixed — a dead CRLF check
(double-encoded probe), API fuzzer sending GET for every method and
literal {id} path params, JWT cracking ignoring HS384/HS512, LDAP probes
2-3 unable to fire, default-credential tests poisoning the shared
session (now a throwaway client), a process-global socket timeout set
by subdomain enumeration, OOB listener socket leak + token parsing on
query strings, subdomain sources accepting foreign domains
(evilexample.com), takeover findings on bare 404s, Chromium leaks,
dedupe/scan-view/download races in the UI server, LIVE memory leak,
scheduler overlap, unauthenticated DELETE endpoints, report exports
ignoring analyst statuses, illegal XML control chars in DOCX, PDF
control bytes, unbounded request bodies, benchmark CWD/port fragility,
and a thread-unsafe sqlite connection in the test target. Benchmark
after the audit: recall 100% (20/20), precision 100% (0 FP).

New in 3.3 (Accuracy Pack): per-target calibration (soft-404 fingerprint
+ page-noise profile), volatile-aware response similarity, DBMS
fingerprint-first SQLi with context payload families (string / LIKE /
numeric) and statistical time-based confirmation, SQLi stage priority
(error → UNION → boolean → time) with SQL-concatenated UNION markers
that reflection cannot fake, contrast-based boolean detection, XSS
two-payload reproducibility (Confirmed vs Tentative), WAF-block
detection with evasion variants + coverage warnings, session watchdog
with automatic re-login, smart form filling (type-aware values),
content-validated sensitive-file discovery (SQL keywords, archive
content types), JS/source-map API endpoint extraction fed back into the
crawl, banner-CVE confidence labels with distro-backport caveats,
root-cause grouping (result groups + UI toggle), and a benchmark mode
(`--benchmark`) scoring recall on the vulnerable target and precision
on a false-positive bait server — current score: recall 100% (20/20),
precision 100% (0 FP).

New in 3.2: dedicated External Reconnaissance / EASM module (profile
"recon", also inside Full scans for domain targets) — multi-source
subdomain enumeration (CT logs, CertSpotter, HackerTarget, RapidDNS,
urlscan + DNS brute force + permutations + recursion, wildcard-aware),
full DNS intelligence over DNS-over-HTTPS (A/AAAA/MX/NS/TXT/SOA/CAA,
SPF/DKIM/DMARC analysis, DNSSEC), IP/ASN/geolocation intelligence,
certificate intelligence (expiry, reuse, weak-TLS acceptance),
subdomain-takeover and dangling-DNS detection, cloud-endpoint discovery
from page source with public-listing checks, public email harvesting,
exposure probes (admin/API docs/GraphQL/status pages), and a
risk-prioritised asset inventory with cross-scan change tracking
(inventory.json + the Attack Surface view). UI redesigned with a sidebar:
Dashboard, Scanner, Attack Surface, Findings, Repeater, Schedules &
Rules, History, Settings.

New in 3.1: browser engine (Playwright/Chromium — SPA crawl, DOM-XSS
execution proof, screenshots; optional: `pip install playwright` +
`playwright install chromium`, scanner works without it), Nuclei + OWASP
ZAP bridges with cross-tool dedupe, Verify-Fix retesting (UI button or
`--retest report.json`), HAR import (`--har`) and export, permission
matrix (anonymous vs user vs second user vs admin), client report pack
(company branding, cover page, scope & methodology, remediation tracker,
DOCX export), attack-surface change alerts on scheduled scans (webhook),
and a visual rule builder in the UI.

An Acunetix-class scanner you run on your own machine. Zero dependencies
(Python 3.8+ stdlib only). Findings are **proof-based**: a bug is only
reported when the tool has evidence — a database error, a computed marker
executed server-side, a differential timing proof, or an **out-of-band
callback** to its built-in listener (like AcuMonitor).

## Run it

```bash
python3 app.py                     # web UI -> http://127.0.0.1:8777
python3 webscan.py http://127.0.0.1:8080 --profile full -o report.html --json out.json --csv out.csv --pdf out.pdf
```

**New in 3.12 (VAPT Automation Pack):** the scanner now works like the
pentester who used to babysit it. **Role-matrix upgrades** — the
permission matrix also flags horizontal privilege escalation (a second
user reading the owner’s data — BOLA) and unauthenticated API data
exposure, all with calibrated similarity. **Auto-proof** — confirmed
SQL injections are upgraded from “detected” to “proven” by extracting
real data (database name / first table) character-by-character through
the boolean channel, read-only and capped; command injection is
re-proven with a fresh computed canary, SSRF is pushed at cloud
metadata, uploads and browser-XSS are marked execution-proven.
**Attack chaining** — findings are correlated into end-to-end paths
(XSS + readable session cookie → hijack; credentialed CORS + broken
access control → cross-site data theft; SSRF + the recon map →
internal pivot; forgeable JWT + API flaws → full API access).
**Business-logic attacks** — feed it a HAR of a real workflow and it
tries to skip steps, replay one-time steps (coupons/OTPs) and tamper
prices/quantities, judging success against the recorded responses.
**WAF-adaptive mode** — once a WAF engages, benign traffic routes
around blocks with evasion encodings, everything slows to human pace,
and WAF-blocked checks get a quiet second pass at 1s+ intervals.
**Evidence screenshots** — serious findings get a Chromium screenshot
of the vulnerable page attached. **Scan queue + dedupe guard** — the
same target+profile can never run twice (extra Start clicks return the
existing scan), at most two scans run at once with the rest queued,
crashed scans are marked *interrupted* on startup and can be **resumed**
from History (re-seeded with the last known site map). **Retest-all** —
one click replays every finding of a finished scan against the live
target and reports Fixed / Still vulnerable per finding, with the run
saved in History. Benchmark after the pack: recall 100% (29/29),
precision 100% (0 FP); unit tests: `python3 -m unittest discover -s tests`.

**New in 3.17 (Minimal Dark UI + simple finding view):** the whole
interface moves to a Minimal Dark theme — near-black surfaces, hairline
borders, small-caps labels, and colour used only where it means
something (severity, proof, fix). Findings now open in a simple
four-question layout — **What** is the vulnerability, **Where** is it,
**Why** is it vulnerable, **What attacks can be performed** — followed
by Proof and Fix; the request/response and PoCs move under a collapsed
"Technical details" section. The attack lines are generated per
weakness class (`wscan/report3.py` `ATTACKS`/`attacks_for`, matched by
title keyword then CWE) and are added to findings when they are served,
so old scans get them too. The exported HTML and PDF reports use the
same simple structure (and the HTML report the same dark theme).

**New in 3.16 (smarter scheme handling + Repeater guard):** a bare
domain typed without a scheme is now probed on **https first** and
only falls back to http when https does not answer (any HTTP response,
even 403/404, counts as alive). Previously the target defaulted to
http, and a site that redirects everything to https was scanned as an
empty shell — 1 page crawled, 0 parameters, 10 findings where the same
site over https produced 483. As a second layer, an http target whose
root redirects to https on the same host is **rebased to https** at
scan start (logged in the scan output), so crawl scope follows the
site's real scheme even for explicitly typed http URLs and old
scheduled scans. The Repeater (`/api/repeat`) uses the same scheme
resolution and now returns a clean JSON error for bad or unreachable
URLs instead of crashing the request handler with a traceback.

**New in 3.15 (ExtRecon DNS speed + live progress):** the DNS stages of
external recon no longer look frozen. Resolution now reuses keep-alive
DNS-over-HTTPS connections per thread (a fresh TLS handshake per query
made a 136-word brute stage take ~9 minutes on a home connection;
enumeration of the same target now completes in about a quarter of the
time), an endpoint that fails twice is backed off for 30 s instead of
taxing every lookup, and every resolution stage (brute force,
permutations, recursive, discovered-host resolution) reports live
`done/total` progress in the scan log. The wildcard-DNS probe also
resolves once instead of three times. No detection logic changed.

**New in 3.14 (Bypass Attempt Engine + verdict model v2):** Mode B now
runs as three explicit phases. **Baseline** establishes ground truth —
the resource as the authorized identity receives it, *fingerprinted*
(body SHA-256, title, marker, content-type, size, canonical
redirect), the stripped-credential denial, and a known-public control
resource as a sanity check (a WAF-blocked public control warns that
the edge may be blocking the test client generally). **Probe** fires
the full bypass matrix from a technique catalog with toggleable
groups: (A) path & URL normalization (24 spellings incl. double slash,
trailing dot, parent traversal, case forms, single/double encoding,
%2e/%2f/%c0%ae forms, matrix params, extensions), (B) route-override
headers (X-Original-URL, X-Rewrite-URL, X-Original-Path,
X-Forwarded-Prefix, self-Referer), (C) host & proxy headers and host
spellings (case, explicit port, trailing dot), (D) client-IP headers
in single/list/multi-hop forms across internal ranges — authoritative
only when an IP ACL exists, and never assumed to work, (E) methods &
verbs (full verb set, method-override headers, lowercase/custom/
empty verbs, HEAD judged with correct no-body semantics), (F)
protocol & connection via a raw-socket channel (HTTP/1.0,
absolute-form request lines, no-Host requests; HTTP/2 is out of reach
of the stdlib client and is not faked), (G) auth-context variation
(anonymous vs accounts A/B, plus truncated and stale-mutated session
cookies), (H) cache-deception spellings — plus owner-supplied
equivalents, direct-origin and alternate-port comparisons. **Verify**
re-runs every candidate to 3 total observations with a
nonexistent-path control and demands a fingerprint match. The verdict
model gains **BYPASS_VERIFIED** (technique-based; all gating
conditions must hold: protected baseline, fingerprint match,
attribution to the technique, 3-of-3 reproduction, clean control) and
**BYPASS_CANDIDATE** (content returned but the chain is incomplete),
alongside ACCESS_CONTROL_WEAKNESS_VERIFIED for front-door policy
violations; confidence is now CONFIRMED / LIKELY / SPECULATIVE.
Access to a resource that was never protected is explicitly NOT a
bypass (capped at SUSPECTED). F5 diagnostics can now correlate a
pasted ASM log excerpt against the extracted support ID and name the
triggered rule, flagging confirmed false positives. Every record
carries its group, timing, body hashes and verification stats;
identical requests are deduplicated by hash and rate limits apply
per host. In Mode A the write verbs stay behind an opt-in; in Mode B
they run against the declared harmless resources only. Tests grew to
77 (verdict-gating truth table, catalog/dedupe units, raw-channel
tests, and mock-app cases for host-header, cache-deception, flaky,
weak-session and never-protected resources).

**New in 3.13 (403 Access-Control Assessment Engine):** the 403 Tester
is now an active assessment engine with two modes. **Mode A —
Diagnostics** identifies *who* denied the request (F5 BIG-IP ASM,
Cloudflare/Akamai/Imperva/CloudFront, reverse proxy, application, or
authentication layer), captures the full original response (headers,
body, redirects, request IDs — including the **F5 ASM support ID** for
event-log correlation), and infers the likely rejection reason before
comparing documented variants against that preserved original.
**Mode B — Authorized Validation** starts from a policy *you* define:
test identities (anonymous + two owner test accounts), the access each
identity should have, and a **harmless test resource** identified by a
marker string. The engine builds an expected-vs-observed matrix and
checks enforcement consistency across equivalent spellings, identities
and HTTP methods (write methods are opt-in and only ever touch the
harmless resource), trusted headers and edge-vs-origin. Classifications
are now **ACCESS_CONTROL_WEAKNESS_VERIFIED /
ACCESS_CONTROL_MISCONFIGURATION_SUSPECTED / WAF_BLOCK_DETECTED /
AUTHENTICATION_REQUIRED / BLOCK_CONFIRMED / INCONCLUSIVE**. VERIFIED
requires the full controlled proof — the harmless resource served to a
policy-denied identity, reproducible, catch-all guard passed; a status
change alone is only ever *suspected*, a HEAD success can never verify
(HEAD has no body), and a trusted header is only a weakness when the
content actually comes back. Every test records its hypothesis,
expected outcome, original-vs-test comparison, evidence and confidence;
identical planned tests are deduplicated and a minimum request
interval is enforced. F5 reports include a diagnostics table (support
ID, timestamp, URL) plus policy-tuning guidance for confirmed false
positives. Integration tests run against a local mock application with
known access-control rules (`tests/mock_acl_app.py`: correctly
enforced canary, planted trailing-slash / trusted-header / HEAD flaws,
an F5 block page, an auth vault).

#### Safe authorized validation (Mode B) — read before first use

1. **Authorization first.** Only run Mode B against systems you own or
   are explicitly authorized to test, with the scope (hosts/paths)
   defined in the UI. The authorization tick is required to start.
2. **Use dedicated test accounts.** Create throwaway accounts for
   role A (allowed) and role B (must be denied). Never use real
   customer accounts or credentials; session cookies are never stored
   in run results or reports (they are redacted / not persisted).
3. **Plant a harmless resource.** Create a test page/file that only
   the allowed identity may open, containing a unique marker string
   (e.g. `CANARY-TEST-RESOURCE-2026`). The engine treats *only* that
   marker as proof. Never point validation at real customer data.
4. **Set the policy honestly.** Expected access per identity is the
   ground truth the engine judges against — a wrong policy produces
   wrong verdicts (an expected-allow identity that is denied is
   flagged as a mismatch too).
5. **Stay non-destructive.** Default tests are read-only.
   PUT/PATCH/DELETE checks are opt-in, send empty bodies, and must
   only target the harmless resource.
6. **Interpret verdicts correctly.** BYPASS_VERIFIED = a technique
   defeated the denial and the whole verification chain held
   (protected baseline, fingerprint match, 3-of-3 reproduction,
   clean control). ACCESS_CONTROL_WEAKNESS_VERIFIED = the front door
   itself serves the wrong identity — no technique needed.
   BYPASS_CANDIDATE = content came back but the chain is incomplete;
   confirm manually before reporting. SUSPECTED = an inconsistency
   that needs a human look. If the plain anonymous baseline already
   returns the resource, it was never protected — the engine says so
   and never calls it a bypass. WAF_BLOCK_DETECTED says the *WAF*
   enforced — it says nothing about the application's own ACL, and
   may be a false positive for legitimate users (correlate the F5
   support ID in the ASM event log before tuning — or paste the log
   excerpt into the run and let the engine correlate it for you).

**New in 3.11:** **403 Access Control Tester** — a standalone module
(new "403 Tester" tab in the UI; `wscan/access403.py`) that is NOT part
of any scan profile and can be enabled/disabled in Settings → Modules.
For each URL that answers 403 it builds a baseline profile (original vs
a nonexistent control path, redirect/auth signals, proxy/CDN headers,
custom-error-page detection) and then runs a diagnostic battery: path
spellings, URL-override and trusted-proxy headers, HEAD/POST method
comparison, an optional supplied-session comparison, and an optional
direct-origin (edge vs origin) comparison. Results are classified
**Confirmed unauthorized resource exposure / Potential inconsistency /
Access correctly denied / Inconclusive** — a status change alone never
counts as a bypass: content must come back, differ from the 403 page,
not be the soft-404 or a login wall, reproduce on a second fetch, and
fail the catch-all guard. Every record keeps the original vs test
status/size, body similarity, evidence, confidence and remediation;
cookies, authorization headers and token-like values are redacted from
logs and from the exportable JSON/HTML reports. Runs require an
explicit authorization tick, stay inside the target origin allowlist,
and honour configurable concurrency, request budget, timeout and a
stop button. Tests: `python3 -m unittest discover -s tests`.

**New in 3.10:** **403 Forbidden bypass.** Every page a scan finds
answering 403 gets the standard evasion battery — path mutations
(trailing slash, dot segments, `..;`, case, URL-encoding, backslash),
URL-override headers (X-Original-URL / X-Rewrite-URL), trusted-proxy
IP headers (X-Forwarded-For and friends) and a method change. A
finding is only raised when the protected content actually comes
back and passes the anti-false-positive guards (not the block page,
not a soft-404, not a login wall, and a nonexistent control path
fetched the same way must not serve the same content).

**New in 3.9:** History has a **Clear old results** button (plus a
per-scan delete link) — it wipes stored scans with their findings and
reports; scans still running are kept. Projects, schedules and
false-positive verdicts are not touched. (An access-key lock shipped
briefly in 3.8 and was removed the same day at the owner's call — the
UI is open; the optional API token in Settings remains, off by
default.)

CLI options: `--profile quick|full|api|passive`, `--checks a,b,c`,
`--cookie`, `--cookie-b` + `--idor-anon` (IDOR), `--auth-user/--auth-pass/
--auth-login-url` (authenticated scan), `--auth-test` (default creds),
`--proxy http://127.0.0.1:8080` (Burp), `--delay`, `--openapi URL`,
`--rules-dir rules/`, `--payloads-xss file`, `--fail-on High` (CI exit code).

## What's inside

- **Recon**: DNS, subdomains (CT logs + brute), port scan + banners, tech/CMS
  fingerprint with version->CVE map, TLS analysis, WHOIS, WAF/CDN detection.
- **Crawl**: BFS with forms/params/JS discovery, robots/sitemap-aware link
  extraction, full site-map graph, broken-link report.
- **Passive**: secrets in pages/JS (AWS keys, private keys, DB strings),
  source-map exposure, HTTP methods (OPTIONS/TRACE), HTTPS-redirect posture,
  redirect chains, stack traces, cache-control, excessive JSON data exposure,
  third-party Subresource Integrity (missing/invalid/ignored hashes).
- **Active checks**: SQLi (error/boolean/time/UNION), XSS (reflected, stored,
  blind-OOB, DOM source->sink), OS command injection (computed marker),
  SSTI, LFI/traversal, RFI, SSRF (OOB + cloud metadata: AWS, IBM,
  OpenStack), XXE (in-band +
  blind), file upload (storage + PHP RCE), JWT (alg=none, weak-secret crack),
  GraphQL introspection, CORS, open redirect, CRLF, host-header injection,
  CSRF (no-token + auto-submit PoC), NoSQL operator injection, LDAPi,
  XPath injection (error + boolean differential),
  React Server Components RCE (React2Shell, CVE-2025-55182 — proven by
  computed arithmetic returned in the redirect header),
  HTTP Parameter Pollution (duplicate-parameter validation bypass),
  Apache HTTP/2 RCE exposure (CVE-2026-119618 + CVE-2026-137827 —
  banner version in range AND negotiated HTTP/2, never the crashing
  trigger request; the 137827 hostname-lookup condition is stated as
  config-dependent),
  exposed Vite dev server (CVE-2026-140097 — /@vite/client HMR markers
  plus a control path, never the exploit),
  NGINX HTTP/2 RCE exposure (nginx2root, CVE-2026-123007 — same shape,
  fixed releases excluded from the range),
  PHP session RCE exposure (phpAfterShell, CVE-2026-126714 — disclosed
  PHP version in the affected ranges, never a session-corrupting probe),
  Drupal installer exposure (CVE-2026-136716 — live installer UI on a
  Drupal site, read-only GET, never submitted),
  vBulletin unauthenticated RCE (vBulletin2Shell, CVE-2026-137330 —
  published gadget chain with a harmless canary command; only the
  canary coming back counts as proof, never the version banner),
  CSP directive audit (missing/wildcard base-uri, missing form-action,
  script-src 'wasm-unsafe-eval' — passive, header policies only),
  Next.js middleware authorization bypass (CVE-2025-29927 — protected
  path refuses plain + control-header requests, opens only for a real
  x-middleware-subrequest value, refuses again after),
  Drupal JSON:API access-bypass exposure (CVE-2026-154269 — affected
  disclosed version AND /jsonapi answering anonymously, control path
  clean; restricted data itself is never read),
  Adminer pre-auth RCE exposure (GHSA-ppcf-545x-q33p — affected
  disclosed version AND PostgreSQL driver on a reachable login
  page, control path clean; the exploit is never sent),
  authentik forward-auth bypass (CVE-2026-160086 — protected path
  refuses plain + control-prefix traversal, opens only under the
  outpost prefix, refuses again after),
  secrets in public OpenAPI/Swagger specs (masked, line-level),
  session pre-auth issuance, cache poisoning, rate-limit burst, race burst,
  sensitive-path discovery.
- **Access control**: IDOR via dual-session replay (second cookie and/or
  anonymous) + sequential-ID enumeration.
- **API**: OpenAPI/Swagger discovery + import, endpoint fuzzing, JSON SQLi
  and NoSQL operator injection, mass assignment (stored-field proof),
  excessive data exposure.
- **Management**: projects, risk score, finding status/notes, false-positive
  management (FPs auto-suppressed in future scans), scan diffing
  (new/fixed/still-open), trends, HTTP repeater with history, scheduled
  scans with webhook alerts on Critical, optional API token.
- **Custom rules**: drop JSON rule files in a folder (`rules/` has examples)
  and pass `--rules-dir`; extra payloads via `--payloads-xss`.
- **Reports**: HTML (with executive summary), JSON, CSV, PDF — each finding
  carries severity, CWE, confidence, the vulnerable parameter, the exact
  request that found it, response excerpt, proof, remediation, curl +
  Python PoC.

## Files

```
webscan.py            CLI
app.py                web UI + API + scheduler (SQLite: scans.db)
wscan/client.py       HTTP client (cookies, proxy, raw req/resp, timing)
wscan/core.py         findings store, PoC builder, crawler, fingerprints
wscan/recon.py        DNS/subdomains/ports/tech/TLS/WHOIS/WAF
wscan/passive.py      secrets, source maps, methods, exposure analysis
wscan/checks.py       core active checks (SQLi..JWT)
wscan/checks2.py      CSRF, RFI, NoSQL, LDAP, session, creds, IDOR, cache, race
wscan/api_scan.py     OpenAPI import + API fuzzing
wscan/auth.py         programmatic login for authenticated scans
wscan/rules.py        custom JSON detection rules + payload files
wscan/oob.py          out-of-band callback listener (127.0.0.1:8891)
wscan/report3.py      risk score, plain-language explains, CSV, PDF
wscan/engine.py       orchestration, profiles, cancellation
rules/                custom rules (examples + UI-built)
wscan/browser.py      Chromium engine (XSS execution proof, screenshots)
wscan/integrations.py Nuclei / ZAP bridges
wscan/har.py          HAR import/export
wscan/retest.py       Verify-Fix replay engine
wscan/matrix.py       permission matrix
wscan/report_docx.py  DOCX client reports
wscan/extrecon.py     external recon / EASM engine (DoH DNS, CT, IP intel)
wscan/calibrate.py    accuracy layer (calibration, similarity, confirm)
wscan/explain.py      plain-language 'What is it?' text for every finding
wscan/benchmark.py    precision/recall benchmark (--benchmark)
Dockerfile            container build
test_target.py        intentionally vulnerable local target (port 8899)
webscan_v1.py         the original v1 scanner (kept for reference)
```

## Honest limits

DOM XSS is static source->sink analysis (labelled "needs confirmation");
CSRF/IDOR/NoSQL findings are marked "Needs manual confirmation" where the
scanner cannot know ground truth (e.g. object ownership). Playwright-based
browser execution, Nuclei/ZAP bridges and multi-user RBAC are not built in —
this is a single-operator localhost tool by design.

Only scan targets you own or are authorized to test.
