# SSRF / HTTP Client / File operations / Uploads

> Some items in this file are adapted from `cloudflare/security-audit-skill` (MIT License) — see [`THIRD_PARTY_NOTICES.md`](../../../THIRD_PARTY_NOTICES.md) for the license text and the full list of affected files.

**These are typical patterns of the category, not an exhaustive list.** If you discover an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken), reporting is **mandatory**, even if it does not fall under any of the items below. The checklist is a search priority pointer, not a filter.

## Recommended sink_kinds

- `ssrf` — outgoing request to a user-controlled URL (host/protocol)
- `redirect_open` — open redirect via user input
- `path_traversal` — file ops with an unchecked path
- `file_include_dynamic` — `include`/`require` with a user-controlled path (cross-ref `injection.md`)
- `mime_sniff_unprotected` / `unsafe_html_render` — active content served from uploads (see "Download endpoints"; cross-ref `security-headers.md`)

## Confidence floor rules

- **`redirect_open` cap — path-only control**: when only the URL **path** is attacker-controlled (host/scheme/port hardcoded in code), the redirect cannot leave the application → max confidence 5.
  - **Cap engages on** (capped to ≤5, dropped under the ≥8 gate): `header("Location: /profile/" . $userId)`, `return redirect("/orders/" . $id)` — host implicit-same-origin.
  - **Cap does NOT engage on** (still reported as `redirect_open`): `header("Location: " . $_GET['next'])` where `$_GET['next']` may be a full URL.
- **`ssrf` cap — path-only control**: when only the URL **path** is attacker-controlled (host/scheme hardcoded in code), real SSRF is not possible → max confidence 5. Exception (cap does NOT engage): a hardcoded host that itself fronts internal admin APIs / cloud metadata / `/_profiler` / unix-socket gateways, where the user-controlled path crosses into a new internal surface — that *is* SSRF (see "Do NOT automatically exclude" in `agents/security.md`).
  - **Cap engages on** (capped to ≤5, dropped under the ≥8 gate): `$client->get("https://api.example.com/users/" . $userId)`, `file_get_contents("https://internal-api/items/{$id}")` — host fully hardcoded, path is the only user-controlled segment and does not cross into a sensitive internal surface.
  - **Cap does NOT engage on** (still reported as `ssrf`): `$client->get($_GET['url'])`, `curl_init($request->input('endpoint'))` where the attacker controls scheme+host; or `$client->get("http://169.254.169.254/" . $userPath)` / `$client->get("http://localhost/_profiler/" . $token)` where the hardcoded host already fronts a sensitive internal surface.
  - **Cap does NOT engage on** (still reported as `ssrf`) **internal-service path injection**: the host is an internal service the application calls with its own service credentials (gateway → backend, BFF → API), and a request value is interpolated into the path without encoding or format validation (`str_replace('{id}', $arg, '/api/v1/<resource>/{id}')`, `sprintf('/internal/%s', $input)`) — `/`, `..`, `?`, `#` reach other internal endpoints under the application's identity. Safe: the id validated by format (UUID / integer), or every segment passed through `rawurlencode()` **and** `.` / `..` segments rejected (`rawurlencode('..')` stays `..`).

## SSRF via HTTP Client

- HTTP client of any framework with a user-controlled URL argument (`request($method, $userUrl)`)
- Guzzle with a user-controlled base URI
- `file_get_contents($url)` where `$url` is user input (reads through the HTTP wrapper)
- `curl_init($url)` with a user URL
- Missing whitelist of hosts / schemes (`http`/`https` only, block `file://`, `gopher://`, `dict://`)
- Missing block of private IPs: `127.0.0.1`, `169.254.169.254` (AWS metadata), `10.0.0.0/8`, `192.168.0.0/16`
- DNS rebinding: host check before resolve, but actual resolution happens later — use IP resolution and re-check
- TOCTOU between validation (admin form / `SafeUrl` constraint when saved to DB) and use (HTTP request in the worker) — if the URL is stored between T1 and T2, the attacker can flip the DNS record to a private IP in this window (classic DNS rebinding with TTL ≤ 30s). Especially typical for Symfony Messenger pipelines: admin form → DB → async consumer → `httpClient->request($url, ...)`. Fix: revalidate the URL before the HTTP request, or `RequestOptions::RESOLVE` (Guzzle) / `'resolve' =>` (Symfony HttpClient) with the IP resolved at validation time, or an egress firewall at the network layer

## SSRF via webhooks / callbacks

- User-configurable webhook URL without a whitelist → SSRF to internal services
- OAuth callback URL not validated against registered redirects
- **HTML→PDF / screenshot renderers** (headless Chrome via a PHP wrapper, wkhtmltopdf, Puppeteer sidecar):
  - navigation to a user- or DB-supplied URL, or rendering of user HTML that loads sub-resources, without re-validating the target at navigation time and on every redirect; `file://` and private ranges not blocked → `ssrf`. wkhtmltopdf ≥ 0.12.6 blocks local files by default — look for the opt-in (`--enable-local-file-access`, KnpSnappy option `'enable-local-file-access' => true`, `--allow <path>`); older versions read local files unless `--disable-local-file-access` is passed;
  - credentials attached at page level (extra HTTP headers / cookies set for the whole page instead of per request with request interception) — the session or service token is sent to every third-party origin the document references → `ssrf` (token delivered to an attacker-chosen origin);
  - browser launched with `--no-sandbox` / `no_sandbox: true` inside the application container: a renderer exploit runs with the app's privileges and network. On its own this is a `hardening` observation; report it as a finding only together with a traced path that feeds attacker content to the renderer.
- Notification/alert destination URL (e.g. a user-configurable "send a copy to this URL" or integration-callback field, distinct from a signed payment webhook) is fetched by a background dispatcher without the same host/scheme allowlist applied to interactive HTTP-client calls — the notification code path is often a separate module from the main HTTP client and gets the SSRF hardening applied inconsistently.
- The notification/webhook URL is validated once when the user saves it, but the dispatcher re-fetches and re-resolves the URL on every send — same TOCTOU/DNS-rebinding window as "SSRF via HTTP Client" above, except the attacker-controlled trigger is an async job rather than a synchronous request.
- Redirect-following is enabled by default on the notification HTTP client — a validated external URL can 302-redirect the dispatcher into an internal address at send time.

## Open redirects

- `return $this->redirect($request->...->get('next'))` without a whitelist
- Redirect response with a user URL after login / action — phishing vector
- Protocol-relative URLs `//evil.com` — bypass a naive `startswith('/')` check
- URL without scheme validation (`javascript:...`, `data:...`)
- `Referer` header (or a stored "return URL" saved from a request) used as the redirect target without the same host check

## File operations — path traversal

- `file_get_contents($userPath)` without `realpath()` + whitelist of the base directory
- `fopen($userPath, ...)` with user input
- `readfile($userPath)` for download — directly allows `../../../etc/passwd`
- `basename()` is insufficient — it returns the last segment, but a user can supply `../sensitive/file`
- Sanitization only against `..` via `str_replace`, without accounting for URL encoding (`%2e%2e%2f`)
- `realpath()` is used, but a base whitelist is not applied

## File uploads

- Missing MIME check by content (`finfo_file`) — relying on `$_FILES['file']['type']` (client-controlled)
- Saving the file with the original name without sanitization → `../../../attack.php`
- Missing extension check against a whitelist
- Upload into a web-accessible directory → executable PHP/PHAR files
- Missing size limit (`upload_max_filesize`, application-level)
- ZIP bombs / decompression without limits
- Polyglot files (GIF+PHP) — MIME magic matches, but the content is dangerous
- Framework-level `UploadedFile::move()` with a user-controlled `$name`

## File inclusion

`include`/`require` / template loaders with a user-controlled path and `phar://` metadata deserialization: see `injection.md` → File include (owner).

## Download endpoints

- `/download?file=...` without authz (see also `auth.md` IDOR)
- `Content-Disposition` with a user-controlled filename — possibility to inject CRLF / path traversal into the header
- **Active content served from uploads:** a download / preview response takes `Content-Type` from a DB column, the original upload or the client (`new Response($body, 200, ['Content-Type' => $file->getMimeType()])`, `$file->getClientMimeType()`) and serves it `inline` (or lets the client toggle `inline` with a query flag) — an uploaded SVG / HTML / XHTML / XML executes script on the application origin. PDFs served inline are a lesser case: their JavaScript runs inside the viewer, not on the application origin — the risk is form-submit / link actions and phishing content under the application's domain. Safe: a server-side whitelist of inline types, `attachment` for everything else, and `X-Content-Type-Options: nosniff`. sink_kind `mime_sniff_unprotected` when type control / nosniff is the missing defense; `unsafe_html_render` when stored script execution is traced.
- Upload validation by size only or by extension only, combined with storage under `public/` or a same-origin serving route.

## Export / CSV injection

- User data in CSV exports without prefix escaping: cells starting with `=`, `+`, `-`, `@` can execute when opened in Excel/LibreOffice
- Export to SVG with user content → XSS when the file is opened in a browser
