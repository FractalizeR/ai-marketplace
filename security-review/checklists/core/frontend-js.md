# Frontend JavaScript (plain JS / Ember / Vue / Stimulus)

**These are typical patterns of the category, not an exhaustive list.** If you discover an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken), reporting is **mandatory**, even if it does not fall under any of the items below. The checklist is a search priority pointer, not a filter.

## Recommended sink_kinds

- `unsafe_html_render` — `innerHTML` / `v-html` / `{{{...}}}` with user input
- `cors_misconfig` — `Access-Control-Allow-Origin: *` with credentials
- `hardcoded_secret` — tokens in localStorage / sessionStorage

## General JavaScript

- `innerHTML`, `outerHTML`, `insertAdjacentHTML` with user input — XSS
- `eval(str)`, `new Function(str)`, `setTimeout(str, ...)`, `setInterval(str, ...)` with user input — RCE in the browser
- `document.write()`, `document.writeln()` with user input
- Prototype pollution: `Object.assign(target, userInput)` where userInput contains `__proto__`
- CORS misconfiguration: `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true`
- `postMessage`: handler without `event.origin` check
- WebSocket: connection to a user-controlled URL without a whitelist
- JWT in `localStorage` instead of an httpOnly cookie
- Credentials in query params (logs, referer leak)
- Client-side routing: sensitive data (token, email) in URL/query without redacting

## Framework raw-HTML and dynamic sinks (Ember / Vue / Stimulus / others)

- Ember / Handlebars: `{{{value}}}` triple-stash, `htmlSafe()` / `Ember.String.htmlSafe()` on untrusted data
- Vue: `v-html="userInput"`, `domProps.innerHTML`, `:is="userInput"` (dynamic component from input)
- Stimulus / plain controllers: values from `data-*` attributes or the URL written into `innerHTML` / `insertAdjacentHTML`
- Any framework: user-controlled `href` / `src` bindings without a `javascript:` / `data:` scheme check; tokens or passwords kept in client state stores (Vuex / Pinia / Ember services) that persist to `localStorage`
- `importmap.php` / bundler entries built from user-controlled fragments (rare; dev-server configs)

## API / AJAX calls

- Missing CSRF tokens on mutating operations via cookie auth
- Credentials (tokens, API keys) in query parameters
- User-controlled URL in `fetch()` / `XMLHttpRequest` without validation (SSRF, open redirect to external URLs)
- Missing check of response `Content-Type` before parsing as JSON (MIME sniffing attacks)

## LocalStorage / SessionStorage

- Storing passwords, JWT, secrets in plaintext
- Storing user email/PII with XSS risk (any XSS → exfiltration)
- `localStorage.setItem('token', ...)` — token is accessible to any JS on the page
