# Authentication, Authorization, IDOR, Disclosure-adjacent auth issues

**These are typical patterns of the category, not an exhaustive list.** If you discover an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken), reporting is **mandatory**, even if it does not fall under any of the items below. The checklist is a search priority pointer, not a filter.

## Recommended sink_kinds

- `missing_authz` — missing server-side permission check
- `idor_lookup` — access to a resource by ID without owner check
- `rate_limit_missing` — attempts / request rate not limited, or the limit is ineffective (counter not persisted, reset by a new code, keyed by a spoofable or shared identity)
- `timing_unsafe_compare` — secret / token / signature compared in non-constant time (cross-ref `crypto.md`)
- `csrf_missing` — missing CSRF protection on a mutating endpoint
- `cors_misconfig` — `Access-Control-Allow-Origin: *` with credentials
- `webhook_unverified` — webhook without signature / replay protection
- `hardcoded_secret` — keys/tokens in the repository (owned by `crypto.md` → Hardcoded secrets)
- `oauth_state_missing` — OAuth/OIDC callback without state parameter / PKCE
- `oidc_misconfig` — OAuth/OIDC configuration flaw: loose `redirect_uri` matching, missing `aud`/`iss` validation, attacker-controlled issuer URL

## Confidence floor rules

- **Webhook endpoint without signature verification** (no HMAC / signature check at all; a signature that is checked, but with `==`, is `timing_unsafe_compare` — see Webhook signature verification) → **confidence ≥ 9** for webhook_unverified.
- **`Access-Control-Allow-Origin: *`** together with `Access-Control-Allow-Credentials: true` → **confidence ≥ 9** for cors_misconfig.
- **OAuth callback without `state` check** (any flow, any vendor) → **confidence ≥ 9** for `oauth_state_missing`. Cross-ref `integrations/oauth-oidc/auth.md` for vendor-specific patterns. This is a defense-in-depth floor: when the integration is detected, the integration file gives a sharper signal; when it isn't (custom OAuth without a detected package), this core floor still catches it.

## Trusted patterns (do NOT flag)

- `random_bytes()`, `random_int()`, `\Random\Randomizer` (PHP 8.2+), `Str::random()` (Laravel — uses `random_bytes` under the hood on PHP 7+), `Symfony\Component\String\ByteString::fromRandom()` (uses CSPRNG internally), `secrets.token_bytes()` / `secrets.token_urlsafe()` / `secrets.token_hex()` (Python) — CSPRNG, secure by construction. **Not** `weak_random`. This is the canonical CSPRNG list referenced from `_meta.md`.
- `hash_equals()` (PHP), `hmac.compare_digest()` (Python) — constant-time comparison. This is the secure alternative to `==`/`===` for secrets; do not flag as `timing_unsafe_compare`.
- `password_hash($pwd, PASSWORD_BCRYPT)` / `password_hash($pwd, PASSWORD_ARGON2ID)` / `password_hash($pwd, PASSWORD_DEFAULT)` — these ARE the recommended primitives for password storage; do not flag as `weak_hash`. Pair with `password_verify()` (constant-time).
- Rate limiter keyed by the attacked identifier — username / e-mail / phone / recipient, alone or combined with the client IP (Laravel `Limit::perMinute(5)->by($request->input('email').$request->ip())`, Symfony `login_throttling` with its default username + IP key, an OTP limiter keyed by phone number). Varying such a key changes the target, not the budget — not a spoofable key for `rate_limit_missing`.
- `Symfony\Component\Security\Csrf\CsrfTokenManager`, Laravel `@csrf` / `csrf_token()` directives — framework-managed CSRF protection; flag only when the token check is explicitly bypassed or the endpoint is excluded from the CSRF middleware.

## IDOR

- Lookup by a client-supplied id (path, query, body, header) via `find()` / `findOneBy(['id' => …])` / a repository method with no owner/tenant criterion and no permission check on the loaded object (`isGranted('<ATTR>', $object)` or equivalent). "The user is logged in" or "the user has the module role" is not an ownership check.
- Auto-bound entity (any framework value resolver / param converter / route model binding) with no ownership check in the handler.
- **Id list bypasses the scope:** a list / search / export endpoint applies the tenant clause only when no explicit `ids[]` filter is given, or applies the id filter *instead of* the tenant clause — `ids[]=<foreign id>` returns another tenant's rows.
- **Write through a foreign parent:** creating or updating a child record with a client-supplied parent id (`<parent>Id` in the body) that is never checked against the caller — the caller attaches data to, or reads data through, another tenant's parent.
- **Related-party access:** a counterpart's data (co-applicant, other side of a deal, another participant of the same `<Parent>`) is readable only because both share a parent record, with no check of that party's consent or of a revoked link.
- Predictable sequential IDs (`/orders/123`, `/orders/124`) without authz; `/download?file=<id>` without ownership verification.

## Fail-open defaults in authorization scope

An access check must deny when its input is empty, zero, missing or undecided. Look for code where the "no data" case silently becomes "no restriction".

- **Empty scope skips the filter:** the list of ids the caller may see is derived from the caller's identity or rights (`$allowed = $<ScopeResolver>->resolve($user)`), and the query applies it only when non-empty — `if ($allowed) { $qb->andWhere('e.<scope> IN (:ids)')->setParameter('ids', $allowed); }` with no `else` that denies or returns an empty result. A caller whose scope resolves to `[]` (new account, no assignments, upstream lookup returned nothing) sees every row. An optional client-side filter (`if ($request->get('ids'))`) is **not** this pattern — the tenant clause must still apply.
- **Empty requirement list grants:** a required-roles / required-permissions list read from config or from the resource defaults to `[]`, and the check is "every required item is granted" (`foreach ($required as $r) { if (!$this->isGranted($r)) return false; } return true;`) → an unset list opens the resource.
- **Zero or null means unlimited:** a quota / limit / allowed-count field where `0` or `null` is treated as "no limit" (`if ($limit > 0 && $used >= $limit)`) while that is also the value new tenants get by default.
- **Unknown identifiers vanish from the check:** the handler loops over ids from the request and silently skips ids that resolve to nothing (or to a foreign tenant) instead of rejecting the request, while the operation itself still runs on the full input.
- **Optional verification:** `if ($request->get('<code>') !== null) { $this->verify(...); }` before granting access or linking an identity (phone, e-mail, external account) — omitting the field skips proof of ownership.
- **Kill switch in code:** an env/config flag (`<CHECK>_ENABLED=false`, `<FEATURE>_AUTH_DISABLED`) or an environment-name comparison is the only guard around an access check or an auto-login authenticator, and the flag's committed default disables the check.
- **Undecided = allow:** a policy / decision helper returns `true` (or `null` treated as truthy) when no rule matches the subject or attribute.

sink_kind `missing_authz` (privilege), `idor_lookup` when the traced outcome is another owner's or tenant's rows. A dependency outage that fails open is in `business-logic.md`.

## JWT and tokens

JWT-specific patterns: see `integrations/jwt-generic/auth.md` (auto-loaded when JWT use is detected). Includes `alg: none`, algorithm confusion, `kid`/`jku`/`jwk` header injection, claim validation, token storage and rotation.

## OAuth/OIDC

OAuth 2.0 / OpenID Connect patterns: see `integrations/oauth-oidc/auth.md` (auto-loaded when OAuth client/server use is detected). Includes `state`/PKCE, `redirect_uri` exact-match, token swap via login CSRF, OIDC `id_token` validation, server-side authorization endpoint hygiene.

## GraphQL (any library)

Library-specific items live in the stack files; these are the gateway-level patterns that apply to any GraphQL server, including a hand-written one on top of a raw executor.

- **Partial document authorization:** the auth middleware / plugin decides on one operation or one root field of the document (the first selection, the operation name, a single field looked up in a permission map), while the executor runs every root field and every operation in the request — a protected field rides along with a public one, or a second operation in a batched request skips the check.
- **Declared but unenforced field access flag:** resolvers or schema fields carry an access attribute (public / authenticated / role list), but the enforcement code reads it only in some code path (behind another setting whose default is off, only for queries and not mutations, only for top-level fields) — compare where the flag is declared with where it is checked.
- **Token-issuing or impersonating mutations** reachable anonymously that take the subject id, tenant or scope from arguments.
- **Id-list arguments without a maximum size** on anonymous operations, and introspection open to anonymous callers in production (on a raw `webonyx/graphql-php` server: no `DisableIntrospection` validation rule).

## MFA / lifecycle

- TOTP replay in a window of ±N seconds without drift-counter / proof-of-burned-code.
- Recovery codes without single-use enforcement and without re-hash on consumption.
- MFA enrollment via self-service without verification proof-of-current-session.
- `remember-device` cookie without TTL / UA-binding / IP-binding (loses MFA gate forever).
- Email change via self-service without confirming the new address (account takeover via email).
- Password change without invoking `logoutOtherDevices()` / `invalidateSessions()` — old sessions remain active.
- Account merge / soft-delete restore across a tenant boundary (restoring into another tenant).

## Password reset / impersonation

- Password reset token: predictable, not invalidated after use, stored plaintext
- Missing TTL for the reset token
- Impersonation without logging / without checking admin role on the source user
- Account enumeration on the reset / login endpoint: see `disclosure.md` → API enumeration

## Signed URLs, signed cookies, refresh tokens

- Signature computed over part of the payload (path signed, query not; id signed, action not) → the unsigned fields can be changed
- Signed URL / `RememberMe` / signed cookie without expiration (valid forever); expired tokens are not rejected server-side
- Signed URL with a user-controlled `path` without verification that the path is within the whitelisted scope
- Refresh token reuse is not detected (the same refresh token works more than once, and a replayed one does not revoke the family)

## Webhook signature verification (incoming webhooks)

- Webhook endpoint accepts requests without verifying `X-Signature` / HMAC
- Signature checked with `==` / `===` / `strcmp` instead of `hash_equals()` → `timing_unsafe_compare` (not `webhook_unverified`: the signature is verified, just not in constant time)
- Missing replay protection: webhook can be replayed, no `nonce` / `timestamp` with a short window
- Missing idempotency key: reprocessing the same webhook triggers duplicate side-effects

## CSRF

- API endpoint with cookie-based authentication accepting mutating requests without a CSRF / anti-forgery token
- `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` (cross-ref CORS misconfig)

## Tenancy trust anti-patterns (internal/service firewalls with a shared secret)

Typical pattern of internal firewalls / service-to-service auth: handler accepts a shared-secret header (e.g. `X-Internal-Auth`, `X-Service-Key` or similar) and authenticates the **service**, not the **tenant**. Controllers then use a tenant-owner field (`tenantId` / `workspaceId` / `ownerId`) from the **request body or URL** without cryptographic binding to the authenticating secret. One compromised shared service secret → cross-tenant operations against any tenants.

- **Service-level auth accepts tenant-ID from body**: handler reads body / DTO with tenant-owner field and writes to DB without verifying that the call source actually represents this tenant. **confidence ≥ 8**, sink_kind `missing_authz`, root_cause `authz`.
- **Identity fallback from the request:** `$ownerId = $user->get<Owner>Id() ?? $request->get('<owner>Id');` (or a DTO field `<owner>Id`) feeds the access check or the write — a principal without an owner on its credential (service account, staff role) acts on any owner. Same when the check receives the caller's own id while the operation uses an id from the body. sink_kind `missing_authz` (`idor_lookup` when the traced outcome is reading another owner's rows).
- **Missing HMAC binding of body to tenant-ID**: internal API expects `Authorization: Bearer <service_secret>` but does not require `X-Tenant-Signature: hmac(body, tenant_secret)`. A shared secret does not prove the right to act on behalf of the specified tenant.
- **Identity headers without signature**: identity headers like `X-User-Id` / `X-Tenant-Id` / `X-Role` from an upstream proxy without HMAC/JWT — downstream trusts the headers, but anyone who bypassed the proxy (direct access to pod/node, SSRF through a neighboring service) can forge them.
- **Shared secret identical across all consumer services**: rotation requires simultaneous edits everywhere; compromise of one consumer = compromise of the whole contour. Should be per-service subject with separate keys.
- **Service auth via `in_array($secret, $validSecrets, true)` / `===` instead of `hash_equals`**: non-constant-time comparison of shared secrets → sink_kind `timing_unsafe_compare`. See `crypto.md` → Timing-unsafe comparison.
- **Missing IP CIDR / mTLS for internal endpoints**: internal API exposed on a public interface relying solely on a header check. Any SSRF in a neighboring service → cross-tenant write.

## Throttling / rate limiting (absence of defense is also a finding)

"There is no defensive code" — report it, not only "defensive code is vulnerable". sink_kind `rate_limit_missing` for every item below (not `missing_authz`). Report a concrete code-visible defect, not a threshold opinion. The limit may live outside the repository (WAF, reverse-proxy `limit_req`, API gateway): when no limiter exists in code, report `confirmed` with `condition_keys: deployment_control_not_in_source` — an upstream limiter you cannot read does not count, and whether one exists is checked at triage.

- **No throttling on login endpoint** (form_login / json_login / any password-based login, including a separate admin / staff login) → brute-force / password spray. **confidence ≥ 8** for `rate_limit_missing`.
- **No attempt limit on a guessable secret:** OTP / SMS / e-mail confirmation code, password-reset token of low entropy, PIN — verification endpoint with no per-code or per-account attempt counter.
- **Counter that does not count:** the attempt counter is changed but not persisted on the failure path (`$<entity>->set<Counter>($<entity>->get<Counter>() + 1)` with no flush / save before the exception or early return), post-increment written back unchanged (`set<Counter>($n++)`), or a read-modify-write without a lock / atomic `UPDATE … SET <counter> = <counter> + 1` → parallel guesses exceed the limit.
- **Budget reset by the attacker:** requesting a new code resets the counter (the counter lives on the code row, and a new row starts at zero), or verification looks the code up by recipient + channel only, so every fresh code is a fresh guessing budget.
- **Limiter keyed by a value the attacker can vary while attacking the same target:** a device-id / client-id header, a random body field, or the client IP derived through an over-broad trusted-proxy setting (cross-ref the stack file's request-trust section) → every request gets a fresh budget against the same account / code / recipient. A key shared by all users (one global bucket) lets one attacker lock out everyone. A key that contains the target itself (username, e-mail, phone, recipient — with or without IP) is the trusted form, see Trusted patterns.
- **No per-actor / per-recipient limit on notification-sending endpoints** (SMS, e-mail, push, "resend code", invite) → cost abuse, spam to arbitrary recipients; bulk-destructive or bulk-grant endpoints without a per-actor cap.
- **No rate-limit on a public mutating auth endpoint** (password reset request, signup) → enumeration / spam across auth surfaces.
- **No account lockout / delay after N failed reset/login attempts** → enumeration via timings and different HTTP codes.

## Hardcoded secrets

Owned by `crypto.md` → Hardcoded secrets. Report from this checklist only when the secret is the credential of an authentication path you are tracing (e.g. a hardcoded service-to-service key accepted by a firewall).
