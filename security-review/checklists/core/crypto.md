# Cryptography / weak algorithms / hardcoded secrets / comparison of secrets

**These are typical patterns of the category, not an exhaustive list.** If you discover an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken), reporting is **mandatory**, even if it does not fall under any of the items below. The checklist is a search priority pointer, not a filter.

## Recommended sink_kinds

- `weak_hash` — MD5/SHA1 for passwords or security-sensitive hashes
- `hardcoded_secret` — API key/password/token in the repository, or stored unencrypted at rest (Category `secret_at_rest`)
- `timing_unsafe_compare` — client-supplied secret / token / signature compared with the known value in non-constant time (`==`, `===`, `strcmp`, `in_array`, `array_search`) instead of `hash_equals()`
- `type_juggling` — loose comparison or implicit type coercion of a security-sensitive value with a traced weak-typing exploit (magic hash `0e…`, string vs number / bool / array); in doubt between the two, use `timing_unsafe_compare`
- `weak_random` — insecure source of randomness for security-critical values
- `secret_in_response` — token/secret leak in HTTP response body
- `jwks_spoof` — JWT verification accepts attacker-influenced key material (kid/jku/jwk/alg-confusion)
- `tls_validation_bypass` — TLS peer verification explicitly disabled when fetching security-critical endpoints (JWKS, OIDC discovery URLs, etc.)

## Confidence floor rules

For the following patterns, confidence **does not vary** between workers — these are unambiguous vulnerabilities that do not require "bold interpretation":

- **Committed `.env` in git** with a real value for `*_KEY`/`*_TOKEN`/`*_SECRET` (not a placeholder `__YOUR_SECRET_HERE__`, not `.env.example`/`.env.dist`) → **confidence ≥ 8**. Checking "maybe it's not prod" is the reviewer's responsibility, **not a bar for reporting**.
- **Hardcoded credential in code** (`$apiKey = 'sk_live_...'`, `$password = 'real_value'`) → **confidence ≥ 9**.
- **MD5/SHA1 for password hash** (any password hasher using `md5`/`sha1`) → **confidence ≥ 9**.
- **`verify_peer: false`** / `CURLOPT_SSL_VERIFYPEER = false` in production services → **confidence ≥ 8**.
- **`==` / `===` / `strcmp` instead of `hash_equals()`** when directly comparing a client-supplied secret, token or signature with the known value → **confidence ≥ 9** for `timing_unsafe_compare`. Not this floor: comparing a digest of attacker input with a stored digest (`hash('sha256', $input) === $row->tokenHash`) — the timing leaks bits of the digest, not of the secret.

## Hardcoded secrets

This file owns the class; `auth.md` and `disclosure.md` only cross-reference it.

- API keys, passwords, tokens directly in code (`$api = 'sk_live_...'`)
- Secrets in env files committed to the repository (no `.local`/override mechanism)
- Configs (yaml/ini/json) without parameterization via environment variables
- Git history: secret removed in a new commit but visible in git log (requires rotation)
- Staging/dev credentials accidentally deployed to production config

## Weak hashes / algorithms

- `md5($password)`, `sha1($password)` for password storage (even with salt — weak)
- `md5($apiKey)` for HMAC — use `hash_hmac('sha256', ...)` with `hash_equals`
- 3DES, RC4, ECB mode for symmetric encryption
- Low-entropy secrets (OTP / confirmation codes, short PINs) persisted as an unkeyed `hash('sha256', $code)` — a DB dump reverses them by enumerating the whole code space; use `hash_hmac()` with a server-side key or do not persist them. (An unkeyed hash of a high-entropy random token is fine.)

## JWT advanced

JWT-specific cryptographic patterns: see `integrations/jwt-generic/crypto.md` (auto-loaded when JWT use is detected). Includes algorithm confusion, `kid`/`jwk`/`jku`/`x5u` header injection, `aud`/`iss`/`nbf`/`iat` claim validation, JWKS endpoint hygiene (TLS validation, cache TTL), HS256 key length, JWE.

## Weak random

Covers sink_kind `weak_random`. **Only** direct calls to insecure APIs for security-sensitive values (CSRF / password-reset / API tokens, session ID, OAuth state, salt, nonce, one-time codes):

- `mt_rand()`, `rand()`, `uniqid()`, `microtime()`, `md5(time())`-style derivations; `lcg_value()`.
- `array_rand()` / `shuffle()` / `str_shuffle()` for security selection or token generation.

**Explicit exception:** wrappers backed by `random_bytes()` / `random_int()` — see `auth.md` → Trusted patterns. **Floor:** confidence ≥ 9 with a confirmed weak sink (a direct `mt_rand` at a security-critical point).

## Secret in response

Covers sink_kind `secret_in_response`. Token/secret leak in HTTP response body:

- Symfony Serializer returns a Token entity without `#[Groups]` filter (the full entity is serialized → `accessToken`, `refreshToken` in the response).
- Laravel API Resource returns a field with `api_token` / `password` / `secret` (missing `$hidden` or Resource projection).
- Webhook receiver echoes back the signature/secret in the response body (a diagnostic endpoint left in prod).
- JSON response serializes the entire config object, including sensitive keys.

**Floor:** confidence ≥ 9 if an explicit leak of an active secret in the response body is found.

## Key management

- Encryption key stored next to the encrypted data (same table, same config file) or hardcoded in the class that encrypts
- Fixed / reused IV or nonce for AES-CBC / AES-GCM (must be random per encryption)
- Short key (< 128 bit for AES); cipher without authentication (AES-CBC without HMAC — padding oracle); prefer AES-GCM / libsodium

## Encryption at rest (secrets in DB without encryption)

Tokens and keys stored **in the DB** as plaintext form a separate class from "hardcoded secrets" (which live in the repository). Compromise of the DB or backup exposes long-lived third-party credentials. sink_kind `hardcoded_secret` with Category `secret_at_rest` — the disambiguation row in `_meta.md` fixes this; do not invent an `other:plaintext_*` spelling.

- **OAuth access/refresh tokens of integrations in DB plaintext** (`accessToken` / `refreshToken` as `Column(type: 'string')` or equivalent): DB compromise → access to the external accounts on behalf of the integration. **confidence ≥ 8** for `hardcoded_secret`.
- **JWT refresh tokens in DB plaintext**: a refresh token is typically long-lived — DB compromise grants long-lived impersonation capability.
- **API keys of external services plaintext** (fields like `apiKey`, `signingSecret`, `botToken` and similar): allows the attacker to forge events on behalf of the integrated service or strip signatures.
- **Webhook shared secrets plaintext**: if an attacker takes from the DB the value the service uses for HMAC-signing incoming webhooks — they can forge a webhook.
- **Passwords / answers in DB without bcrypt/argon**: see "Weak hashes". This is not at-rest encryption but an adjacent anti-pattern.
- **Session storage with plaintext session body**: session handler with fields `user_id`, `csrf_token` without encryption — DB access = session hijack.

**Safe solutions**: ORM-level column encryption, Vault/KMS lookup on load (tokens are not stored in DB at all — only a reference), per-row encryption with a key from env.

**Not a finding**: if the field is already encrypted via a lifecycle callback / type and the key is outside the DB; or if the field is ephemeral (TTL < 5 minutes) and single-use.

## Timing-unsafe comparison

sink_kind `timing_unsafe_compare` (family `crypto`) — the secret is compared, but not in constant time:

- `$token == $expected`, `$token === $expected`, `strcmp($sig, $expected) === 0` for API keys, webhook signatures, HMACs, reset / confirmation tokens, shared service secrets
- `in_array($secret, $validSecrets, true)` / `array_search(...)` over a list of valid secrets — use `hash_equals()` per candidate
- `hash_equals($known, $user)` with the arguments in that order is the fix (known string first)
- Not this kind: lookup or comparison by a digest of the input (`findOneBy(['tokenHash' => hash('sha256', $input)])`, `hash(...) === $stored`)

## Type juggling (weak typing)

sink_kind `type_juggling` — only when the weak-typing exploit itself is traced, not for every `==` on a secret:

- `md5($input) == $storedHash` / `sha1(...) == ...` with `==` — two "magic hash" values `0e<digits>` compare equal as numbers
- JSON / form input compared with `==` where the attacker controls the type: `{"code": true}` → `true == '<any non-empty string>'` is `true`; numeric strings compare numerically (`'1e3' == '1000'`); on PHP < 8 also `'abc' == 0`
- `in_array($needle, $haystack)` / `array_search()` / `switch` without strict comparison on a security decision
- Password verify via `==` instead of `password_verify()`

## Certificate validation

- `curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false)` or `CURLOPT_SSL_VERIFYHOST` set to `0` — verification disabled
- Any HTTP client (curl/Guzzle/HttpClient) with `verify_peer: false` / `verify_host: false` or `verify: false`, including in a shared HTTP-client base class or factory used by every integration
- User-controlled CA bundle path

## Signed URLs / cookies / tokens

Owned by `auth.md` → Signed URLs, signed cookies, refresh tokens. Report from this checklist only the cryptographic defect itself (signature with `md5`/`sha1` instead of HMAC, signing key = a hardcoded literal).

## Password policies

- Generated passwords / temporary credentials shorter than 12 characters or drawn from a small alphabet (digits only, `substr(md5(...), 0, 8)`)
- Recovery / onboarding flow that e-mails a newly generated or the existing password in clear text instead of a single-use reset link
- No minimum length on user-chosen passwords (and no check against a common-password list)
- Brute-force and attempt limits: see `auth.md` → Throttling / rate limiting (`rate_limit_missing`); reset tokens: `auth.md` → Password reset
