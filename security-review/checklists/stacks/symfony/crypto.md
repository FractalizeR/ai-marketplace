# Cryptography (Symfony)

> This checklist complements `core/crypto.md` for symfony projects. On conflicting instructions, this file takes priority as the more specific one. Worker loads both files simultaneously.

**These are typical patterns of the category, not an exhaustive list.** If you discover an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken) — reporting is **mandatory**, even if it does not fall under any item below. The checklist is a search-priority pointer, not a filter.

## APP_SECRET / Symfony secrets

- `APP_SECRET` in `.env` without `.env.local` override (committed) — compromise = forging signed cookies, signed URLs, CSRF tokens
- Credentials in `services.yaml` / `services.xml` without parameterization through `%env(...)%` — secrets in the commit

## PasswordHasher misuse

- Symfony password hasher `plaintext` or `md5`/`sha1` for User entity (security config's `password_hashers`, e.g. `config/packages/security.{yaml,php}`) — applied at `UserPasswordHasherInterface::hashPassword()` → weak password hashes in DB

## JWT (lexik/jwt-authentication-bundle) — key material and lifetime

Token extraction and verification (query-parameter extractor, custom authenticators, `Lcobucci\JWT\Configuration` without constraints, `web-token` loaders): `stacks/symfony/auth.md` → JWT. Generic JWT crypto: `integrations/jwt-generic/crypto.md`.

- **Private signing key committed** — `config/jwt/private.pem` in git, a raw PEM / key value in `JWT_SECRET_KEY` in a committed `.env` (the bundle accepts either a file path or the key itself), or a committed HMAC secret → attacker re-signs tokens of any user → full authentication bypass. Sink_kind: `hardcoded_secret`, **confidence ≥ 9**.
- **`JWT_PASSPHRASE` committed alone** (the recipe default in `.env`, with `config/jwt/*.pem` gitignored) does not allow re-signing — a `hardening` note unless a reachable copy of the private key is also found.
- **Weak passphrase / HMAC key** for HS256 (short, dictionary word, the same as `APP_SECRET`).
- **Token TTL far above the default** (`token_ttl: 31536000` — a year; the bundle default is 3600) with no refresh / revocation flow → a leaked token cannot be revoked.

## Secrets at rest in Doctrine columns

- `#[ORM\Column(type: 'string')] $accessToken | $refreshToken | $clientSecret | $apiKey | $botToken | $authToken | $webhookSecret` — without a custom Doctrine Type / encrypting listener → encryption-at-rest gap
- Also check JSON configs: `#[ORM\Column(type: Types::JSON)] $config` where `$config` serializes bot tokens / headers with `Authorization: Bearer ...` (typical in notification-channel / webhook-mapping entities)
- Sink_kind: `hardcoded_secret` with Category `secret_at_rest` — see the disambiguation row in `_meta.md`; do not invent an `other:plaintext_*` spelling
- Threat: DB compromise (snapshot/backup leak / SQL injection / DBA insider) gives persistent access to all integrations of all tenants; refresh tokens usually live for months and are auto-renewed
- Fix: Doctrine custom type with AES-256-GCM (key from Symfony secrets or KMS), or store only a reference to a vault entry
