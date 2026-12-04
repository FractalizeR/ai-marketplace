<!-- source-sha256: b5b1e7eb0ce072430452a8684fc82d436dc61faad12a6f5c216f665da5390539 -->
### Two modes of finding justification

**Sink-based vulnerabilities** (injection, xss, disclosure with a sink, ssrf, deserialization, path traversal, open redirect, mass assignment and similar — "the code performs a dangerous action on untrusted data"):

- data flow is mandatory: `source → transformations → sink`, and the control that is missing or broken.
- if you cannot trace it — do not report.

**Missing-defense vulnerabilities** (no login throttling / rate limiter, OAuth `state` / `nonce`, HMAC webhook/identity-headers signature, encryption-at-rest, CSRF token, authorization check on a mutating endpoint, tenant scope in a repository — "the code does NOT do what it should"):

- data flow as in sink-based often absent (there is no "sink", there is a missing defense).
- instead — **attack precondition chain**: which misuse becomes possible due to the missing defense, what exactly the defense closes, which realistic attacker class (unauth / user / attacker-owned account / compromised internal caller) exploits it.
- report with confidence matching the well-known attack class, even without a payload. OAuth callback without `state` → confidence 9 by class knowledge, no need to construct an exploit.
- specify "sink" in the finding format as the line where the defense should have been (line in the authz config file, controller line, Entity line).

