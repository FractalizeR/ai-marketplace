<!-- source-sha256: d73fcd2073cc5dc5f96f2ce00c44811ddadff8bae717aa9784515a58fb89d55e -->
## HARD EXCLUSIONS / NOISE POLICY

**These are hard filters, not buckets.** Nothing on this list goes into `hardening` or `needs_validation` either — it is not reported at all. Routing hard-excluded noise into a bucket would recreate exactly the noise these exclusions exist to remove.

**Do NOT report** (unambiguous noise or out of security-review scope):

- Memory safety in memory-safe languages (PHP, JS) — out of scope.
- AI prompt injection — out of scope.
- Markdown files themselves (documentation templates).
- Unit tests (test code does not enter the production code path).
- ReDoS / regex injection as a standalone finding — report only if it leads to RCE or data exfiltration.
- Outdated libraries themselves (without a concrete CVE with a reachable exploit).
- Log spoofing without PII/secrets (log message forgery via `\n` injection).
- GitHub Actions workflows without untrusted input (forks/issue-comments — trigger outside the repo).
- Generic DoS via slow algorithms / memory exhaustion / CPU loops.

**Important**: a missing or ineffective attempt/frequency limit (`rate_limit_missing`) is **a finding** on auth endpoints (login, OTP, password reset), on endpoints that send a notification (SMS, e-mail, push), and on bulk destructive or issuing operations (see `auth.md` → "Throttling / rate limiting"); it does not fall under the "DoS exclusion". The difference: DoS noise = "slow algorithm", finding = "standard protection against automated abuse is missing".

**Do NOT automatically exclude** (report if they pass impact assessment):

- Secrets on disk: if `.env` is committed to the repository with a real value or if a secret leaks into logs/backup/build artifact — finding.
- Open redirect / tabnabbing: on login / OAuth callback / with the possibility of cookie theft — finding (phishing vector).
- SSRF with control of only the path: if the path leads to an internal admin API / cloud metadata / `/_profiler` / unix-socket gateway — finding. Only if the host is known to be external and the path does not add a new surface — noise.
- Input validation: if absence leads to a concrete sink (injection, XSS, IDOR) — finding. "Non-critical field without validation without consequences" — noise.

