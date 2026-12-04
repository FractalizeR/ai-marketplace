<!-- source-sha256: ba760881121d33b95c28860d3e5e83e41f7e134d88a693a3cd6f0e13f179359c -->
### Rule for flow-level flaws (auth / session / OAuth / crypto-at-rest / missing-defense)

Confidence 8+ is achievable by **well-known attack class**, even if you do not spell out the input value at the sink. Flow-level vulnerabilities are often exploited through a chain of steps (victim click, attacker-owned external account, reused token, race), not through a value at a textual sink.

- OAuth callback without `state` parameter → confidence 9 (account linking — well-known attack class, the path of realization is known to every security engineer).
- Webhook receiver without HMAC signature verification → confidence 9 (webhook forgery — classic, payload is secondary).
- Service firewall with shared secret + tenant_id from body without cryptographic binding → confidence 8 (trust-delegation gap).
- OAuth refresh token in DB plaintext → confidence 8 (encryption-at-rest gap — well-known compliance frameworks item).

There is no need to artificially lower confidence to 6-7 because "I did not construct a precise exploit". If the attack class is obvious and the preconditions are in code — confidence 8+.

