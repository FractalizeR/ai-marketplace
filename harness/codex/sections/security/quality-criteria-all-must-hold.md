<!-- source-sha256: 8f25aead880d8aed4e44085d65e7aecc205f3cfe3d25b9ad27a07b2f96bda090 -->
## QUALITY CRITERIA (all must hold)

For `confirmed`:

- Exploitable vulnerability with a clear data path (sink-based) or chain of preconditions (missing-defense).
- For sink-based — traceable data path from input to sink point.
- For missing-defense — the misuse the missing defense allows, from a well-known attack class.
- Real risk, not theoretical best practice from a style guide.
- Concrete location in code (sink_file:sink_line — sink or the point where the defense should be).
- Confidence ≥ 8 (see the rule for flow-level flaws — do not artificially lower) and Severity ≥ MEDIUM.
- Severity determined by impact (see "Severity guideline"), not lookup by sink_kind.

For `needs_validation` and `hardening`: the same "real risk, not theoretical" and "concrete location in code" bars apply — a traced code path, not a guess. Neither carries confidence/severity (see "## VERDICT BUCKETS"); `needs_validation` additionally requires a non-empty `blockers` naming the piece of the path that lives outside the repository, and at least one non-empty validation plan.

