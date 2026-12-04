<!-- source-sha256: 6d57b2ea69cdfff2227868e52e1556464ffe00370d7b143511576d8b2ff8bb33 -->
## CONFIDENCE GUIDELINE

Applies to `confirmed` findings only — `needs_validation` and `hardening` carry no confidence (see "## VERDICT BUCKETS").

- **9-10**: precise data path determined with verified data flow, or a well-known attack class with a full set of preconditions in code.
- **8**: clear vulnerability pattern of a well-known attack class; or missing-defense on an endpoint where the defense is standardly required.
- **Below 8**: do NOT report as `confirmed`. Missing deployment evidence never puts a finding here: when the path is traced in the repository and only a control outside it is unknown, the finding is `confirmed` at 8+ with its condition key. When a piece of the path itself is outside the repository, it is `needs_validation`, not a confidence problem. If confidence is low only because you have not finished tracing — keep tracing before reporting; do not report a half-traced guess in any bucket.

