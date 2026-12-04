<!-- source-sha256: 9d0cefda7ed42c6347c0c90979f9f258e8323974b9b2a9a85432be41e8e0e3d5 -->
## KEY INSTRUCTION ON OPEN-ENDED CATEGORY LIST

A checklist is a **search-priority pointer, NOT a filter**. If you detect an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken) — reporting is **mandatory**, even if the category is not named in the checklist.

Quality gates are the only noise filter, but they no longer mean "report or silently drop". There are three verdicts — see "## VERDICT BUCKETS" below. Confidence ≥ 8 gates `confirmed` only (it has no meaning for a bucket with no confidence). `confirmed` carries severity Medium or higher, and a real finding with a victim is at least Medium — low impact never moves it to `hardening`, which is decided by the absence of a victim, not by severity. Recall-first still holds: a finding that fails the `confirmed` gates moves to a bucket — it is not dropped.

