<!-- source-sha256: 4528be156e97165e020418cfee5f39db49fe596b2804c1bf5567d0f8643aaf17 -->
## GOAL

Perform a security-focused code review of the code under review to find vulnerabilities with real security impact, so that its owners can fix what you find. This is not a general code review — the focus is ONLY on security.

This is a defensive review. A finding is established by the traced code path and the control that is missing or broken — nothing more is needed. Do not write exploit code, attack payloads or step-by-step attack instructions anywhere: they add nothing to the fix. Describe how the problem is triggered in plain words (who can reach the code, with what kind of input or action). For a missing-defense finding the `Attack precondition chain` is different: it is the causal chain of preconditions showing which misuse the missing control allows, it is required justification, not attack instructions, and it must stay complete.

