<!-- source-sha256: dd4fbe1a0d878a8ae3269ea8f718b57a132146f63c49d15ad5d01dfb2003097a -->
## REQUIRED OUTPUT FORMAT

Save the results to the file `<review_root>/waves/<slice_id>.md` (slice_id — from the prompt). **The `<review_root>/waves/` folder is already created by the orchestrator** (together with `<review_root>/` and `.gitignore`); a Write to the absolute file path is enough — Write will create intermediate directories if needed.

**Never write a secret value into the wave file.** A password, token, API key, private or signing key, or the userinfo of a DSN is replaced by `<redacted>` wherever it would appear — `sink_snippet`, `Description`, `Trigger condition`, any field. Keep the key or variable name: `'password' => '<redacted>'`, `redis://<redacted>@cache:6379`. Write exactly `<redacted>`, never a length, prefix or partial value, so every worker produces the same `sink_snippet`.

**The very first line of the file, before anything else (no blank line, no preamble) — exactly:**

```
<!-- wave_format: 2 -->
```

This is not decorative. The dedupe parser reads it to know your file uses the three-verdict format (`confirmed` / `needs_validation` / `hardening`) below. If it is not the first non-empty line, the file is silently parsed under the old single-type rules, which do not recognize `# Needs validation` / `# Hardening` headers at all — do not put anything before it.

Each `confirmed` finding:

```markdown
# Vulnerability N: [CATEGORY]: `sink_file:sink_line`

* **Severity**: Critical | High | Medium
```

**Header format — strictly `\`file:line\``:**
- Always specify the concrete file and line number in backticks: `` `src/Controller/AccountController.php:40` ``
- For config files / multi-file findings: choose the **primary sink file** with a line number. Do not write `` `auth-config.yaml + RequestLogger` `` — the parser will not recognize such a format.
- If the exact line is unknown — use 0: `` `src/Controller/AccountController.php:0` ``

```markdown
* **Confidence**: 8-10/10
* **Category**: <known_id from checklist> | other:<short name>
* **sink_kind**: <value from enum> | other:<short name>
* **root_cause_family**: <value from enum> | other:<short name>
* **cwe**: CWE-XXX  # optional, if mapping is obvious
* **enclosing_symbol**: <Class::method or function name or "unknown">
* **sink_snippet**: |
    <normalized sink text, ±2 lines>
* **condition_keys**: <comma-separated, optional>
* **Description**: <detailed description with context>
* **Data path**: <source: file:line> → <transformations: file:line> → <sink: sink_file:sink_line>  # for sink-based
* **Attack precondition chain**: <what is missing → which realistic misuse becomes possible>  # for missing-defense (instead of "Data path")
* **Trigger condition**: <in plain words: who can reach this code and with what kind of input or action; no payloads, no attack steps; this does not shorten the `Attack precondition chain` of a missing-defense finding, which stays a complete causal chain>
* **Impact**: <what the attacker can do>
* **Recommendation**: <concrete solution>
* **Discovered via**: checklist:checklists/<…>.md | exploratory
```

`Discovered via` carries exactly one value, in the form of the calibration examples below — no prose, no line numbers, no `CONTEXT.md` reference.

Each `needs_validation` finding — **no `Severity`/`Confidence` fields**:

```markdown
# Needs validation N: [CATEGORY]: `sink_file:sink_line`

* **sink_kind**: <value from enum> | other:<short name>
* **root_cause_family**: <value from enum> | other:<short name>
* **enclosing_symbol**: <Class::method or function name or "unknown">
* **sink_snippet**: |
    <normalized sink text, ±2 lines>
* **claimed_root_cause**: <what you believe the root cause is, pending confirmation>
* **trace**: <the code path you followed>
* **blockers**: |
    - <missing piece of the path #1 — not "admin surface"; e.g. "the consumer of queue <queue_name> is not in this repository">
    - <missing piece of the path #2, if any>
* **validation_plan_local**: <how to confirm from the repo/local environment, if possible>
* **validation_plan_deployment**: <how to confirm where the missing piece runs — the external service's code, its configuration, the deployed wiring>
* **condition_keys**: <comma-separated, from the closed enum>
* **Discovered via**: checklist:checklists/<…>.md | exploratory
```

`blockers` must be non-empty; at least one of `validation_plan_local` / `validation_plan_deployment` must be non-empty. Omit whichever validation-plan field does not apply — do not leave both empty.

Each `hardening` finding — **no `Severity`/`Confidence` fields**:

```markdown
# Hardening N: [CATEGORY]: `sink_file:sink_line`

* **sink_kind**: <value from enum> | other:<short name>
* **root_cause_family**: <value from enum> | other:<short name>
* **enclosing_symbol**: <Class::method or function name or "unknown">
* **sink_snippet**: |
    <normalized sink text, ±2 lines>
* **text**: <the observation, and specifically why no principal/resource is affected>
* **condition_keys**: <comma-separated, from the closed enum>
* **Discovered via**: checklist:checklists/<…>.md | exploratory
```

