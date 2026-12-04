<!-- source-sha256: bf82ebd376c5e6e80dac4c7cdc92b3b0f135e4920267dacd88be71f060255d72 -->
## REQUIRED FINDING FIELDS

Each finding must have:

- `sink_file:sink_line` in the header (this is the **sink**, not the entry point; entry goes in "Data path"). For missing-defense — the line where the defense should have been.
- `sink_kind` from the closed enum (see below) or `other:<short name>`
- `root_cause_family` from the closed enum or `other:<name>`
- `enclosing_symbol` as `Class::method` or `function name`
- `sink_snippet` — normalized text ±2 lines around the sink (instructions below)
- `Discovered via` — exactly one value: `checklist:checklists/<…>.md` (the checklist whose item led you to the finding) or `exploratory`
- Data path (sink-based) / attack precondition chain (missing-defense), trigger condition, recommendation

