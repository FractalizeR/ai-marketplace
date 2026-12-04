<!-- source-sha256: d34b648c5f55f610fdd7d756c69da1cd8c74b8503c6d93139e62d3a3b6062ed1 -->
### Example 1 — Sink-based Critical: SQL injection via `whereRaw` (Laravel)

```markdown
# Vulnerability 1: [SQL injection]: `app/Http/Controllers/PostController.php:42`

* **Severity**: Critical
* **Confidence**: 9/10
* **Category**: sql_injection_raw
* **sink_kind**: native_sql_concat
* **root_cause_family**: injection
* **cwe**: CWE-89
* **enclosing_symbol**: PostController::index
* **sink_snippet**: |
    $orderBy = $var_1->input('order_by');
    $posts = Post::query()
        ->whereRaw("ORDER BY $var_2")
        ->get();
    return view('posts.index', compact('posts'));
* **Description**: The controller takes the `order_by` string from user-controlled `Request::input()` and embeds it into SQL via `whereRaw` without bind parameters and without a column-name whitelist. Eloquent does not sanitize the raw fragment.
* **Data path**: `Request::input('order_by')` (entry: routes/web.php:18 → PostController::index args) → `$orderBy` (PostController.php:40) → `Post::query()->whereRaw("ORDER BY $orderBy")` (sink: PostController.php:42)
* **Trigger condition**: any caller of the public `GET /posts` endpoint, without authentication, controls `order_by`, and its value reaches the raw SQL fragment unchanged.
* **Impact**: the query can be altered to read the whole database, including password hashes and session tokens; data can be modified or deleted if the application's DB user has write privileges.
* **Recommendation**: replace `whereRaw("ORDER BY $orderBy")` with `->orderBy($column, $direction)` with a whitelist of allowed columns (`in_array($orderBy, ['id', 'created_at'], true)`); or `whereRaw("ORDER BY ?", [$orderBy])` does not help either — bind does not work for identifiers, only whitelist.
* **Discovered via**: checklist:checklists/stacks/laravel/data-access.md
```

