# Injection (generic) — command, code, XXE, path traversal

> Some items in this file are adapted from `cloudflare/security-audit-skill` (MIT License) — see [`THIRD_PARTY_NOTICES.md`](../../../THIRD_PARTY_NOTICES.md) for the license text and the full list of affected files.

**These are typical patterns of the category, not an exhaustive list.** If you discover an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken), reporting is **mandatory**, even if it does not fall under any of the items below. The checklist is a search priority pointer, not a filter.

## Recommended sink_kinds

- `command_exec` — `exec`/`shell_exec`/`Process` with user input
- `file_include_dynamic` — `include`/`require` with a dynamic path
- `path_traversal` — file operations with an unchecked user path
- `ssti` — Server-Side Template Injection (dynamic template name / source)
- `xxe` — XML External Entity
- `mass_assignment` — unrestricted unfolding of data into objects (see also `data-access.md`)
- `ldap_injection` — user input in LDAP filter / DN without `ldap_escape` and the appropriate flag
- `xpath_injection` — user input concatenated into an XPath expression (any XPath evaluator)
- `nosql_injection` — operator / `$where` / pipeline / DSL injection in NoSQL stores (Mongo, Couchbase, Redis EVAL, ElasticSearch)

## Confidence floor rules

- **`exec()`/`shell_exec()`/`system()` with user input** (path traced from `$request` / `$_GET` / `$_POST` to the sink) → **confidence ≥ 9** for command_exec.
- **`eval()` with user-controlled data** → **confidence ≥ 10** for ssti/command_exec.
- **`include(<dynamic>)` / `require(<dynamic>)`** with part of the path from user input without a whitelist → **confidence ≥ 9** for file_include_dynamic.
- **`unserialize($userData)`** without `['allowed_classes' => false]` → **confidence ≥ 9** for unserialize_untrusted.
- **LDAP filter with unescaped user input** routed into a sensitive bind / search (auth bind, group lookup, admin DN search) → **confidence ≥ 8** for `ldap_injection`. Missing `ldap_escape($value, "", LDAP_ESCAPE_FILTER)` for filter values, missing `LDAP_ESCAPE_DN` for DN components.
- **MongoDB query receiving an array directly from `$_GET` / `$_POST`** (PHP) or `request.GET` / `request.POST` (Python) → **confidence ≥ 8** for `nosql_injection`. PHP coerces `?password[$ne]=` to `['$ne' => '']`, bypassing equality conditions.

## Trusted patterns (do NOT flag)

- Doctrine `findOneBy(['email' => $email])`, `findBy(['user' => $user, 'status' => $status])` — Doctrine parameterizes scalar arguments via prepared statements. Flag only DQL string concatenation (`$em->createQuery("SELECT u FROM User u WHERE u.email = '$email'")`), `andWhere("col = '$val'")`, or `Native\Query::setSQL()` with concatenation. The criterion-array form is safe.
- Eloquent `User::where('email', $email)`, `Model::where(['col' => $val])` with scalar values — auto-parameterized. Flag only `whereRaw('email = "' . $email . '"')`, `selectRaw($userInput)`, `orderByRaw($userInput)`, `DB::raw($userInput)`, `DB::statement($userInput)` — i.e., the `Raw` family with user input.
- PDO with prepared statements and bound params: `$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); $stmt->execute([$id])` — safe. Flag only when the SQL string itself is built by concatenation (`$pdo->prepare("... WHERE id = $id")`), regardless of subsequent `execute()` call shape.
- Symfony `QueryBuilder::setParameter('id', $id)` paired with `:id` placeholders — parameterized. Flag only `->where("u.id = $id")` direct concatenation.
- Mongo PHP driver `$collection->find(['email' => (string)$email])` with an explicit `(string)` cast (or an `is_string()` guard / typed DTO) — neutralizes the array-as-operator vector of the `nosql_injection` floor.

## Command injection

- `exec()`, `shell_exec()`, `system()`, `passthru()`, `popen()`, `` ` ` `` (backticks) with user input without `escapeshellarg` (`escapeshellcmd` on a whole command line still allows argument injection), or through a home-made `escape*()` helper instead of `escapeshellarg` / array-form `Process`
- Process abstraction with shell-string mode (e.g. `Process::fromShellCommandline($str)`) with user input — dangerous. The array-arguments version is safe
- `proc_open()` with a user-controlled cmd
- Parameters that reach the shell via environment variables if the application uses them in shell-exec

## Code injection / dynamic execution

- `eval()` with user input — RCE
- Legacy code (PHP < 8): string `assert($code)` and `create_function()` evaluate code (both removed in 8.0); `preg_replace()` with the `/e` modifier (removed in 7.0)
- Dynamic execution:
  - `$$variable` — variable variables with user-controlled name
  - `$object->$method()` — dynamic method call
  - `call_user_func($fn, ...)`, `call_user_func_array($fn, ...)` with user-controlled `$fn`
  - `ReflectionClass::newInstanceArgs()` with user input

## File include

- `include($_GET['page'] . '.php')`, `require($path)` with a user-controlled path — LFI/RFI; URL wrappers (`php://filter`, `data://`, `phar://`) and absolute paths defeat a `..`-only filter
- Template loaders with a user-controlled path; `file_exists()` / `is_file()` on a user-controlled `phar://` path triggers metadata deserialization (PHP < 8.0)
- Path traversal in file reads / writes / downloads: see `ssrf-fileops.md` → File operations (owner)

## SSTI (Server-Side Template Injection) — see also

Anti-patterns for template engines live in `output-render.md` (core) and framework checklists. Only the sink_kind enum is here.

## XXE

Rare but severe (SAML / SOAP / XLSX-DOCX import / XML-RPC). On PHP ≥ 8.0 with libxml ≥ 2.9 external entities are not loaded by default — the bug is an explicit opt-in:

- `simplexml_load_string()` / `DOMDocument::loadXML()` / `XMLReader` on user input with an entity opt-in: `LIBXML_NOENT` / `LIBXML_DTDLOAD` flags, `$dom->substituteEntities = true`, `XMLReader::setParserProperty(XMLReader::SUBST_ENTITIES, true)` (or `LOADDTD`), a permissive `libxml_set_external_entity_loader()` callback (any PHP version), or `libxml_disable_entity_loader(false)` on PHP < 8.0
- Entity-expansion DoS (billion laughs) on modern libxml needs `LIBXML_PARSEHUGE` passed; SOAP client with a user-controlled WSDL

## LDAP injection

- Filter or DN built by concatenation without `ldap_escape()`, or with the wrong flag for the context (`LDAP_ESCAPE_FILTER` for filter values, `LDAP_ESCAPE_DN` for DN components). `ldap_escape($x)` with no flag escapes everything — not a bug.
- User input chosen as the attribute *name*; bind with a user-controlled DN or an empty password (anonymous-bind success treated as authentication).

## XPath injection

- `DOMXPath::query()` / `evaluate()` / `SimpleXMLElement::xpath()` with concatenated user input (`' or '1'='1` predicates → node enumeration). Sink_kind: `xpath_injection`.

## NoSQL injection

- MongoDB: array input becomes an operator (`?password[$ne]=` → `['$ne' => '']`, see floor); `$where` / `$function` with concatenated JavaScript; user-controlled aggregation stages (`$lookup`, `$graphLookup`, `$match` from the request).
- Redis `EVAL` with a concatenated Lua script; Couchbase N1QL string concatenation (bind parameters are the safe form).
- ElasticSearch: request body or `_source` / `script` (Painless) relayed from the client — reads excluded fields, search-time DoS.

## Second-order injection (stored safely, used dangerously)

Data that was safely stored or validated on the way in can become a live injection primitive later, in a different context that trusts it because "it was already checked once." Classify the finding by the sink it actually reaches, not by where the value originated.

- A user-controlled field name or key (e.g. a custom-field name saved during profile setup) is later interpolated into a JSON-path expression, a `jsonb_set()`/`jsonb_insert()` path argument, or a document-store field selector — sink_kind `nosql_injection` or `native_sql_concat` depending on the store.
- A user-controlled slug, filename, or identifier accepted and stored at write time (e.g. "choose your page slug") is later concatenated into a filesystem path when the page is rendered or exported — sink_kind `path_traversal` or `file_include_dynamic`.
- A stored string (user bio, saved search, webhook payload template) is later passed as the *pattern* argument to a regex engine, or as the *source* of a template compile step, rather than as data interpolated into a fixed pattern/template — sink_kind `ssti` (template) or `other:regex_injection` (regex engine, not in the closed enum — use the escape hatch).
- Escaped/encoded text stored for one rendering context (e.g. HTML-escaped for the web view) is later read back and fed into a different raw-rendering context (PDF generator, email template, admin CLI report) that does not apply the same escaping — sink_kind `unsafe_html_render` or `template_raw` depending on the second consumer.
- A value validated against an allowlist at write time is normalized or transformed before storage (case-folded, trimmed, decoded) in a way that changes its meaning by the time a later read path uses it as a query fragment, path segment, or shell argument.

## PHP Object Injection

- `unserialize($_GET['data'])` with user-controlled input — RCE via magic methods `__wakeup()`, `__destruct()`, `__toString()`
- Storing cookies as serialized data and deserializing without `allowed_classes`
- See also `serialization.md`
