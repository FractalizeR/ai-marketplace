# Information disclosure (Symfony)

> This checklist complements `core/disclosure.md` for symfony projects. On conflicting instructions, this file takes priority as the more specific one. Worker loads both files simultaneously.

**These are typical patterns of the category, not an exhaustive list.** If you discover an exploitable vulnerability that passes the methodology (input source → transformations → sink, and the control that is missing or broken) — reporting is **mandatory**, even if it does not fall under any item below. The checklist is a search-priority pointer, not a filter.

## Symfony WDT / Profiler / Debug

- Symfony in production with `APP_DEBUG=1` → full Web Debug Toolbar and Profiler are accessible (routes `/_profiler`, `/_wdt/*`)
- WebProfilerBundle registered for all environments in `config/bundles.php` (`['all' => true]` instead of `dev`/`test`), or its routes imported without a `when@dev` guard

## Error responses in production

- `framework.error_controller` points to a controller (the project's own or one from a shared package under `vendor/`) that serializes the exception — `FlattenException::getMessage()` / `getTrace()` / `getAsString()`, `$e->getPrevious()` chain — into the JSON body; check what it returns when `kernel.debug` is false.
- `kernel.exception` listener / `ExceptionEvent` subscriber that builds the response from `$event->getThrowable()->getMessage()` for every exception type, not only for the project's own client-facing exceptions.
- Masking keyed by status code rather than by exception class (see `core/disclosure.md` → Error responses); `HttpException` subclasses created from a caught internal exception (`new BadRequestHttpException($e->getMessage(), $e)`) leak the internal message only where a custom listener / normalizer (or a library such as API Platform) puts 4xx exception messages into the body — the stock `ProblemNormalizer` without debug returns the status text.
- A custom `ProblemNormalizer` / error normalizer that adds `trace`, `class` or `previous` regardless of debug mode.

## API response leaks (Symfony Serializer)

- Serializer without a `#[Groups(['public'])]` filter → the entire entity with internal fields (`hashedPassword`, `roles`, internal IDs) is emitted via `$serializer->serialize($entity, 'json')`

## Admin bundle sensitive fields exposed without mask

> EasyAdmin/Sonata-specific patterns: see `addons/easyadmin/disclosure.md` and `addons/sonata/disclosure.md` (auto-loaded when the addon is detected).

## API Platform docs / GraphiQL / Hydra disclosure

> API Platform-specific patterns (Swagger UI / Redoc / OpenAPI JSON / GraphiQL / Hydra error verbosity / IRI existence oracle): see `addons/api-platform/disclosure.md` (auto-loaded when the api-platform addon is detected).
