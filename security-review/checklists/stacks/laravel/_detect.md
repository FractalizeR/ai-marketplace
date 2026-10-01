# Laravel stack — detection

This file describes how `recipes/laravel` detects a Laravel project and activates checklists from `stacks/laravel/`. It is not a checklist itself — there are no vulnerability items.

## Laravel project signals (by `composer.json` and file structure)

`bin/recon/recipes/laravel.py::detect()` marks the project as Laravel on a combination of signals: `composer.json` contains `laravel/framework` in `require`/`require-dev`; `artisan` (CLI binary) is present at the project root; `config/app.php` exists; `app/Models/` exists. Each signal carries a weight; sum ≥ 0.7 → recipe selected. See `SIGNAL_WEIGHTS` in the source.

On a hit, the recon agent writes into `<review_root>/CONTEXT.md`:

```yaml
stack:
  framework: laravel
  framework_version: <constraint from composer.json require.laravel/framework>
  detected_via: composer.json+artisan+config+app/Models
```

`plan_waves.resolve_checklists(themes, ctx, plugin_root)` (where `ctx.stack == "laravel"`) then adds to each theme the file `stacks/laravel/{theme}.md`, if it exists.

## What lands in the `recon_bags.stack.laravel` bag

The recipe fills in (or marks `status: unknown` with reason) the keys:

- `policies` — classes from `app/Policies/*` (class name, file, conventional pairing with the model);
- `service_providers` — classes from `app/Providers/*` (including RouteServiceProvider, AppServiceProvider, custom providers);
- `middleware_groups` — contents of `app/Http/Kernel.php`: `$middleware` (global), `$middlewareGroups` (web/api), `$middlewareAliases`/`$routeMiddleware` (route-level aliases);
- `form_requests` — classes from `app/Http/Requests/*` extending `Illuminate\Foundation\Http\FormRequest`;
- `graphql_layer` — present-if-detected: scalar `{library_name, schema_files, resolvers_dir}` for `nuwave/lighthouse`, `rebing/graphql-laravel`, `api-platform/core`, `api-platform/symfony`, `overblog/graphql-bundle`, `webonyx/graphql-php`; `source_files` holds `composer.json` plus the found `schema_files` (Lighthouse keeps `@guard`/`@can` authorization in the schema). See `bin/recon/graphql_detect.py`;
- `graphql_resolvers` — always present: resolver files under `app/` found by content, each `{file, rule}` with `rule` one of `webonyx_signature` (references `GraphQL\Type\Definition\ResolveInfo` and takes a `ResolveInfo` parameter or declares a `'resolve' =>` key — catches resolvers on a project's own base class), `api_platform_resolver`, `overblog_resolver`, `convention_dir` (any file in the detected library's `resolvers_dir`, e.g. Lighthouse resolvers without `ResolveInfo`). `ok` with items; `partial` when capped, when files reference GraphQL resolver symbols but none matched a rule, or when a library is present without resolvers; `none` otherwise. The sanity probe counts every `app/` file referencing a resolver symbol, so a missed one becomes a coverage gap for the WGAP wave.

See `bin/recon/recipes/laravel.py::RECON_BAGS_SCHEMA` for the exact shape.

## Known detection limitations

- **Laravel 11+** moved middleware from `app/Http/Kernel.php` into `bootstrap/app.php` (closure-based). Recipe MVP does not parse bootstrap style — `middleware_groups` will be `status: none`. Worker must read `bootstrap/app.php` directly.
- **Lumen** is not supported — different structure; detect will not fire.
- **Service-locator container bindings** (`$this->app->bind(...)`, deferred providers) are parsed only partially (provider class name, not its register/boot body).

## What "framework: none/unknown" means

`none` — generic PHP project without a framework. `stacks/laravel/*.md` are not loaded. Worker operates only with core checklists.

`unknown` — detect did not fire (possibly non-standard installation). `stack.framework` does not name this stack, so `stacks/laravel/*.md` are not loaded either. (`recon_confidence` in the frontmatter is shown to the user only; nothing reads it.)
