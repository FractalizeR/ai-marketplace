# Symfony stack — detection

This file describes how `recipes/symfony` detects a Symfony project and activates checklists from `stacks/symfony/`. It is not a checklist itself — there are no vulnerability items.

## Symfony project signals (by `composer.json` and file structure)

`bin/recon/recipes/symfony.py::detect()` marks the project as Symfony if one of the conditions holds: `composer.json` contains `symfony/framework-bundle` (or `symfony/runtime` plus any `symfony/*-bundle`) in `require`/`require-dev`; `symfony.lock` (Symfony Flex marker) is present at the project root; both `bin/console` and `config/bundles.php` exist.

On a hit, the recon agent writes into `<review_root>/CONTEXT.md`:

```yaml
stack:
  framework: symfony
  framework_version: <major>.<minor>   # from composer.lock or composer show
  detector: composer.json+symfony.lock
```

`plan_waves.resolve_checklists(themes, ctx, plugin_root)` (where `ctx.stack == "symfony"`) then adds to each theme the file `stacks/symfony/{theme}.md`, if it exists.

## What lands in the `recon_bags.stack.symfony` bag

The recipe fills in (or marks `status: unknown` / `partial` with reason) the keys: `voters` (classes `extends Voter`/`extends VoterInterface` and their attributes); `forms` (classes `extends AbstractType` with `data_class`, `csrf_protection`, `allow_extra_fields`); `serializer_groups` (classes with `#[Groups]` attributes; JMS XML/YAML — known limitation of static parsing); `twig_overrides` (global `autoescape` settings and counter of `|raw` filter usages); `doctrine_listeners` (kernel/doctrine event subscribers); `firewalls` (security config — `config/packages/security.{yaml,php,xml}`, possibly split across files; read via `debug:config` when the project console boots: firewalls + access_control rules. Without a console the recipe does not parse the files — the section is `partial` with a `config_uninterpreted:` reason and the files in `source_files`); `messenger_transports` (framework config — `config/packages/messenger.{yaml,php,xml}` or `framework.{yaml,php,xml}`: transports + retry strategy); `authenticators` (list of `{class, file, line, firewalls, origin, package}`: project classes extending or implementing a Symfony authenticator base — `AuthenticatorInterface`, `InteractiveAuthenticatorInterface`, `AbstractAuthenticator`, `AbstractLoginFormAuthenticator`, `AbstractPreAuthenticatedAuthenticator`, `AccessTokenHandlerInterface`, matched by full FQN, abstract bases included — merged by class with each firewall's `custom_authenticators` and `access_token.token_handler` from `debug:config security`; `origin` is `class_scan`, `security_config` or `both`; a service id keeps `file: ""`; without a console tree the section is `partial` with the class scan only); `graphql_layer` (only when a GraphQL library is in `composer.json`; `source_files` = `composer.json` plus the schema files found by convention); `graphql_resolvers` (list of `{file, rule}`: resolver files found by content under `src/` and `app/`, `rule` ∈ `webonyx_signature`, `api_platform_resolver`, `overblog_resolver`, `convention_dir`; always emitted, `partial` when capped or when GraphQL symbols are referenced without a matching resolver).

Entry handlers the PHP extractor does not parse — vendor controllers from `debug:router`, configured authenticators, a non-default `framework.error_controller` (an `attack_surface` item of `kind: error_handler`) — get their `file` from the Composer autoload metadata under `vendor/composer/` (classmap, then package psr-4/psr-0, then the root `autoload`), and a vendor file also carries `package` (its composer name). A handler that is a service id, or a class absent from the autoload map, keeps `file: ""`; the latter is reported once as a `vendor_unresolved:` warning.

See `bin/recon/recipes/symfony.py::RECON_BAGS_SCHEMA` for the exact shape.

## What "framework: none/unknown" means

`none` — generic PHP project without a framework. `stacks/symfony/*.md` are not loaded. Worker operates only with core checklists.

`unknown` — detect did not fire (possibly non-standard installation). `stack.framework` does not name this stack, so `stacks/symfony/*.md` are not loaded either. (`recon_confidence` in the frontmatter is shown to the user only; nothing reads it.)
