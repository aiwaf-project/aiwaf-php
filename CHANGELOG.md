# Changelog

## 1.2.1 — Apache 2.0

**License change:** this release is licensed under the Apache License, Version 2.0 (see
`LICENSE` and `NOTICE`), instead of the Elastic License 2.0. Apache 2.0 allows commercial use,
including hosted services; it adds an express patent grant, requires keeping the license and
notices, and grants no rights to the AIWAF name. 1.2.0 keeps the Elastic License 2.0 it was
published under, and copies distributed under MIT keep their MIT terms. The code is the same
as 1.2.0; only the license files and metadata changed.

## 1.2.0 — first tagged release

**License change:** this release is licensed under the Elastic License 2.0 (see `LICENSE` and
`NOTICE`), no longer MIT. Copies already distributed under MIT keep their MIT terms. The Elastic
License does not allow providing AIWAF's functionality to third parties as a hosted or managed
service. 1.2.1 moves to the Apache License 2.0.

Requires PHP 8.3 or later (was documented as 7.4): only PHP branches that still get security
fixes are supported. PHP 8.0 and 8.1 no longer get them, and 8.2 stops on 31 December 2026.
Runtime dependency: `nikic/php-parser`. The Laravel integration is tested against Laravel 13
(`laravel/framework` in the development dependencies, replacing the separate `illuminate/*` 11
packages, which no longer get security fixes), including tests that boot a real application.

### Protection

- **Request inspection:** SQL injection (paths, query values, selected headers, form fields, and
  bounded JSON/XML bodies, including gzip and deflate) and remote code execution payloads (JNDI,
  serialized objects, template escapes, command probes, webshells, prototype-pollution keys),
  matching the Python and Rust engine on the shared test cases.
- **Route manifests:** `.aiwaf/paths.json` routes add method validation, input schema checks
  (`AIWAF_ROUTE_SCHEMA_MODE`) and injection-risk checks per route.
- **Laravel routes:** `php artisan aiwaf:init` takes the route list from Laravel's router, so the
  manifest has exactly the paths Laravel serves. `vendor/bin/aiwaf init` reads the route files
  instead: only the files `bootstrap/app.php` or a `RouteServiceProvider` loads, with their API
  prefix, `Route::prefix()` and `Route::group()` prefixes, and resource routes, nested ones
  included. A file it can't parse falls back to a plain scan, with a warning.
  `withRouting(using: ...)` can't be read without running the app, so the CLI warns and points
  to `php artisan aiwaf:init`.
- **One schema per handler:** when actions share a path (`GET /orders` and `POST /orders`, or
  the same path on two domains), the manifest keeps each action's input schema under the
  route's `handlers`, with its host and methods. Each request is checked against the action
  that serves it: in Laravel the one the router matched, elsewhere the one its method and host
  select. When that can't be decided, the request is logged as ambiguous and no schema is
  applied, rather than another action's. `RouteRisks::review()` and `reviewFound()` take no
  request method, so they can't pick a handler and return `ambiguous` on such paths: use
  `reviewFoundMethod()`. `RouteSchemaPolicy::inspect()` is deprecated for the same reason.
- **`aiwaf:init --check`:** `php artisan aiwaf:init --check` builds the route policy in memory
  and compares it with the deployed file, writing nothing. It exits with status 1 if the file
  is missing, invalid or out of date, listing each route missing from it, changed (naming what
  changed, such as `inputs +coupon`) or no longer generated, so a controller that starts reading
  a new field on an unchanged route fails CI. It compares the policy, not the build time, hashes
  or formatting, and lists the actions whose inputs `init` couldn't fully infer (closures,
  actions in `vendor/` or outside the analyzed path, `$request->all()`) as not verified.
  `init` and `--check` default to the manifest the runtime loads (`AIWAF_PATH_MANIFEST` or
  `aiwaf.manifest_path`) rather than always `.aiwaf/paths.json`, so CI checks the file the app
  uses; `--output` still names another file, and an empty `--output` is an error. In Laravel,
  relative manifest and input-source paths are relative to the app's base path, at runtime as
  in Artisan, so HTTP requests running from `public/` can't load another copy than CI checked;
  elsewhere a relative path is found in the project root, then the current folder, and a new
  file goes in the project root (`vendor/bin/aiwaf init` and `audit --manifest` too, which read
  and write that one file). A path `init` can't write gives an error rather than a stack trace. The Laravel config gains
  `manifest_path` and `input_sources.openapi_path`, `recorded_path`, `declared_path` and
  `record` (from `AIWAF_PATH_MANIFEST`, `AIWAF_OPENAPI_PATH`, `AIWAF_RECORDED_INPUTS_PATH`,
  `AIWAF_DECLARED_INPUTS_PATH` and `AIWAF_RECORD_INPUTS`), so they survive `config:cache`; the
  live recorder reads its settings from the runtime config (new `InputRecorder::fromConfig()`),
  so with a cached config it still records to the file `init` reads. `init` (Laravel and
  `vendor/bin/aiwaf`), `--check` and `audit --manifest` now fail, leaving the policy as it is,
  when one of those sources is set but missing, unreadable or not the expected JSON, instead of
  building schemas without it. The recorded file is also where the recorder writes, so its
  absence (nothing recorded yet) and lines that aren't JSON (a cut-off write) are warnings; a
  file with no record in it (JSON with a `path` or `route`) is an error, as is a declared-inputs
  file with a route that isn't an object of the fields AIWAF merges (`inputs`,
  `inputs_by_method`, `inputs_types_by_location`, `inputs_nested`, `inputs_complete`), has a
  field of the wrong type, or names a path the app doesn't have; every route is checked and
  named. The README documents the format. New `InputSources::load()` returns the sources, errors and
  warnings. Relative source paths, and the recorder's own path, are relative to the project
  root, falling back to the current folder when only it has the file, and outside Laravel a
  relative manifest path is looked up in the project root before the current folder, so a stray
  copy under `public/` no longer wins. In Laravel, relative storage paths (`storage.data_dir`,
  `storage.db_path` and a set `storage.file_path`) are relative to the base path too, so HTTP
  requests no longer keep their own `aiwaf_data/` under `public/`: move any data from
  `public/aiwaf_data` to the app root. A set source that isn't valid is no longer recorded in the manifest's `input_sources`,
  so a policy built with one reports different input sources on `--check`: rebuild it. The manifest records which external input sources (OpenAPI,
  recorded, declared) shaped it, and `--check` names a difference in them as a likely cause. The audit report gains `analyzed`,
  every function and method it read. `aiwaf:init` itself now validates the policy before
  writing it and leaves the existing file alone when it finds no routes or the result has
  routes, risks or handlers of the wrong shape (a first run with no routes still writes); `PathManifest::writeManifest()` throws instead of writing an empty file when the
  manifest can't be encoded. New `PathManifest::validateManifest()`, `comparePolicies()` and
  `inferenceGaps()`.
- **Stale manifest check:** `php artisan aiwaf:diagnose` compares `.aiwaf/paths.json` with the
  routes Laravel serves and fails (exit status 1) when a route is missing, changed (methods,
  domain, controller action, parameter names) or removed, listing each and telling you to rerun
  `php artisan aiwaf:init`; `--json` adds `route_manifest` and `ok` (false whenever the command
  fails; `valid` still covers the configuration only), and the telemetry manifest entry gains
  `readable`, with `exists` now true for a file that is there but can't be read. It no longer prints
  `Configuration valid.` alone over an out-of-date manifest. A manifest that can't be read (not
  valid JSON, or over 2 MB) also fails it; a missing manifest is a warning, or a failure with
  `--require-manifest` (for CI on apps that deploy one). Only route registrations are compared:
  rerun `aiwaf:init` when a controller reads other fields. At runtime nothing is
  blocked for it: a route now served by another action or a closure is checked without the old
  action's schema and risk rules, and logged as `Route manifest out of date`. Symfony invokable
  controllers (named by their class alone) match their `::__invoke` manifest entries.
- **The route the framework matched:** Laravel's middleware and Symfony's subscriber pass the
  matched route's template, routed method, action and raw parameters (Laravel also its domain),
  and AIWAF uses that route's schema, risks and generated rate limit instead of choosing a
  template from the path. Overlapping templates told apart by parameter constraints or
  requirements, optional parameters (`{year?}`, `{page?1}`, also matched without a framework)
  and parameters spanning segments are handled. When the manifest names a route's parameters
  differently (a resource's `->parameters()`, an older `init`), the one template of the same
  shape is used and `Route manifest out of date` is logged. A POST with `_method=PUT` is
  validated and checked as PUT; body size, headers and form timing still see the request as
  sent. `_method` is allowed in strict mode only on requests a framework routed. Symfony keeps
  the route-name map in the router's cache directory (`aiwaf_route_templates.php`) outside
  debug.
- **Generated rate limits on templated routes:** limits `init` writes for a route such as
  `/orders/{id}` now apply to its requests; they were compared with the path as a prefix and
  never matched. They still only tighten the global limit by default.
- **Controller identity:** a route's action is recorded with its fully qualified class
  (`App\Http\Controllers\Shop\OrderController::store`), resolving `use` imports and aliases,
  by `init`, Artisan and the Laravel middleware alike. Aliased controllers now get their schemas,
  and two controllers with the same short name no longer share one. Manifests written by earlier
  versions keep working, but regenerate them to get these.
- **Input reads in any position:** reads nested in call arguments, array values, `match`, closures,
  `switch` and `echo` are found, and so are sinks nested at any depth. `$request->email`,
  `$request['age']`, `json('key')`, `collect('key')`, `only([...])` and `has()`/`filled()` record
  their keys; `all()`, `except()`, argument-less `json()`/`collect()` and computed keys mark the
  schema incomplete. Assignments such as `$_POST['x'] = 1` are not reads. A cast such as
  `(int) $request->input('n')` doesn't type the input; `integer()`, `float()` and `boolean()` do.
  Actions relative to a route namespace (`'Admin\OrderController@store'`) match their class.
- **Rate limiting:** sliding windows in memory, SQLite, Redis and APCu, with a soft limit (429)
  and a flood threshold (403 and a block). Keys are IP and path by default
  (`AIWAF_RATE_KEY_MODE=ip` for IP only). The per-route limits `init` suggests in the manifest
  only tighten the global limit (`AIWAF_RATE_MANIFEST_LIMITS=tighten`); `replace` and `off` are
  the other choices. A route's `#[AiwafRateLimit]` and your own `path_rules` still come first,
  even when a generated rule names a longer path. A per-route limit with its own window and no
  `FLOOD` gets the flood threshold scaled to that window, above the route's limit.
- **Request body size limit** (413), probe-path blocking, form timing (409 for an expired page),
  UUID tamper scoring after responses, geo allow and block lists, and IP reputation with
  progressive block durations.
- **Profiles:** `balanced`, `strict` and `monitor` (`AIWAF_PROFILE`). Monitor logs what it would
  block and never denies a request, including when a backend such as Redis or APCu is down.
- **Trusted proxies:** `X-Forwarded-For` and `X-Real-IP` count only from trusted peers
  (`AIWAF_TRUSTED_PROXIES`, with `default` and `cloudflare` presets). `AIWAF_PROXY_HEADER`
  (`x-forwarded-for`, `x-real-ip` or `auto`) names the header your proxy sets, so a client can't
  supply the other one.
- **WebSocket guard** with Ratchet and Swoole adapters.

### Frameworks

- **Laravel:** `AiwafMiddleware` (alias `aiwaf`), a publishable `config/aiwaf.php` that AIWAF
  reads, and `aiwaf:audit`, `aiwaf:diagnose`, `aiwaf:train` and `aiwaf:init` commands.
- **Symfony:** `AiwafBundle` and `AiwafSubscriber`, which runs after routing and the firewall, so
  route attributes and the signed-in user are known.
- **Route attributes:** `#[AiwafExempt]`, `#[AiwafRateLimit]`, `#[AiwafOnly]` and
  `#[AiwafExcept]` (and docblock equivalents) apply to every protection. A route's own rate limit
  wins over a broader path rule.

### Tools

- `bin/aiwaf`: `init`, `audit` (text, JSON, SARIF; baselines), `diagnose`, `list`, `geo-block`,
  `reset`, `train`, `whois`, `block` and `unblock`. `diagnose` warns about settings that are valid
  but probably wrong, such as the per-process `memory` rate limit backend.

### Upgrading from dev-main

- **Runtime state moved out of the package.** Installed with Composer, the blocklist, learned
  keywords, trained model, feature log, rate limit database and honeypot timing now live in
  `<project>/aiwaf_data` (or `AIWAF_RESOURCE_DIR`), not `vendor/aayushgauba/aiwaf/resources`.
  Copy the old files across if you want to keep them, and run `php
  vendor/aayushgauba/aiwaf/setup.php` to create the folder.
- The package no longer ships a sample blocklist or lock files.
