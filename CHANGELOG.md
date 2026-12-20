# Changelog

## 1.5.0 — 2026-12-20

WordPress support needed by the AIWAF WordPress plugin.

- **WordPress entry points are known paths:** when `ABSPATH` is defined, a request for a file
  WordPress serves (`wp-login.php`, `wp-cron.php`, `xmlrpc.php`, `wp-comments-post.php`, anything
  under `wp-admin`, `wp-includes`, the plugin and theme folders, and `index.php/…` permalinks) counts
  as a known path when that file exists. Before, every `.php` request without a route manifest was
  refused as a probe, including sign-in, the dashboard, admin-ajax and WP-Cron. Backups, logs, dot
  files and anything under uploads still count as unknown. Sites under a sub-path and subdirectory
  network sites are matched after their URL path (`site_url()`, `network_site_url()`), and plugin and
  theme files are found through `content_url()` and `WP_CONTENT_DIR` when the content folder moved.
  A custom path resolver still wins.
- **SQL examples in posts:** for a REST save of a post or page by a signed-in user with a valid
  `X-WP-Nonce` and permission to edit it (the route is read from `?rest_route=` too, and under the
  REST prefix `rest_url()` gives), text inside plain `<code>` tags in the JSON `content`
  field is not checked for SQL. Other fields, other markup and the command-injection checks are
  unchanged.
- **`admin` is no longer a built-in learned keyword.** It refused any unknown path containing it,
  such as `/author/admin/`. The Python package treats it as a legitimate word.
- **Keyword checks during a request** no longer treat a long path as a 404 probe, because the
  response status isn't known yet.
- **SQL monitor mode reports:** with `ip_keyword_block.sql_injection_mode` set to `monitor`, a
  match is passed to `AIWAF::onRefusal()` listeners as a monitor event. Refusal events also carry
  `anomaly_score` when the anomaly model scored the request.
- **New:** `AIWAF::recordResponseOnce($status)`, which records the response unless it was already
  recorded; the WordPress adapter uses it at shutdown.
- **New:** `AiwafWordPressAdapter::knownPath()` and `AiwafWordPressAdapter::canEditCode()`.
- **Quieter logs:** `AIWAF_ERROR_LOG=0` silences the library's `[AIWAF]` messages. Refusal
  listeners still run.
- **Training under WordPress** no longer forks worker processes, so a WP-Cron or admin request
  isn't split into child processes.
- **Trusted proxies from code:** `Config::useSettings()` now takes `security.trusted_proxies` (a
  list, or a comma-separated string, of ranges, `default` and `cloudflare`) and
  `security.proxy_header`, the names the Java package uses. Before, these came only from the
  `AIWAF_TRUSTED_PROXIES` and `AIWAF_PROXY_HEADER` environment variables. Given in code, they win
  over the variables. `Config::givenSetting($path)` returns one value given with `useSettings()`.
- **Examples:** the WordPress bootstrap now registers the adapter instead of its own path list,
  and the README shows an nginx rule that denies the fallback data folder under uploads. The HTTP
  parity sandbox sends the Laravel and Symfony refusal responses.

## 1.4.0 — 2026-12-20

- **Storage the application supplies:** implement `AIWAF\Core\StorageDriver` and register it with
  `StorageBackend::useDriver()` to keep the blocklist, learned keywords, exempt addresses and
  blocked countries in a connection the application already has, such as WordPress's `$wpdb`.
  The driver only stores and returns values; AIWAF still decides when blocks expire and how repeat
  offences lengthen them.
- **Refusal listeners:** `AIWAF::onRefusal()` reports each request AIWAF refuses, or would refuse
  in monitor mode, with its address, status, reason, rule, path and method, and whether the address
  was added to the blocklist. A listener that fails is logged and can't stop the refusal.

## 1.3.0 — 2026-12-20

**Retrain after upgrading.** The feature log now records each client's real burst count (see
"Anomaly detection" below). A model trained on logs written before this release learned burst
counts of 1, so retrain once enough new log lines have built up (`AIWAF_MIN_AI_LOGS`, 10,000 by
default). Older model files still load and score until then.

### Anomaly detection & model parity

- **Portable model format and Rust RNG parity:** `IsolationForestAlgorithm` and
  `IsolationForest` now use `RustStdRng` (matching `aiwaf-rust`'s rules and random stream), read
  and write Python's portable `model_type`/`model_state` JSON files, and are checked against the
  shared `tests/fixtures/model_parity_cases.json` fixture (`13f527d`).
- **Database model storage:** added `AIWAF_MODEL_STORAGE=db` support via `ModelStorage.php`
  alongside file storage (`13f527d`).

### Training

- **Replay protection receipts:** added `TrainingEvidence.php` with SHA-256 receipts in
  `training_evidence.json`, matching Rust's tuple format, surviving log rotation and failing
  closed on corrupt state (`0b726bd`).

### Manifest, audit & Symfony

- **Audit and schema parity:** added `aiwaf: ignore` / `aiwaf: ignore[...]` suppression comments,
  `nosql` and `template` sinks, `methods_inferred` tracking on guessed route methods, the
  `#[AiwafInputs]` attribute, Symfony `#[MapRequestPayload]`, `#[MapQueryString]`,
  `#[MapQueryParameter]`, validator constraints and Form type inference, and Symfony's
  `AiwafInitCommand` (`b15024d`).

### Configuration & runtime hardening

- **Settings from code:** `Config::useSettings(array)` sets AIWAF from a nested array shaped like
  the config file, for hosts that keep settings elsewhere than in environment variables (a
  WordPress plugin's options, say). It wins over the environment, `AIWAF_CONFIG_FILE` and
  Laravel's config, and the `strict` and `monitor` profiles don't change a value given there.
- **Redis URL and failure mode:** added `RedisConnection` with `AIWAF_REDIS_URL` (`rediss://`
  TLS support) and `AIWAF_RATE_CACHE_FAILURE_MODE` (`open`/`closed`) (`73c4235`).
- **Regex engine failure handling:** added `RegexGuard` and `RegexFailure` so HTTP checks fail
  closed with 503 (or log and allow in `monitor` mode) (`73c4235`).
- **WebSocket, header, keyword and probe regex guards:** `WebSocketGuard::checkMessage()` and
  `WebSocketGuard::checkHandshake()` now catch `RegexFailure` (closing with 1011 in `balanced`
  and `strict`, logging and allowing in `monitor`), and `HeaderValidation`, `KeywordPolicy` and
  `ProbePathPolicy` now route pattern checks through `RegexGuard`.
- **Python setting alias parity:** added remaining Python setting aliases in `RuntimeConfig`
  (`AIWAF_RATE_MAX`, `AIWAF_RATE_WINDOW`, `AIWAF_RATE_CACHE_BACKEND`,
  `AIWAF_RATE_CACHE_KEY_PREFIX`, `AIWAF_RATE_SOFT_BLOCK_BLACKLIST`, `AIWAF_EXEMPT_PATHS`,
  `AIWAF_REQUIRED_HEADERS`, `AIWAF_MAX_HEADER_COUNT`, `AIWAF_MAX_ACCEPT_LENGTH`,
  `AIWAF_MAX_PAGE_TIME`, `AIWAF_HONEYPOT_SKIP_AUTHENTICATED`, `AIWAF_GEOIP_DB_PATH`,
  `AIWAF_ENABLE_KEYWORD_LEARNING`, `AIWAF_MALICIOUS_KEYWORDS`, `AIWAF_WINDOW_SECONDS`,
  `AIWAF_UUID_SCORE_MALFORMED_WEIGHT`, `AIWAF_UUID_SCORE_NOT_FOUND_WEIGHT`,
  `AIWAF_UUID_SCORE_SUCCESS_DECAY`, `AIWAF_MIDDLEWARE_LOGGING`, `AIWAF_LOG_DIR`,
  `AIWAF_LOG_FORMAT`, `AIWAF_CAPTURE_EXTENDED_REQUEST_INFO`,
  `AIWAF_EXTENDED_REQUEST_INFO_REDACT_HEADERS`, `AIWAF_CSV_DATA_DIR`, `AIWAF_STORAGE_MODE`,
  `AIWAF_INPUTS_FILE`) with `diagnose` conflict warnings, wired the new runtime options in
  `AIWAF.php` and `Config.php`, normalized HTTP header names in `HeaderValidation`, and added
  `tests/fixtures/settings_aliases.json`.

### Fixes

- **JSON bodies under other content types:** a POST, PUT, PATCH or DELETE body that starts like
  JSON or XML is now inspected whatever its `Content-Type` (or none), since many apps decode it
  regardless. Other bodies, such as images, are still left alone.
- **Laravel Octane and Symfony worker runtimes:** the Laravel middleware and Symfony subscriber now
  check the framework's request object rather than PHP's globals, which long-running workers don't
  fill per request, and a block becomes a JSON response rather than `exit()`, which ended the
  worker.
- **File and CSV storage under concurrent requests:** each read-modify-write of the blocklist,
  keywords, allowlist and country lists holds a lock throughout, so a change made at the same time
  by another worker is no longer lost; CSV files are emptied only once the lock is held, so readers
  never see them empty; a write that fails (a full disk) leaves the old file in place.
- **`db` storage on MySQL:** tables use `VARCHAR` keys and the upserts use each database's own
  syntax, so `AIWAF_STORAGE_DB_DSN` can point at MySQL/MariaDB as well as SQLite.
- **Form timing:** timed per client and page (from the page the form was on, by `Referer`), so a
  request in between no longer restarts the clock; only HTML form posts are timed, so JSON API
  calls made just after loading a page are no longer refused.
- **Bots:** link previews (Facebook, X, LinkedIn, WhatsApp, Telegram) and uptime monitors are
  trusted on their user agent again. Google, Bing, Apple, Yandex and Baidu crawlers are let through
  only when DNS confirms their address (`AIWAF_VERIFY_CRAWLERS`, on by default); one that only claims
  to be a crawler is refused. `AIWAF_TRUST_LEGITIMATE_BOTS` skips the DNS check. A request refused
  for its user agent alone is no longer added to the blocklist.
- **Access log:** in the `combined` format, spaces, quotes and control characters in the method and
  path are percent-encoded so a request can't forge the fields after them; in `csv`, values that a
  spreadsheet would run as a formula start with an apostrophe.

### Phase 5: Reach & verification

- **PSR-15 middleware:** added `AIWAF\Frameworks\Psr15\AiwafMiddleware` (implements
  `Psr\Http\Server\MiddlewareInterface` when `psr/http-server-middleware` is installed) and
  `BlockResponses::setInterceptor()` so denials become PSR-7 JSON responses without calling
  `exit()`, including raw body inspection for JSON/XML/form payloads. It reads only as much of
  the body as the size and inspection limits need, and leaves the body whole for the app: a
  seekable body is rewound, and a non-seekable one is handed on as the bytes read followed by the
  rest of the original stream, so a large streamed body is never held in memory. A body that
  can't be read synchronously (such as ReactPHP's streaming bodies) is passed on uninspected and
  logged once.
  Uploaded files are checked by name and first bytes, as under PHP-FPM, so a large upload isn't
  refused as an oversized body. A request without `REMOTE_ADDR` in its server params is logged
  and not treated as 127.0.0.1, which is exempt by default; its forwarding headers are ignored,
  and AIWAF treats the client as unknown, as it does any peer that isn't an IP address (a Unix
  socket path, for example): the content checks still run, but nothing is added to
  the blocklist and per-address limits are skipped, so one client can't get every such request
  refused. The request's globals are restored, and temporary upload copies removed, even when a
  route or auth resolver throws.
- **Scheduled retraining:** added opt-in `aiwaf:train` scheduling to Laravel's
  `AiwafServiceProvider` (`aiwaf.training.schedule_enabled` / `AIWAF_TRAIN_SCHEDULE_ENABLED`,
  `aiwaf.training.schedule_cron` / `AIWAF_TRAIN_SCHEDULE_CRON`) and Symfony Scheduler support
  (`TrainMessage`, `TrainMessageHandler` with `#[AsMessageHandler]`, and `TrainScheduleProvider`,
  the `aiwaf` schedule via `#[AsSchedule]`).
- **Shared fixture & RCE sync check:** added `tests/fixtures/manifest.json` (pinned to monorepo
  commit `b8ac116`), `tools/check_fixtures.php` (also checks `RcePolicy.php` rule IDs against
  `rce.rs` with `--monorepo=...`), and a CI step in `.github/workflows/ci.yml`.
- **SQL benchmark & fuzz targets:** ported `scripts/sql_benchmark.py` to
  `tools/sql_benchmark.php` (with Python PyYAML fallback when `ext-yaml` is absent; passes every
  floor: libinjection 84,830/85,791 = 98.9%, 1/421 FP; CRS 942 PL1 71%, 0 FP; PL2 42%, 2 FP),
  ported `scripts/audit_benchmark.py` to `tools/audit_benchmark.php`, added
  `nikic/php-fuzzer` targets under `fuzz/`, and added `.github/workflows/verification.yml`.
- **Generated RCE rules:** extended the monorepo's `scripts/sync_rce_rules.py` with `--php-out`
  and generated `src/Core/RceRulesGenerated.php` from `aiwaf-rust`'s `rce.rs`, removing the
  hand-copied rules, JNDI patterns, and entity table from `RcePolicy.php`. `tools/check_fixtures.php --monorepo=...`
  now runs `--check` on `RceRulesGenerated.php`.
- **Malformed UTF-8 SQL fix:** `SqlTokenizer::isAlpha()` now returns `false` for invalid single
  high bytes (`>= 0x80`) instead of throwing `RegexFailure` (found by running `sql_benchmark.php`).
- **Additional config & parity fixes:** Laravel's `config/aiwaf.php` now respects
  `AIWAF_EXEMPT_PATHS`; `AIWAF_REQUIRED_HEADERS` supports JSON per-method maps; Flask's
  `AIWAF_EXTENDED_REQUEST_INFO_HEADERS` and `AIWAF_EXTENDED_REQUEST_INFO_MAX_BYTES` are mapped and
  enforced in `AIWAF::extendedRequestInfo()`; `UuidTamper::isValidUuid()`,
  `AIWAF::extractUuidCandidate()`, and `PathManifest::routeMethods()` route through `RegexGuard`;
  and `tests/TestCrossRuntimeParity.php` verifies Python-written `training_evidence.json` replay,
  portable `model_state` scoring, and round-trip serialization.
- **Final 6 Python settings & monorepo drift CI:** added `AIWAF_HEADER_VALIDATION`,
  `AIWAF_METHOD_POLICY_ENABLED`, `AIWAF_DISABLE_MIDDLEWARES`, `AIWAF_CONFIG_FILE`,
  `AIWAF_FORCE_AI`, and `AIWAF_ALLOW_CUSTOM_MODEL_PATH`, and added the `monorepo-drift` job to
  `.github/workflows/verification.yml` to run `tools/check_fixtures.php --monorepo=.monorepo`
  weekly and on fixture/RCE changes. Method validation is turned off only by
  `AIWAF_METHOD_POLICY_ENABLED=false`, by naming `method_validation` in
  `AIWAF_DISABLE_MIDDLEWARES`, or by `#[AiwafExcept('method_validation')]`; an `AIWAF_MIDDLEWARES`
  or `#[AiwafOnly]` list that doesn't name it leaves it on, as before.

### Anomaly detection

- **New isolation forest:** training and scoring follow the rules of the Rust engine the other
  AIWAF packages use, including its sample size, tree depth and score offset. Training rejects
  empty, ragged or non-numeric rows, and a saved model is checked before it is used. A model that
  can't be loaded, or that doesn't fit the request's features, skips the anomaly check (logged
  once per process) instead of failing the request.
- **Models are decoded once, not on every request:** a loaded model is kept in the process, in an
  opcache-compiled copy, and in APCu when it's available. `AIWAF_MODEL_CACHE` chooses: `auto`
  (the default), `apcu` or `off`. Compiled copies go in a folder only this user can read, under
  the system temp folder; a copy is replaced when the model file changes, and copies of deleted
  models are removed.
- **Anomalies are decided by the model's learned cutoff,** as in the Python, Node.js and Java
  packages: training sets it so that `AIWAF_AI_CONTAMINATION` (0.05 by default) of the training
  traffic falls past it. Before, a fixed score of 0.65 decided, which ordinary traffic almost never
  reaches: on 400 rows of plain random data, no row scored 0.65, while the learned cutoff flags
  the 5% that stand out. A request flagged this way is still blocked only if its recent behavior
  looks like an attack, as before. Setting `AIWAF_AI_ANOMALY_THRESHOLD` (or
  `Config::$aiAnomalyThreshold`) keeps a fixed threshold. That setting had no effect on requests
  before, because the code default overrode it; it now applies. Models trained before 1.3.0 have
  no learned cutoff and keep using 0.65.
- **Training judges only new log lines and never blocks exempt IPs,** as in the Python package. A
  run remembers how far through the log it judged, in a file beside the model so it lasts across
  reboots, and the next run only blocks for lines after that, so an IP an admin unblocks isn't
  blocked again for the same traffic. Training used to judge the whole log every run, and it could
  blocklist IPs in `AIWAF_EXEMPT_IPS`.
- **`AIWAF_ENABLE_IP_BLOCKING=false` adds no IPs to the blocklist,** at request time or in
  training, as in the Python package. Matching requests are still refused.
- **Training follows the Python package's settings and defaults:** `AIWAF_AI_N_ESTIMATORS`
  (100), `AIWAF_AI_MAX_SAMPLES` (`auto`: up to 256 rows per tree), `AIWAF_AI_CONTAMINATION`
  (0.05), `AIWAF_AI_MAX_FEATURES` (1.0), `AIWAF_AI_BOOTSTRAP` (false) and `AIWAF_AI_RANDOM_STATE`
  (42). Training used 200 trees of 32 rows, with no way to change them. An invalid value is logged
  and its default used.
- **Feature log burst counts are correct:** the request logger counted each request as a burst of
  one, because it didn't read the stored request history that request-time scoring reads. Training
  data now matches what requests are scored with.
- **Legacy models are scored with the full Euler constant** (0.5772156649015329, not 0.5772), as
  in the other packages. A one-row legacy model scores 0.5 instead of failing.

### Request history

- **One file per client, in a private folder:** recent requests were kept in one shared JSON file
  in the system temp folder, rewritten on every request, so the cost grew with the number of
  clients (about 4 ms a request at 1,000 clients) and concurrent requests could lose each other's
  entries. Each client now has its own locked file, in a folder only this user can read
  (`AIWAF_REQUEST_HISTORY_FILE` still sets the location). A request costs about 0.08 ms with
  50 or 50,000 clients, and concurrent requests keep every entry. Idle clients' files are removed
  at most once per window, and the old shared file is deleted if this user owns it. Its
  history isn't carried over, so the first window after upgrading starts empty.
- **A failed write keeps the previous entries:** on a full disk, a client's history is put back as
  it was instead of being left empty.
- **The 10,000-line check is remembered:** the request-time check that the access log has enough
  lines for the anomaly model now remembers a passed count while the log isn't rotated or
  truncated, instead of reading the log on every request. A request costs about 0.7 ms, from
  2.3 ms.

### Keyword checks

- **`AIWAF_ALLOWED_PATH_KEYWORDS` and `AIWAF_EXEMPT_KEYWORDS`** (comma-separated), as in the
  Python and Node.js packages. Allowed words, and the words in your own routes (from the route
  manifest and known paths), are never learned as attack keywords and aren't treated as
  suspicious in unknown paths: `/hackathon-2026` was blocked because "hackathon" contains
  "hack", and now passes when the app has a `/hackathon` route. Exempt words are never learned or
  blocked anywhere.

- **Training skips the app's own words too:** keyword learning in training never learns allowed
  or exempt words, or words from your routes, and it removes allowed and exempt words that earlier
  runs learned. `AIWAF_DYNAMIC_TOP_N` sets how many keywords one run learns (10, as before).

- **Laravel's `config/aiwaf.php` has an `ip_keyword_block` section** (`enabled`,
  `keyword_learning_enabled`, `allowed_path_keywords`, `exempt_keywords`, `dynamic_top_n`), read
  from the same environment variables, so they still apply after `php artisan config:cache`. Lists
  inside a section of the Laravel config now replace AIWAF's list instead of merging with it item
  by item, and a section with nothing set keeps AIWAF's defaults. Apps that published the config
  before 1.3.0 get the new section from the package unless their copy has its own
  `ip_keyword_block`.

### Settings in Laravel and Symfony

- **Symfony apps read AIWAF settings from `.env`.** Symfony's Dotenv puts `.env` values in `$_ENV`
  and `$_SERVER` but, since Symfony 5, not in the process environment, so `AIWAF_*` values set only
  in `.env` were ignored. AIWAF now reads `$_ENV` and `$_SERVER` after `getenv()`, except for a
  variable the process started with and that was cleared since with `putenv()`.

- **AIWAF's files no longer land in `public/`.** Relative values of `AIWAF_RESOURCE_DIR` (blocklist,
  model), `AIWAF_DATA_DIR`, `AIWAF_FEATURE_LOG`, `AIWAF_ACCESS_LOG`, `AIWAF_REQUEST_HISTORY_FILE`,
  `AIWAF_MODEL_PATH` and `AIWAF_LOGGING_MIDDLEWARE_DIR` (default `aiwaf_logs`) were relative to the
  working folder, which under PHP-FPM is usually `public/`: the files could be downloaded, and web
  requests used other copies than Artisan commands. They are now relative to the app's root (the
  Laravel base path, else the folder holding `vendor/`), in every framework, and so are
  `AIWAF_STORAGE_FILE_PATH`, `AIWAF_STORAGE_DB_PATH` and `AIWAF_RATE_LIMIT_DB_PATH`. With default
  settings, Symfony and plain PHP apps under PHP-FPM wrote the access log to `public/aiwaf_logs`.
  Delete any AIWAF files under `public/`, such as `public/aiwaf_logs`.
- **WordPress plugins that bundle AIWAF keep its files out of the plugin folder.** The app root
  was the plugin folder, which the web server serves and every update replaces, so the default
  `aiwaf_data/` (blocklist, model, logs) could be downloaded and was lost on updates. AIWAF now
  uses `wp-content/uploads/aiwaf-<random>/`, one per plugin or theme (marked by its path inside
  the site, so it is found again after the site moves), with Apache and IIS deny
  files and an `index.php` in `uploads/`; on nginx add a deny rule (see the README). `aiwaf init`
  writes the route policy there too, without loading WordPress. Move existing files there, or set
  `AIWAF_RESOURCE_DIR` and `AIWAF_DATA_DIR` to absolute paths outside the web root.
- **Hosts that disable `getenv()` keep working.** AIWAF now reads settings from `$_ENV` and
  `$_SERVER` there, and loading it no longer calls `getenv()` when it is disabled.
- **An empty number, switch or JSON setting counts as unset.** `AIWAF_RATE_MAX_REQUESTS=` used to
  mean a limit of 0; it now keeps the default. An empty list, such as `AIWAF_HEADER_EXEMPT_PATHS=`,
  still clears the list.
- **Settings work after `php artisan config:cache`.** Laravel stops loading `.env` then, so AIWAF
  settings that aren't in `config/aiwaf.php` were ignored, and the strict profile halved rate
  limits you had set. The config now keeps every `AIWAF_*` variable and `DO_NOT_TRACK`, and
  every place AIWAF reads one uses those where the environment has none: training's
  `AIWAF_ACCESS_LOG`, the resource and data folders, trusted proxies, telemetry opt-outs and the rest. A published copy of the config gets this from the package, unless
  the copy has its own `env` entry.
- **String values from the Laravel config are read like their variables.** Laravel's `env()`
  turns only `true` and `false` into booleans, so `AIWAF_RATE_LIMITING_ENABLED=off` (or `no`, `0`)
  left rate limiting on, and numbers stayed strings, which `aiwaf:diagnose` reported as invalid.

### Blocklist

- **Optional request details with each block:** with `AIWAF_BLOCKLIST_STORE_EXTENDED_INFO=true`,
  a block also saves the request's headers, query string and host, as the Python package does.
  Headers and query values whose names look like credentials (`Authorization`, `Cookie`, or names
  containing `token`, `key`, `secret`, `password`, `session`, `jwt`, ...) are always saved as
  `[redacted]`; `AIWAF_BLOCKLIST_REDACT_HEADERS` adds more. At most 50 headers are kept
  (`AIWAF_BLOCKLIST_MAX_HEADERS`), and values are cut at 512 characters
  (`AIWAF_BLOCKLIST_MAX_HEADER_VALUE_LENGTH`). Off by default.

### Route manifests (`init`)

- **Uploads are inputs:** `$_FILES['field']` reads are recorded as body inputs. Reading
  `tmp_name`, `size` or `error`, which PHP sets itself, records the field without treating it as
  client text.
- **Laravel singleton resources:** `Route::singleton()` and `Route::apiSingleton()` routes,
  including nested ones, `creatable()`, `destroyable()`, `only` and `except`, are read from route
  files.

### Telemetry

- **`DO_NOT_TRACK=1` or `AIWAF_TELEMETRY=off` turns telemetry off,** even when consent was saved,
  as in the other packages. `AIWAF_TELEMETRY=on` turns it on.
- **Every block is counted under its rule:** a request from an already-blocklisted IP counts as
  `blocklist`, learned-keyword blocks as `ip_keyword_block`, and oversized bodies and schema
  blocks as `request_shape`. These were dropped before.
- **Monitor mode counts what it would have blocked,** under the `monitor` mode.

### Testing

- CI runs with APCu and opcache enabled, so the model cache's APCu and compiled-copy paths are
  tested.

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
