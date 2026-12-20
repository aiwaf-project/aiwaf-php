# AIWAF PHP

Adaptive, trainable web-application firewall toolkit for PHP applications (`aayushgauba/aiwaf`). It combines deterministic request controls (header, method, body-size, SQL, RCE, keyword, honeypot, UUID tamper, GeoIP, and sliding-window rate limiting) with AST-driven route discovery, static injection auditing, strict per-route schema validation, reputation-based IP blocking, WebSocket guards, access logging, and optional Isolation Forest anomaly detection.

AIWAF is a defense-in-depth component. It does not replace secure application code, authentication and authorization, dependency patching, TLS, a reverse proxy, or a managed edge WAF.

## What AIWAF PHP Provides

- **IP blocklist, exemption, reputation, expiry, and progressive blocks**: Tracks offending IPs with weighted reason scoring, thresholds (60 / 80), progressive durations (`15m` / `1h` / `24h` / permanent), CIDR/wildcard allowlists, and legacy blocklist migration (`BlocklistMigration`).
- **Sliding-window rate limiting & flood detection**: Supports `memory`, `db` (PDO/SQLite/MySQL), `redis` (`RedisSlidingDriver`), and `apcu` (`ApcuSlidingDriver`) with per-IP/path (`ip_path`) or per-IP (`ip`) keys and generic HTTP `503` fail-closed responses when shared backends fail (while `monitor` logs and allows traffic through).
- **Header, method, request-size, and probe-path validation**: Validates header byte/count limits, required headers per HTTP method, User-Agent/Accept sanity, bot patterns, `OBVIOUS_POST_ONLY_SUFFIXES`, bounded `Content-Length` and unbuffered `php://input` size caps (`413`), and unknown probe paths (`/.env`, `/shell.php`).
- **Tokenizer-based SQL & RCE payload inspection**: Checks URL paths, query strings, headers, cookies, forms, multipart uploads, JSON/XML documents, UTF-16/UTF-32 BOM inputs, gzip/deflate bodies, and nested base64 layers without blocking benign prose or code snippets.
- **Static & dynamic keyword blocking**: Combines probe-path gating, `very_strong` criteria, legitimate/exempt keywords, and automated keyword learning (`DynamicKeywordManager`).
- **Honeypot field, view helpers, & form timing**: Detects hidden honeypot field (`aiwaf_honeytrap` by default; set `AIWAF_HONEYPOT_FIELD_NAME` to rename it) submissions and overly fast or expired GET-to-POST timings using file, Redis, or APCu state, skipping authenticated Laravel users, Symfony Security/session users, and active PHP auth sessions. Includes Blade (`@aiwafHoneypot`), Twig (`{{ aiwaf_honeypot() }}`), and `HoneypotChecker::renderField()`.
- **UUID tamper detection & post-response decay**: Validates UUID formatting pre-request and scores repeated `404` vs `<400` responses post-request (`AIWAF::recordResponse()`).
- **Pure-PHP GeoIP (`.mmdb`) & country policies**: Reads bundled IPinfo Lite `.mmdb` databases directly via `AIWAF\Core\MmdbReader` (or `MaxMind\Db\Reader` when installed) for IPv4 and IPv6, evaluating country allowlists, blocklists, and dynamic CSV/DB blocks.
- **Cross-file PHP AST injection audit & route schemas**: Statically parses PHP, Laravel (`routes/*.php`, `FormRequest::rules()`), and Symfony (`#[Route]`); framework commands can also read the live router. Generates `.aiwaf/paths.json` manifests enforcing `RouteRisks`, `RouteSchemaPolicy`, `MethodInference`, `RequestDeclarations`, and strict input rules.
- **Pluggable storage backends (`AIWAF_STORAGE_BACKEND`)**: `memory`, `file`, `csv` (`PolicyCsvStorage` under `AIWAF_DATA_DIR`), and `db` (PDO SQLite).
- **WebSocket handshake & message guards**: Enforces Origin wildcard checks, authorization hooks, per-IP connection limits, sliding-window message rates, and SQL/RCE frame inspection across `GenericWebSocketAdapter`, `RatchetComponentWrapper`, and `SwooleWebSocketAdapter`.
- **Framework adapters & PHP 8 attributes**: Laravel (`AiwafServiceProvider` with Composer auto-discovery, publishable `config/aiwaf.php`, middleware alias `'aiwaf'`, Artisan commands, opt-in scheduler), Symfony (`AiwafBundle`, `AiwafSubscriber`, Console commands, opt-in Scheduler provider), WordPress (`AiwafWordPressAdapter`), PSR-15 (`AIWAF\Frameworks\Psr15\AiwafMiddleware` for Slim, Mezzio, Laminas, etc.), plus `#[AiwafExempt]`, `#[AiwafRateLimit]`, `#[AiwafOnly]`, `#[AiwafExcept]`, and `#[AiwafRequire]`.
- **Six-feature Isolation Forest training & CLI management**: Parses combined/CSV/gzipped access logs, trains a deterministic pure-PHP Isolation Forest, and ships `bin/aiwaf` and `bin/aiwaf-detect`.

## Requirements

- PHP `>= 8.3`, the oldest PHP branch that still gets security fixes
- Composer (`nikic/php-parser` installed automatically)
- Optional: `ext-redis` (Redis rate-limiting & honeypot cache), `ext-apcu` (APCu driver/cache), `ext-pdo_sqlite` / `ext-pdo_mysql` (DB rate limiting & `db` storage backend), `ext-zlib` (gzip/deflate payload inspection & `.gz` log parsing)

## Installation

Run these from your project's root folder.

1. Install the package:

   ```bash
   composer require aayushgauba/aiwaf
   ```

2. Create the runtime folder (needed only when upgrading, or when AIWAF can't create it on first use):

   ```bash
   php vendor/aayushgauba/aiwaf/setup.php
   ```

3. Generate the route manifest, `.aiwaf/paths.json`. In Laravel, use Artisan: it reads Laravel's own route list, so every route has the path Laravel serves it at, prefixes included.

   ```bash
   php artisan aiwaf:init
   ```

   Anywhere else, use the CLI that Composer installs in `vendor/bin`:

   ```bash
   vendor/bin/aiwaf init
   ```

   For Laravel, the CLI reads the route files instead, without booting the app. It reads only the route files `bootstrap/app.php` (or a `RouteServiceProvider`) loads, with their API prefix, and follows `Route::prefix()` and `Route::group()` prefixes and resource routes, nested ones included. A route file it can't parse is read with a plain scan instead, with a warning. If `bootstrap/app.php` registers routes with `withRouting(using: ...)`, the CLI can't follow them without running the app: it warns and tells you to run `php artisan aiwaf:init`. Prefer Artisan when you can run it.

   `init` checks the policy it builds before writing it: if it finds no routes, or the result couldn't be used (not valid JSON, over 2 MB, or routes, risks or handlers of the wrong shape), it reports why and leaves the existing file as it is. The first run on an app with no routes yet writes an empty policy, with a warning.

   Run `init` again whenever routes change or a controller reads other fields. To catch a deploy that forgot to, run this in CI:

   ```bash
   php artisan aiwaf:init --check
   ```

   It builds the policy in memory, the same way `init` does, and compares it with the deployed file. It writes nothing, and exits with status 1 if the file is missing, invalid or out of date, listing each route that is missing from it, changed or no longer generated. A changed route names what changed, such as `inputs +coupon` when a controller starts reading `coupon` on the same URL and method. The policy is compared, not the build time, hashes, key order or formatting. Both `init` and `--check` use the manifest AIWAF loads at runtime (`AIWAF_PATH_MANIFEST` or `aiwaf.manifest_path`, else `.aiwaf/paths.json`), so CI checks the file the app actually uses; pass `--output` only to write or check another file. In Laravel, a relative path is relative to the app's base path for both Artisan and HTTP requests, so a stray copy under `public/` is never the one either reads. The package's Laravel config reads `manifest_path` from `AIWAF_PATH_MANIFEST` and the three source paths below from their variables (`aiwaf.input_sources.*`), so values set in `.env` still apply after `php artisan config:cache`, when Laravel no longer loads `.env`. Pass the same `path` you generate with, and set the same `AIWAF_OPENAPI_PATH`, `AIWAF_RECORDED_INPUTS_PATH` and `AIWAF_DECLARED_INPUTS_PATH`: the schemas merge those sources, the manifest records which were used, and `--check` says so when this run's sources differ. Relative source paths are relative to the project root. If one of them is set but its file is missing, unreadable or not the expected JSON, `init` stops and leaves the policy as it is, and `--check` fails, rather than building schemas without it. `vendor/bin/aiwaf init` does the same. The recorded file is the exception for a file that doesn't exist yet or has lines that aren't JSON: the recorder writes it over time, so those are warnings.

   A pass means the deployed policy matches what `init` generates now, not that every input was inferred: a matching file is only as complete as what `init` can infer. When it can't name every field an action reads (a closure, an action in `vendor/` or outside `path`, which the audit doesn't read, or `$request->all()`), `--check` lists those actions as not verified, rather than calling the policy verified. With `--no-audit`, only routes and generated limits are compared.

   `--check` is Laravel-only for now; elsewhere, rerun `vendor/bin/aiwaf init` when routes or controllers change. `php artisan aiwaf:diagnose` is for runtime problems such as the storage and rate-limit backends. It also reports a manifest that is missing or no longer matches Laravel's routes, but it can't see a controller that reads new fields, so use `init --check` to verify the policy.

   A stale manifest never blocks traffic. Routes it lacks, and routes now served by another action or a closure, get the general checks without the old route's schema or risk rules, and the request is logged as `Route manifest out of date`.

4. Start with `AIWAF_PROFILE=monitor`, which logs what AIWAF would block and allows the request. Check the log, then switch to `balanced` or `strict`.

The manifest also gives each route a suggested rate limit. These only tighten the global limit you set; [Rate limits from the manifest](#rate-limits-from-the-manifest) explains how to change that.

Runtime artifacts are stored in `aiwaf_data/` at your project root when installed via Composer (outside read-only `vendor/` deployments), or `resources/` inside a source checkout. Move them with `AIWAF_RESOURCE_DIR`. `AIWAF_DATA_DIR` is a separate setting: it holds the CSV policy files (`csv` storage backend, path exemptions), not these runtime artifacts. Keep runtime artifacts out of version control.

Relative file and folder settings (`AIWAF_RESOURCE_DIR`, `AIWAF_DATA_DIR`, `AIWAF_FEATURE_LOG`, `AIWAF_ACCESS_LOG`, `AIWAF_REQUEST_HISTORY_FILE`, `AIWAF_MODEL_PATH`, `AIWAF_LOGGING_MIDDLEWARE_DIR`, `AIWAF_STORAGE_FILE_PATH`, `AIWAF_STORAGE_DB_PATH`, `AIWAF_RATE_LIMIT_DB_PATH`) are resolved against the app's root, not the folder PHP runs in: the Laravel base path, else the folder holding `vendor/`. Under PHP-FPM the current folder is usually `public/`, where these files could be downloaded. When a WordPress plugin or theme bundles AIWAF, its folder is served and replaced by updates, so the root is a private folder under `wp-content/uploads/` instead (see WordPress below).

## Profiles

`AIWAF_PROFILE` sets coherent defaults with a single setting (`RuntimeConfig` or environment). Explicit configuration settings always override the profile default.

| Profile | Behavior |
| --- | --- |
| `balanced` (default) | Standard protections enabled; blocking active for high-confidence rules (`sql`, `rce`, `header_validation`, `ip_keyword_block`, `rate_limit`, `honeypot`, `uuid_tamper`, `injection_risk`) and `route_schema.mode` stays in `monitor`. |
| `strict` | Halves rate-limit and flood thresholds (`max_requests`, `flood_threshold`), turns on header validation and UUID tamper checks, and sets SQL/RCE inspection and injection-risk checks to `block`, each unless set explicitly. `route_schema.mode` stays `monitor`; set `AIWAF_ROUTE_SCHEMA_MODE=enforce` to block schema mismatches. |
| `monitor` | Dry-run mode. Every detection runs and logs `AIWAF monitor: would block <ip> with <status> (<reason>)` (and `AIWAF monitor: would return 503; letting the request through` if a backend fails) without denying requests or adding IPs to the blocklist. |

Use `monitor` on real staging or production traffic before enabling blocking rules.

## Client IP Addresses and Proxies

Blocks, exemptions, rate limits, and GeoIP lookups depend on the resolved client IP (`AIWAF\Core\TrustedProxy`).

- AIWAF reads `X-Forwarded-For` and `X-Real-IP` **only** when the connecting socket peer (`REMOTE_ADDR`) matches `AIWAF_TRUSTED_PROXIES`.
- It walks `X-Forwarded-For` from the right and stops at the first untrusted address, preventing clients from spoofing left-hand entries. Vendor headers such as `CF-Connecting-IP` are not read.
- **Defaults**: `default` trusts loopback (`127.0.0.1/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local, and IPv6 unique-local ranges (`fc00::/7`). Adding `cloudflare` includes [Cloudflare's published IPv4/IPv6 ranges](https://www.cloudflare.com/ips/) (use `AIWAF_TRUSTED_PROXIES=default,cloudflare` behind Cloudflare + local nginx). Setting an empty string `AIWAF_TRUSTED_PROXIES=` trusts no proxy.
- When an untrusted peer sends a forwarded header, AIWAF logs one warning per PHP process and ignores the header.
- Set `AIWAF_PROXY_HEADER` to `x-forwarded-for`, `x-real-ip`, or `auto` (default: checks `X-Forwarded-For`, then `X-Real-IP`). When your proxy only sets `X-Real-IP`, set `AIWAF_PROXY_HEADER=x-real-ip` so a client-supplied `X-Forwarded-For` cannot pass through untouched.

> [!IMPORTANT]
> Behind public proxies or CDNs, configure `AIWAF_TRUSTED_PROXIES` accurately so every visitor does not collapse into the proxy's IP for rate limits or blocks. Behind Cloudflare, restrict origin access to Cloudflare (e.g., Authenticated Origin Pulls or firewall rules) so clients cannot spoof Cloudflare headers directly to your origin.

## Injection Audit & Static Analysis

`bin/aiwaf audit` parses PHP source files with `nikic/php-parser` without executing application code and reports paths where request input can reach dangerous sinks:

```bash
php bin/aiwaf audit path/to/app --format=sarif --output=aiwaf.sarif --fail-on-findings
```

| Sink category | Covered PHP calls & constructs |
| --- | --- |
| `sql` | `mysqli_query`, `pg_query`, `->query`, `->exec`, `->select`, `->statement`, `->whereRaw`, `->orderByRaw`, `->selectRaw`, `->havingRaw`, `DB::raw`, `DB::select`, `DB::statement`, `DB::unprepared` |
| `command` | `exec`, `shell_exec`, `` `...` `` backticks, `system`, `passthru`, `proc_open`, `popen` |
| `path` | `include`/`require`, `fopen`, `file_get_contents`, `readfile`, `unlink`, `copy`, `rename`, `move_uploaded_file` |
| `ssrf` | `curl_init`, `curl_setopt`, `file_get_contents($url)`, `Http::get`, `Http::post`, `Http::put`, `Http::delete`, `Http::request` |
| `xss` | `echo`, `print` |
| `code` | `eval` |
| `deserialization` | `unserialize` |
| `redirect` | `header(...)` |
| `xxe` | `simplexml_load_string`, `->loadXML` |
| `ldap`, `xpath`, `redos` | `ldap_search`, `->evaluate`, `preg_match`, `preg_replace` |
| `nosql` | MongoDB collection `find` / `findOne` / `aggregate` with request-built query input |
| `template` | Twig `createTemplate`, Blade `render` with request-built template source |

### Cross-File Analysis, Laravel `FormRequest`, & Baseline Filtering

- **Cross-file symbols (`ProjectIndex`)**: Resolves `namespace` / `use` imports, `extends` class inheritance chains, typed object variables (`new Helper()`, typed method parameters), inter-procedural parameter-to-sink propagation, and tainted helper return values across files.
- **Validation & Sanitizers**: Understands scalar casts (`(int)`, `(float)`, `(bool)`, `intval`, `floatval`, `boolval`), operation-specific encoders (`htmlspecialchars`, `htmlentities`, `urlencode`, `escapeshellarg`, `escapeshellcmd`), `$request->validate([...])`, and typed Laravel `FormRequest::rules()` classes (including nested keys such as `'customer.email'`).
- **Declared and Symfony inputs**: `#[AiwafInputs(['page' => 'int'], complete: false)]` or `/** @aiwaf.inputs {"page":"int"} complete=false */` adds typed route inputs. Symfony `#[MapRequestPayload]`, `#[MapQueryString]`, and `#[MapQueryParameter]` read DTO types, validator `Uuid` / `Type` constraints, and `AbstractType::buildForm()` fields during source audit.
- **Baseline & CI Exit Codes**:
  - `--format text|json|sarif` (emits SARIF 2.1.0 for GitHub Code Scanning).
  - `--baseline report.json` ignores previously recorded findings (matched by file, sink, call, function, and source rather than fragile line numbers).
  - `--manifest .aiwaf/paths.json` refreshes saved route findings cleanly.
  - Inline suppression comments: `// aiwaf: ignore` or `// aiwaf: ignore[sql, xss]` on the finding line or line above.
  - Exit status: `0` clean, `1` when `--fail-on-findings` sees findings, `2` on invalid path/options.

## Request Payload Inspection

### SQL Injection Detection

`AIWAF\Core\SqlTokenizer` and `SqlInjectionPolicy` evaluate request values in three SQL contexts (numeric unquoted, inside `'...'`, inside `"..."`) and flag values only when they break out of the literal/expression and continue with valid SQL syntax, always-true predicates, timing probes (`SLEEP`, `BENCHMARK`, `WAITFOR DELAY`), catalog reads (`information_schema`), or MySQL version comments (`/*!...*/`).

Benign text such as `o'reilly`, `"Item" #3`, `union select committee`, and `Drop table tennis; update your set list` passes cleanly.

Checked inputs:
- Query parameters, parsed form/multipart text fields, bounded JSON values, and XML attributes/text nodes
- Path segments (`sql_injection` breaks after numeric IDs)
- Cookie names and values, plus `Referer`, `X-Original-URL`, `X-Rewrite-URL` paths/queries and custom headers (skipping auth/browser framing headers like `Authorization`, `Accept`, `Content-*`, `Sec-*`, `If-*`, `Host`, and CSRF headers)
- Encoded forms: UTF-16/UTF-32 BOM decoding, `%uXXXX` IIS escapes, null bytes, and gzip/deflate request bodies up to `AIWAF_PAYLOAD_MAX_BYTES` (`65536` bytes; overflowing inspection limits returns HTTP `413`).

### Remote Code Execution (RCE) & Multipart Inspection

`AIWAF\Core\RcePolicy` and `MultipartPolicy` inspect query/form/JSON/XML values, headers (including `User-Agent`, `Accept`, `Content-Disposition`), path segments, and multipart parts for:

| Rule | Description |
| --- | --- |
| `rce_jndi_lookup` | Log4Shell `${jndi:...}` and nested lookup obfuscations |
| `rce_shellshock` | Shellshock `() { :;};` function definitions |
| `rce_serialized_object` | Serialized PHP, Java, Python pickle, .NET, node-serialize, and unsafe YAML tags |
| `rce_gadget` | Fastjson/Jackson gadget `@type`/`@class`, XStream proxies, XMLDecoder process calls |
| `rce_expression` | OGNL, SpEL, EL, Thymeleaf preprocessing, Java reflection / Spring4Shell paths |
| `rce_template_escape` | Jinja, Twig, Smarty, Velocity, Mako, ERB, and JS template sandbox escapes |
| `rce_webshell` | JSP/ASP/PHP webshell eval/assert/dynamic-call patterns |
| `rce_script_upload` | Server-executable upload filenames (`.php`, `.jsp`, `.aspx`, `.htaccess`, etc.) |
| `rce_command_injection` | Scanner probe commands chained via `;`, `\|`, `&&`, `` `...` ``, `$(...)` |
| `rce_shell_payload` | Reverse shells, download-and-execute commands, `/etc/passwd` reads, PowerShell cradles |
| `rce_php` | PHP tags, dynamic execution helpers, dangerous stream wrappers (`php://filter`, `phar://`) |
| `rce_prototype_pollution` | `__proto__`, `constructor.prototype` keys |

Values are normalized and unwrapped across `\uXXXX`, `\xXX`, `%uXXXX`, HTML entities (`&#36;`, `&dollar;`), fullwidth/invisible Unicode characters, and up to 3 layers of base64 + gzip/deflate decoding. Both SQL and RCE follow `AIWAF_SQL_INJECTION_MODE` (`block`, `monitor`, `off`).

## Route Manifests, Method Inference, Declarations & Schema Enforcement

Running `vendor/bin/aiwaf init` (in Laravel, `php artisan aiwaf:init`, which takes routes from Laravel's router, domains included) discovers routes, merges cross-file AST & `FormRequest` schemas, runs static injection analysis, and writes `.aiwaf/paths.json` atomically.

### Route-Specific Injection Checks (`RouteRisks`)

When `init` links an injection sink finding to a route in `.aiwaf/paths.json`, requests to that route enable targeted rules (`command`, `path`, `ssrf`, `nosql`, `code`, `template`, `deserialization`, `xss`, `redirect`, `ldap`, `xpath`, `xxe`, `redos`, `prototype`) in addition to SQL tokenization. Controlled by `AIWAF_INJECTION_RISK_MODE` (`block`, `log`, `off`).

### Route Schemas, Method Inference, & Declarations

For each route, `.aiwaf/paths.json` records:
- `inputs`: agreed types across methods (`int`, `float`, `bool`, `uuid`, `text`)
- `inputs_types_by_method` / `inputs_by_method`: per-HTTP-method types and allowed keys
- `inputs_types_by_location`: `query` vs `body` type overrides
- `inputs_nested`: known object keys (e.g., `user[role]` or JSON `{"user": {"role": "..."}}`)
- `inferred_methods` (`MethodInference`): inferred from attributes, `$request->isMethod()`, payload reads (`$_POST`, `$_FILES`, `FormRequest`), and path tokens (`create`, `upload`, `delete`, `login`, etc.)
- `request_declarations` (`RequestDeclarations`): declared or AST-inferred body media types (`application/json`, `multipart/form-data`, `application/x-www-form-urlencoded`) and body limits
- `inputs_complete` & `inputs_incomplete`: reason codes (`raw_body`, `dynamic_key`, `container_whole`, `observed`, `not_audited`, etc.)
- `view`: the action that serves the path, as its fully qualified class and method (`App\Http\Controllers\Shop\OrderController::store`). Imports and aliases in the route files are resolved, so two controllers with the same short name never share a schema. A short name (from older manifests) is matched only when one audited action has it.
- Input reads are found wherever they're written: `$request->query('filter')` inside `response()->json([...])` or a call's arguments gives the same schema as reading it into a variable first. Laravel's `$request->email` and `$request['age']` count as reads. Reads whose keys the audit can't name, such as `$request->all()`, `except()` or `input($key)`, mark the schema incomplete, so strict mode doesn't reject the fields they use.
- `handlers`: each action that serves the path, with its `host` (Laravel route domain, empty for any host), `methods` and `view`. When a path has more than one handler, for example `GET /orders` and `POST /orders` served by different actions, or the same path on two subdomains, the input fields above are written on each handler instead of on the route.

For a request to a path with several handlers, AIWAF checks inputs only against the handler that serves it:
- In Laravel, the `aiwaf` middleware passes the route Laravel matched: its template (`/orders/{id}`), the method it routed by (a form's `_method` included), its domain, its action and its parameters. AIWAF looks the policy up by that template rather than matching the path itself, so templates that overlap (`/orders/{id}` constrained to digits and `/orders/{slug}`) each get their own, and optional (`{year?}`) and multi-segment (`where('path', '.*')`) parameters work. A template missing from the manifest gets no policy until you run `init` again.
- Symfony's subscriber does the same with the matched route's path (`{id<\d+>}` and `{page?1}` included); the bundle passes it the `router` service.
- If the manifest names a route's parameters differently from the framework, the one manifest template of the same shape is used and `Route manifest out of date` is logged: run `init` again.
- On requests a framework routed, `_method` is allowed in strict mode alongside the CSRF fields.
- Elsewhere, AIWAF picks the handler by the request method and the `Host` header.
- Behind a trusted proxy (`AIWAF_TRUSTED_PROXIES`), the host comes from `X-Forwarded-Host`.
- If more than one handler could serve the request with different schemas and nothing says which (for example one handler for any host and one for a subdomain that both accept `POST`), the request is logged as `Route schema ambiguous` and no handler's schema is applied to it, rather than the wrong one.
- A route domain computed at runtime (with `config()` or `env()`) can't be read by `vendor/bin/aiwaf init`; it's recorded as `"host": "?"` with a warning. Such a handler is selected only through the route Laravel matched, so run `php artisan aiwaf:init`.

Only input schemas are kept per handler. Method validation and route injection-risk checks still use the whole path: the allowed methods are those of all its handlers, and risks found in any of its actions apply to all its requests. In Laravel, the middleware validates methods against the matched route instead.

At runtime (`RouteSchemaPolicy` / `AIWAF_ROUTE_SCHEMA_MODE=monitor|enforce|off`):
1. Typed inputs mismatching their expected type trigger `schema_type_mismatch`.
2. Benign prose triggering `sql_function`, `sql_comment`, or `sql_breakout_numeric` is re-evaluated after clearing typed inputs, non-sink text inputs, and unreferenced keys (when `inputs_complete` is true) to prevent false blocks on documentation or code pasted into text fields (`action: relax`), while quote breakouts and all RCE rules still block.

### Strict Inputs & Live Input Recording

- Enable strict parameter whitelisting with `AIWAF_STRICT_INPUTS=true` (paired with `AIWAF_ROUTE_SCHEMA_MODE=enforce`): requests carrying unknown query/form/JSON/multipart field names (or disallowed nested object keys) on complete routes trigger `schema_unexpected_input`.
- CSRF fields (`_token`, `csrf_token`, `csrfmiddlewaretoken`, `_csrf`, `authenticity_token`) and tracking params (`utm_*`, `fbclid`, `gclid`, `msclkid`, `_`) are permitted automatically; add custom exceptions with `AIWAF_STRICT_INPUTS_ALLOW=trace_id,ref_*` and skip whole prefixes with `AIWAF_STRICT_INPUTS_EXEMPT=/webhooks/,/legacy/*`.
- **Opt-in live input recording (`AIWAF_RECORD_INPUTS`)**: Set `AIWAF_RECORD_INPUTS=1` (or a `.jsonl` path) during staging or test runs to record observed query and body field types without persisting secrets or raw values to `.aiwaf/observed_inputs.jsonl`. Subsequent `init` runs load `InputSources` (`AIWAF_RECORDED_INPUTS_PATH`, `AIWAF_OPENAPI_PATH`, `AIWAF_DECLARED_INPUTS_PATH`). A relative path is relative to the project root (in Laravel, the app's base path). In Laravel, the recorder reads both settings from `aiwaf.input_sources.record` and `recorded_path`, so with `config:cache` it still records to the file `init` reads.
- **Declared inputs (`AIWAF_DECLARED_INPUTS_PATH`)**: a JSON file naming the fields a route reads when the audit can't infer them. It maps each route path, as the generated policy writes it, to the fields to merge into that route. Put the map at the top level or under `"routes"`:

  ```json
  {
    "routes": {
      "/orders": {
        "inputs": {"qty": "int", "coupon": "text"},
        "inputs_by_method": {"POST": ["qty", "coupon"]},
        "inputs_complete": true
      }
    }
  }
  ```

  A route may set `inputs` (field name to type), `inputs_by_method` (method to field names), `inputs_types_by_location`, `inputs_nested` and `inputs_complete` (true or false). `init` and `--check` stop, leaving the policy as it is, if any route has another field, no field, a value of the wrong type, or a path the app doesn't have, and they name that route. An empty map (`{}` or `{"routes": {}}`) is fine.

## WebSocket Guard & Server Adapters

`AIWAF\Core\WebSocketGuard` applies handshake and per-frame protection for PHP WebSocket loops:

- **Handshake checks** (disabled until configured):
  - Origin wildcard policy (`AIWAF_WEBSOCKET_ALLOWED_ORIGINS`, e.g., `https://*.example.com` -> close `1008`, rule `websocket_origin`)
  - Custom `authorize` callback (`rule: websocket_unauthorized`, close `1008`)
  - Per-IP open connection cap (`AIWAF_WEBSOCKET_MAX_CONNECTIONS_PER_IP` -> close `1008`, rule `websocket_connection_limit`)
- **Message checks**:
  - Frame size limit (`AIWAF_PAYLOAD_MAX_BYTES`, close `1009` on overflow)
  - Sliding-window message rate limit (`AIWAF_WEBSOCKET_MAX_MESSAGES` within `AIWAF_WEBSOCKET_MESSAGE_WINDOW_SECONDS`, close `1008`, rule `websocket_message_rate`)
  - Full SQL injection and RCE inspection before application message handlers run (`close 1008`, logs rule + path only without message content)
  - Inherits `AIWAF_PROFILE` (`monitor` logs refusals without disconnecting) when `AIWAF_WEBSOCKET_MODE` / `AIWAF_SQL_INJECTION_MODE` is unset.

Concrete server bindings under `src/Adapters/WebSocket/`:
- `RatchetComponentWrapper`: Decorates any Ratchet `MessageComponentInterface`-compatible handler (`onOpen`, `onMessage`, `onClose`, `onError`).
- `SwooleWebSocketAdapter`: Binds `open`, `message`, and `close` handlers on Swoole `\Swoole\WebSocket\Server` instances (`bindServer()`).
- `GenericWebSocketAdapter`: Lightweight lifecycle wrapper (`open`, `message`, `close`) for ReactPHP, Workerman, or custom loops.

```php
use AIWAF\Adapters\WebSocket\RatchetComponentWrapper;
use AIWAF\Core\WebSocketGuard;

$guard = WebSocketGuard::fromRuntimeConfig(null, function ($conn): bool {
    return true; // Optional handshake authorization hook
});
$wsApp = new RatchetComponentWrapper($yourRatchetComponent, $guard);
```

## Framework Integrations, Attributes, & View Helpers

### Laravel

`composer.json` registers `AIWAF\Frameworks\Laravel\AiwafServiceProvider` for Laravel package auto-discovery (`config/app.php` registration is optional). It provides:
- Middleware alias `'aiwaf'` (`AIWAF\Frameworks\Laravel\AiwafMiddleware`), passing authenticated user state, route methods, PHP 8 route attributes, and post-response timing/status directly into `AIWAF::beginRequest()` -> `protect()` -> `recordResponse()`.
- Publishable config (`php artisan vendor:publish --tag=aiwaf-config` -> `config/aiwaf.php`). Its `ip_keyword_block` section reads `AIWAF_IP_KEYWORD_BLOCK_ENABLED`, `AIWAF_KEYWORD_LEARNING_ENABLED`, `AIWAF_ALLOWED_PATH_KEYWORDS`, `AIWAF_EXEMPT_KEYWORDS` and `AIWAF_DYNAMIC_TOP_N`, so they still apply after `config:cache`; you can also list words there directly, e.g. `'allowed_path_keywords' => ['hackathon']`. The config also keeps every other `AIWAF_*` variable, and `DO_NOT_TRACK`, from the environment and `.env`, so settings it doesn't list (training's `AIWAF_ACCESS_LOG`, trusted proxies, the resource folder and so on) still apply after `config:cache`. A variable set in the real environment still wins. Values given as strings, such as `off` or `60`, are read the way their environment variables are. Relative file and folder settings are relative to the app's base path, never `public/` (see the runtime artifacts section).
- Blade directive `@aiwafHoneypot` rendering `AIWAF\HoneypotChecker::renderField()`.
- Artisan commands: `aiwaf:init` (`--check` verifies the deployed policy in CI), `aiwaf:audit`, `aiwaf:diagnose`, `aiwaf:train`.

```php
// config/app.php or app/Http/Kernel.php (if not using auto-discovery)
\AIWAF\Frameworks\Laravel\AiwafServiceProvider::class
\AIWAF\Frameworks\Laravel\AiwafMiddleware::class
```

### Symfony

Enable `\AIWAF\Frameworks\Symfony\AiwafBundle::class` in `config/bundles.php`:
- `AiwafSubscriber` hooks `KernelEvents::REQUEST` at priority `7` (after routing priority `32` and the Symfony Security firewall priority `8`, so controller attributes and authenticated tokens/sessions are resolved) and `KernelEvents::RESPONSE` at priority `-1024` (recording response status and latency).
- Registers Console commands `aiwaf:init`, `aiwaf:audit`, and `aiwaf:diagnose`. Run `php bin/console aiwaf:init` to build a manifest from the live router (including routes in YAML/PHP configuration) and the source audit. Pass `--no-audit` to inventory routes only.
- Exposes `{{ aiwaf_honeypot() }}` via `AIWAF\Frameworks\Symfony\Twig\AiwafTwigExtension`.
- `AIWAF_*` settings can go in `.env`: AIWAF reads `$_ENV` and `$_SERVER`, where Symfony's Dotenv puts them, as well as the process environment, which wins when both are set.

### WordPress

Hook AIWAF into WordPress `init` (respecting `is_user_logged_in()`, `aiwaf_route_options`, and `aiwaf_is_exempt_request` filters) and `shutdown`. When a plugin or theme bundles AIWAF in its own `vendor/`, AIWAF keeps its files (blocklist, model, logs, route policy) in `wp-content/uploads/aiwaf-<random>/`, one folder per plugin, theme or site-root install (found again after the site moves to another folder or server), not in the plugin folder, which is served and replaced by every update. The folder's name can't be guessed, Apache and IIS are told to refuse it, and `uploads/` gets an `index.php` so a listing doesn't show it. On nginx, also deny it: `location ~ /wp-content/uploads/aiwaf- { deny all; }`. Better still, set `AIWAF_RESOURCE_DIR` and `AIWAF_DATA_DIR` to absolute paths outside the web root:

```php
use AIWAF\Frameworks\WordPress\AiwafWordPressAdapter;

AiwafWordPressAdapter::register();
```

For a plugin or theme, `vendor/bin/aiwaf init --framework=wordpress --source=path/to/plugin` inventories literal `register_rest_route()` calls under `/wp-json/...` and audits their callbacks. A plugin header or WordPress root is also detected with `--framework=auto`. Dynamic route names that source analysis cannot resolve are reported as discovery warnings.

### Plain PHP & Route Awareness

Call `AIWAF::protect()` early before sending output; AIWAF automatically registers a SAPI shutdown handler (in web SAPIs) to invoke `AIWAF::recordResponse()` with status code and elapsed time, or call `AIWAF::beginRequest()` / `AIWAF::recordResponse($status)` explicitly in long-running workers:

```php
<?php
declare(strict_types=1);

require_once __DIR__ . '/vendor/autoload.php';

use AIWAF\AIWAF;
use AIWAF\Adapters\InMemoryAdapter;
use AIWAF\RateLimiter;

RateLimiter::initAdapter(new InMemoryAdapter());
AIWAF::setPathExistsResolver(function (string $path): bool {
    $candidate = '/' . ltrim((string) strtok($path, '?'), '/');
    return strpos($candidate, '/app') === 0 || strpos($candidate, '/api') === 0;
});

AIWAF::protect();
```

### Per-Route PHP 8 Attributes (and Docblock Equivalents)

Attach attributes to Laravel or Symfony controller classes or methods (or use `@aiwaf-*` docblocks):

| PHP 8 Attribute | Docblock Fallback | Effect |
| --- | --- | --- |
| `#[AiwafExempt('reason')]` | `@aiwaf-exempt reason` | Exempts the route from default AIWAF middlewares. |
| `#[AiwafRateLimit(maxRequests: 5, windowSeconds: 30, floodThreshold: 12)]` | `@aiwaf-rate-limit max=5 window=30 flood=12` | Overrides rate limits for this route (wins over broader `AIWAF_PATH_RULES`). |
| `#[AiwafOnly(['rate_limit', 'header_validation'])]` | `@aiwaf-only rate_limit,header_validation` | Runs only the specified middlewares on this route. |
| `#[AiwafExcept(['honeypot'])]` | `@aiwaf-except honeypot` | Skips listed middlewares on this route. |
| `#[AiwafRequire(['header_validation'])]` | `@aiwaf-require header_validation` | Forces listed middlewares to execute even if the route or middleware is exempted elsewhere. |

## CLI Management Tool (`bin/aiwaf` & `bin/aiwaf-detect`)

In a project that installed AIWAF with Composer, run these as `vendor/bin/aiwaf` and `vendor/bin/aiwaf-detect`. The examples use `php bin/aiwaf`, the path inside a checkout of this repository.

Global flags: `--data-dir=DIR` (or `AIWAF_DATA_DIR`), supporting both `--flag=val` and `--flag val`.

```bash
php bin/aiwaf init [--source=.] [--framework=auto|laravel|symfony|php] [--output=.aiwaf/paths.json] [--no-audit] [--no-native]
php bin/aiwaf audit [path] [--format=text|json|sarif] [--baseline=FILE] [--manifest=FILE] [--output=FILE] [--fail-on-findings] [--include-tests]
php bin/aiwaf route-shell [--source=.] [--manifest=.aiwaf/paths.json]   # Interactive route trie exemption manager
php bin/aiwaf diagnose
php bin/aiwaf list [all|blocklist|allowlist|keywords|geo|exempt-paths]
php bin/aiwaf add <allowlist|blocklist|keyword> <value> [--reason=...] [--duration=SECONDS]
php bin/aiwaf remove <allowlist|blocklist|keyword> <value>
php bin/aiwaf exempt-path <add|remove|list> [path] [--reason=...]
php bin/aiwaf geo-block <add|remove|list> [COUNTRY_CODE]
php bin/aiwaf blocked | clear | reset [--all|--blocklist|--keywords]
php bin/aiwaf block <ip> [--reason=...] | unblock <ip>
php bin/aiwaf stats                                                       # Profile, backend, policy counts, rule telemetry
php bin/aiwaf telemetry <status|on|off|flush>                             # Telemetry consent; flush sends saved rule counts
php bin/aiwaf logs [path_or_dir]                                          # Summarize combined/JSON/CSV access logs
php bin/aiwaf geo-summary [path_or_dir] [--db=FILE]                       # Country breakdown using MMDB GeoIP
php bin/aiwaf model [model_path]                                          # Validate Isolation Forest model artifact
php bin/aiwaf export [--output=bundle.json] | import <bundle.json>
php bin/aiwaf blocklist <migrate|list|convert-legacy|clear-legacy>
php bin/aiwaf train | detect | whois <ip>
php bin/aiwaf-detect [--force-ai] [--disable-ai]                          # Standalone trainer entrypoint
```

## Runtime Storage & Rate-Limit Backends

### Policy Storage Backends (`AIWAF_STORAGE_BACKEND`)

`AIWAF\Core\StorageBackend` unifies IP blocklist, dynamic keyword, allowlist, and GeoIP country state across:
- `file` (default in runtime `Config::toRuntimeConfig()`): uses lock-protected JSON (`blocked_ips.json` / `dynamic_keywords.json` or unified `AIWAF_STORAGE_FILE_PATH`).
- `csv`: canonical CSV files (`blocklist.csv`, `allowlist.csv`, `keywords.csv`, `geo_blocked_countries.csv`, `path_exemptions.csv`) under `AIWAF_DATA_DIR` via `PolicyCsvStorage`.
- `db`: PDO SQLite (`AIWAF_STORAGE_DB_PATH` defaulting to `<data_dir>/aiwaf_storage.sqlite`), or MySQL/MariaDB through `AIWAF_STORAGE_DB_DSN`.
- `memory`: in-process array storage (useful for unit tests and long-running Swoole/RoadRunner/Octane workers).

The `file` and `csv` backends hold a lock from reading a file to writing it back, so changes made at the same time by several PHP workers are all kept, and they replace a file only once its new version is written in full (a full disk leaves the old file in place and logs an error).

#### Storage the application supplies

An application that already has a database connection (WordPress's `$wpdb`, say) can keep this state there: implement `AIWAF\Core\StorageDriver` and register it with `StorageBackend::useDriver($driver)`. It is then used in place of `AIWAF_STORAGE_BACKEND`, and the backend's name is `driver`; `useDriver(null)` goes back. A driver only stores and returns values: save each block entry as the array it is given (as JSON, say) and return it unchanged. AIWAF keeps the rules, such as when a block expires and how repeat offences lengthen it, and removes expired entries through `deleteBlock()`.

### Rate-Limit Drivers (`AIWAF_RATE_LIMIT_BACKEND` / `RateLimiter::initAdapter`)

- **In-memory** (`InMemoryAdapter` / `InMemoryDriver`): fast sliding window per PHP process (use shared backends under PHP-FPM/CGI/mod_php; `diagnose` emits a warning when set to `memory`).
- **APCu** (`ApcuAdapter` / `ApcuSlidingDriver`): lock-coordinated shared-memory sliding window for single-node multi-worker PHP.
- **Redis** (`RedisAdapter` / `RedisSlidingDriver`): shared multi-node sliding window via `ext-redis`.
- **Database** (`DbAdapter` / `SqliteSlidingDriver` / `DbDriver`): SQLite or MySQL PDO shared counter table.

Set `AIWAF_REDIS_URL=redis://[:password@]host:6379/0` for a Redis connection, or use `rediss://` for TLS with peer verification. A URL takes precedence over the separate Redis host, port, password and database settings. `AIWAF_RATE_CACHE_FAILURE_MODE=closed` returns 503 when the rate backend cannot run; `open` logs the failure and skips rate limiting for that request.

```php
use AIWAF\Adapters\RedisAdapter;
use AIWAF\RateLimiter;

$redis = new Redis();
$redis->connect('127.0.0.1', 6379);
RateLimiter::initAdapter(new RedisAdapter($redis));
```

### Rate limits from the manifest

`init` gives each route in `.aiwaf/paths.json` a suggested limit for its kind: 30 requests a minute for login, form and admin routes, 120 for API routes, 20 for uploads. For each request, AIWAF uses the first of these that applies to the route:

1. A `#[AiwafRateLimit]` attribute on the route.
2. A `RATE_LIMIT` in `path_rules` (`AIWAF_PATH_RULES`) that you wrote.
3. The manifest's suggested limit, as `AIWAF_RATE_MANIFEST_LIMITS` allows.
4. The global limit (`AIWAF_RATE_MAX_REQUESTS` per `AIWAF_RATE_WINDOW_SECONDS`).

`AIWAF_RATE_MANIFEST_LIMITS` decides what the suggested limits can do:

| Value | Effect |
| --- | --- |
| `tighten` (default) | A suggested limit applies only when it allows fewer requests per second than the global limit. With a global limit of 2 requests a minute, an API route stays at 2, not 120. |
| `replace` | The suggested limit replaces the global limit on its route, even when it allows more. |
| `off` | Suggested limits are ignored. |

A rule you wrote in `path_rules` comes first even when a generated rule names a longer path: a `RATE_LIMIT` on `/api/` still applies to `/api/orders`. When a route's limit uses a different window from the global one and sets no `FLOOD`, the flood threshold is scaled to that window and kept above the route's limit, so 40 per 10 seconds becomes 240 per minute.

## Training Schema & Anomaly Detection

Both `AIWAF::detectAndTrain()` and runtime `Logger::logRequest()` / `AIWAF\Core\Anomaly::buildFeatureVector()` use the canonical six-feature vector:

1. `path_len` — normalized request path length
2. `kw_hits` — static/suspicious keyword matches on non-known, non-exempt paths
3. `resp_time` — response time in seconds
4. `status_idx` — mapped HTTP status bucket (`Constants::STATUS_IDX`)
5. `burst_count` — rolling 10-second per-IP request burst count (from `RequestHistory`)
6. `total_404` — rolling window 404 count per IP

Before blocking on an `IsolationForest` anomaly (the model's learned cutoff, or `ai_anomaly_threshold` when set), AIWAF verifies both `AIWAF_MIN_AI_LOGS` (`10000`) historical feature lines and `Anomaly::analyzeRecentBehavior()` over the IP's rolling window (`RequestHistory`) so isolated normal bursts or legitimate 404s do not falsely block traffic. Each IP's rolling window is kept in a small file of its own (in an `aiwaf-history-<user id>` folder in the system temp folder that only the PHP user can change, unless `AIWAF_REQUEST_HISTORY_FILE` names another place), so its cost doesn't grow with the number of clients; files of IPs that stop sending requests are removed once per window. Once the feature log has the 10,000 lines the request-time AI check needs, AIWAF remembers that until the log is rotated or truncated, instead of counting it on every request.

PHP's `IsolationForest::fit()` uses a PHP translation of the AIWAF Rust forest algorithm: sampled rows and feature subsets, variance-gain split selection, depth limits, leaf-size path correction, and contamination offsets. Models remain PHP JSON files; older PHP model files still load, and new model files also carry the trees in the earlier format, so an older aiwaf-php version (during a rolling deploy or rollback) can still score with them, without the leaf-size correction. A model that can't be loaded or doesn't match the request's six features is skipped (logged once per process); it never fails the request. The model is saved as compact JSON and decoded once, not on every request: AIWAF keeps the decoded model in the worker process, in a compiled PHP file that opcache holds in shared memory (when opcache is on), or in APCu. Compiled files go in an `aiwaf-compiled-<user id>` folder in the system temp folder, one per user, so training and the web server can run as different users. Training writes the compiled file when it saves the model, so the first request after training is fast too when both run as the same user, and a retrained model is picked up as soon as it is written. Because the compiled file runs as PHP, AIWAF only uses it when it and its folder (mode 0700) belong to the user PHP runs as, no other user can write them, and the temp folder is sticky (like `/tmp`) or closed to other users; otherwise it logs a warning once and uses APCu or the JSON. Set `AIWAF_MODEL_CACHE=off` to decode on every request. For a fixed seed, PHP matches aiwaf-rust's rand 0.8 ChaCha12 tree sequence, scores and decisions; future Rust RNG changes require a parity fixture update.

New JSON models also contain Python's `model_type` and `model_state` fields. PHP reads Python's Rust model artifacts, and `aiwaf_rust.IsolationForest.from_json()` reads PHP's `model_state`. Set `AIWAF_MODEL_STORAGE=db` to store this artifact in the configured PDO database; `file` is the default. The Rust-generated `tests/fixtures/model_parity_cases.json` checks 200 scores and anomaly decisions across runtimes.

Offline training stores non-expiring SHA-256 request receipts in `training_evidence.json` and serializes trainers with `training_evidence.lock`. By default these live in the resource directory; set `AIWAF_TRAINING_STATE_DIR` to share the same state directory with Python training. A successful block consumes that IP's observed requests; unblocked or exempt IPs keep their evidence. An unreadable or invalid ledger stops training rather than replaying old requests. On upgrade, PHP imports previously judged requests from its old `training_mark_*.txt` once.

Supported training log sources (`AIWAF_ACCESS_LOG`):
- Combined/common `.log`, rotated `.log.1`, gzipped `.log.gz`
- CSV logs (`.csv`, `.csv.gz`) containing `timestamp`, `ip`, `method`, `path`, `status_code`, `response_time` (plus AccessLogger's `json` and `csv` outputs)

## Telemetry

- **Refusals (`AIWAF::onRefusal()`)**: calls a function for each request AIWAF refuses, or would refuse in `monitor` mode, just before the response is sent, so an application can count refusals or list them in its own screens. It gets an array with `ip`, `status`, `reason`, `rule`, `path`, `method`, `monitor`, `blocklisted` and `time`. A listener that throws is logged and skipped. `AIWAF::clearRefusalListeners()` removes them.

- **Local diagnostics (`AIWAF\Core\Telemetry`)**: Tracks per-request rule counts (`getRuntimeRuleCounts()`), trainer metrics (`getLastTrainingTelemetry()`), configuration warnings (`warnings()`), and system health (`diagnose()`).
- **Opt-in reporting (`AIWAF\Core\TelemetryHook`)**: Off by default (`false` unless `AIWAF_TELEMETRY_ENABLED=true` or consent is saved with `bin/aiwaf telemetry on`, stored as `telemetry.json` in the runtime folder). `DO_NOT_TRACK=1` or `AIWAF_TELEMETRY=off` always turns it off. Monitor mode counts what it would have blocked, under the `monitor` mode. Runtime rule counts are saved locally and sent only when you run `bin/aiwaf telemetry flush`; `init` stage counts are sent when `init` finishes. When opted in and configured with `AIWAF_TELEMETRY_ENDPOINT`, transmits privacy-reduced fixed rule counters and `init` stage counts (route count, incomplete route count, reason codes) with no client IPs, paths, headers, or request payloads.

## Configuration Reference

Configuration loads in layers: `RuntimeConfig` defaults -> optional JSON file (`AIWAF_CONFIG_FILE`) -> environment variables -> code/static overrides (`Config::$*`) -> Laravel's `config/aiwaf.php` -> settings given with `Config::useSettings()`.

To set AIWAF from code, as a host that keeps its settings elsewhere would (a WordPress plugin's options, say), call `Config::useSettings()` before `AIWAF::protect()`. The array is shaped like the config file, with sections as nested arrays, and a dotted key sets one value:

```php
use AIWAF\Config;

Config::useSettings([
    'profile' => 'strict',
    'storage' => ['backend' => 'db', 'db_dsn' => 'sqlite:/var/lib/aiwaf/aiwaf.sqlite'],
    'rate_limiting.max_requests' => 30,
]);
```

These settings win over every other layer, and the profile's defaults never change a value given here. The trusted proxies can be given here too, as `security.trusted_proxies` (a list, or a comma-separated string, of ranges, `default` and `cloudflare`; an empty list trusts no proxy) and `security.proxy_header`. A list replaces the default list. Each call replaces the previous settings; `Config::useSettings([])` clears them.

### Key Environment Variables

| Variable | Config Key / Behavior | Default |
| --- | --- | --- |
| `AIWAF_PROFILE` | `profile` (`balanced` \| `strict` \| `monitor`) | `balanced` |
| `AIWAF_STORAGE_BACKEND` | `storage.backend` (`memory` \| `file` \| `csv` \| `db`) | `file` (runtime) |
| `AIWAF_STORAGE_FILE_PATH` | `storage.file_path` | `aiwaf_data.json` |
| `AIWAF_STORAGE_DB_PATH` / `AIWAF_STORAGE_DB_DSN` | `storage.db_path` / `storage.db_dsn` | `""` |
| `AIWAF_MODEL_STORAGE` | Isolation Forest artifact: `file` or `db` (uses the configured PDO database) | `file` |
| `AIWAF_MODEL_PATH` | Forest JSON path when model storage is `file` | `<resource_dir>/forest_model.json` |
| `AIWAF_TRAINING_STATE_DIR` | Directory shared with Python for training receipts and trainer lock | resource directory |
| `AIWAF_DATA_DIR` | `storage.data_dir` | `aiwaf_data` |
| `AIWAF_TRUSTED_PROXIES` | Trusted proxy CIDRs (`default`, `cloudflare`, custom CSV); in code, `security.trusted_proxies` | `default` |
| `AIWAF_PROXY_HEADER` | `auto` \| `x-forwarded-for` \| `x-real-ip`; in code, `security.proxy_header` | `auto` |
| `AIWAF_MAX_BODY_BYTES` | `security.max_body_bytes` (HTTP 413 limit) | `1048576` |
| `AIWAF_SQL_INJECTION_MODE` | `ip_keyword_block.sql_injection_mode` (`block` \| `monitor` \| `off`) | `block` |
| `AIWAF_PAYLOAD_MAX_BYTES` | `ip_keyword_block.payload_max_bytes` | `65536` |
| `AIWAF_ALLOWED_PATH_KEYWORDS` | `ip_keyword_block.allowed_path_keywords`: comma-separated words your paths use. They are never learned as attack keywords and aren't treated as suspicious in unknown paths. Words from your route manifest and known paths count automatically | `[]` |
| `AIWAF_EXEMPT_KEYWORDS` | `ip_keyword_block.exempt_keywords`: comma-separated words never learned or blocked anywhere | `[]` |
| `AIWAF_INJECTION_RISK_MODE` | `injection_risk.mode` (`block` \| `log` \| `off`) | `block` |
| `AIWAF_PATH_MANIFEST` | `manifest_path` | `.aiwaf/paths.json` |
| `AIWAF_ROUTE_SCHEMA_MODE` | `route_schema.mode` (`monitor` \| `enforce` \| `off`) | `monitor` |
| `AIWAF_STRICT_INPUTS` | `route_schema.strict_inputs` | `false` |
| `AIWAF_STRICT_INPUTS_ALLOW` / `_EXEMPT` | `route_schema.allow` / `route_schema.exempt` | `[]` |
| `AIWAF_PATH_RULES` | `path_rules` JSON (`PREFIX`/`PATH`, `RATE_LIMIT`, `DISABLE`) | `[]` |
| `AIWAF_HEADER_VALIDATION_ENABLED` | `header_validation.enabled` | `true` |
| `AIWAF_RATE_LIMITING_ENABLED` | `rate_limiting.enabled` | `true` |
| `AIWAF_RATE_LIMIT_BACKEND` | `rate_limiting.backend` (`memory` \| `db` \| `redis` \| `apcu`) | `memory` |
| `AIWAF_REDIS_URL` | `rate_limiting.redis_url`; accepts `redis://` and `rediss://` | unset |
| `AIWAF_RATE_CACHE_FAILURE_MODE` | `rate_limiting.failure_mode` (`closed` \| `open`) | `closed` |
| `AIWAF_RATE_MAX_REQUESTS` / `_WINDOW_SECONDS` / `_FLOOD_THRESHOLD` | Rate & flood thresholds | `20` / `10` / `40` |
| `AIWAF_RATE_FLOOD` | Alias for `AIWAF_RATE_FLOOD_THRESHOLD` | `40` |
| `AIWAF_ALLOWED_METHODS` | Global comma-separated method allowlist; empty uses route method policy | empty |
| `AIWAF_MIDDLEWARES` | Comma-separated runtime checks to run; empty runs the configured checks | empty |
| `AIWAF_HEADER_QUALITY_MIN_SCORE` | Alias for `AIWAF_HEADER_QUALITY_THRESHOLD` | `3` |
| `AIWAF_RATE_KEY_MODE` | `rate_limiting.key_mode` (`ip_path` \| `ip`) | `ip_path` |
| `AIWAF_RATE_MANIFEST_LIMITS` | `rate_limiting.manifest_limits`: how the route manifest's suggested limits combine with the global limit (`tighten` \| `replace` \| `off`) | `tighten` |
| `AIWAF_RATE_SOFT_BLOCK_BLOCKLIST` | `rate_limiting.soft_block_blocklist` | `false` |
| `AIWAF_HONEYPOT_ENABLED` | `honeypot.enabled` | `true` |
| `AIWAF_VERIFY_CRAWLERS` | `header_validation.verify_crawlers`: let Google, Bing, Apple, Yandex and Baidu crawlers through when DNS confirms the address is theirs (reverse lookup, then forward lookup). A user agent that only claims to be one is refused but not added to the blocklist. Link previews and uptime monitors are trusted on their user agent | `true` |
| `AIWAF_TRUST_LEGITIMATE_BOTS` | `header_validation.trust_legitimate_bots`: trust those search crawlers on their user agent too, skipping the DNS check | `false` |
| `AIWAF_HONEYPOT_FIELD_NAME` | Honeypot field name rendered and checked | `aiwaf_honeytrap` |
| `AIWAF_HONEYPOT_MIN_FORM_TIME` / `_MAX_PAGE_TIME` | Form timing bounds (seconds), per client and page: timed from loading the page named by the form post's `Referer` (or the post's own path). Only HTML form posts (`application/x-www-form-urlencoded`, `multipart/form-data`) are timed; JSON and other API calls are not | `1.0` / `240.0` |
| `AIWAF_MIN_FORM_TIME` | Alias for `AIWAF_HONEYPOT_MIN_FORM_TIME` | `1.0` |
| `AIWAF_UUID_TAMPER_ENABLED` / `_SCORE_BLOCK_THRESHOLD` | UUID validation & rolling 404 score threshold | `true` / `5` |
| `AIWAF_GEO_BLOCK_ENABLED` / `_ALLOW_COUNTRIES` / `_BLOCK_COUNTRIES` | GeoIP country enforcement | `false` / `[]` / `[]` |
| `AIWAF_GEO_CACHE_SECONDS` / `_PREFIX` | Per-process GeoIP lookup cache duration and key prefix | `3600` / `aiwaf:geo:` |
| `AIWAF_OPENAPI_SPEC` / `AIWAF_OBSERVED_INPUTS` | Aliases for `AIWAF_OPENAPI_PATH` / `AIWAF_RECORDED_INPUTS_PATH` | unset |
| `AIWAF_AI_ANOMALY_ENABLED` / `AIWAF_DISABLE_AI` | Isolation Forest gating | `true` / `false` |
| `AIWAF_AI_ANOMALY_THRESHOLD` | A fixed anomaly score (0–1) above which a request counts as anomalous. Unset, the cutoff the model learned from `AIWAF_AI_CONTAMINATION` decides, as in the other AIWAF packages; models trained before 1.3.0 use 0.65 | unset |
| `AIWAF_AI_N_ESTIMATORS` / `_MAX_SAMPLES` / `_CONTAMINATION` / `_MAX_FEATURES` / `_BOOTSTRAP` / `_RANDOM_STATE` | Isolation forest training: trees, rows per tree (`auto` = up to 256, a count, or a fraction), the share of training traffic treated as unusual (`auto` or up to 0.5), features per tree, sampling with replacement, seed. An invalid value is logged and its default used | `100` / `auto` / `0.05` / `1.0` / `false` / `42` |
| `AIWAF_DYNAMIC_TOP_N` | Most keywords one training run learns | `10` |
| `AIWAF_BLOCKLIST_STORE_EXTENDED_INFO` | Save the request's headers, query string and host with each block (`AIWAF_BLACKLIST_*` names work too) | `false` |
| `AIWAF_BLOCKLIST_MAX_HEADERS` / `_MAX_HEADER_VALUE_LENGTH` / `_REDACT_HEADERS` | Limits for saved headers. Headers and query values whose names look like credentials (`Authorization`, `Cookie`, or names containing `token`, `key`, `secret`, `password`, `session`, `jwt`, ...) are always saved as `[redacted]`; `_REDACT_HEADERS` adds more. The Python package redacts only the three default headers | `50` / `512` / `Authorization,Cookie,Set-Cookie` |
| `AIWAF_ENABLE_IP_BLOCKING` | Whether IPs are added to the blocklist, by request checks and by training (exempt IPs never are). With `false`, matching requests are still refused, as in the Python package | `true` |
| `AIWAF_LOGGING_MIDDLEWARE_ENABLED` / `_DIR` / `_FORMAT` | Access logger settings (`combined` \| `json` \| `csv`) | `true` / `aiwaf_logs` / `combined` |
| `AIWAF_WEBSOCKET_ALLOWED_ORIGINS` / `_MAX_CONNECTIONS_PER_IP` / `_MAX_MESSAGES` / `_MESSAGE_WINDOW_SECONDS` | WebSocket handshake & rate policy | `""` / `0` / `0` / `10.0` |
| `AIWAF_RECORD_INPUTS` | Opt-in live input field JSONL recording | off |
| `AIWAF_MODEL_CACHE` | How the decoded anomaly model is kept between requests (`auto` \| `apcu` \| `off`) | `auto` |
| `AIWAF_ACCESS_LOG` / `AIWAF_MIN_TRAIN_LOGS` / `AIWAF_MIN_AI_LOGS` / `AIWAF_FORCE_AI_TRAINING` | Offline training configuration | `""` / `50` / `10000` / `false` |
| `AIWAF_TRAIN_SCHEDULE_ENABLED` / `AIWAF_TRAIN_SCHEDULE_CRON` | Opt-in scheduled retraining in Laravel's scheduler (`aiwaf:train`) and Symfony Scheduler (`TrainScheduleProvider`) | `false` / `0 3 * * *` |
| `AIWAF_REQUIRED_HEADERS` | Required headers as comma-separated names (`User-Agent,Accept`) or a JSON per-method map (`{"DEFAULT":["User-Agent"],"POST":["User-Agent","X-Csrf-Token"]}`) | `HTTP_USER_AGENT,HTTP_ACCEPT` |
| `AIWAF_EXTENDED_REQUEST_INFO_HEADERS` / `_MAX_BYTES` | Flask-compatible extended blocklist header allowlist and total serialized JSON byte cap (`0` = unlimited) | `[]` / `0` |
| `AIWAF_EXEMPT_PATHS` | Comma-separated exempt request paths (empty clears defaults; respected in Laravel's `config/aiwaf.php` too) | built-in defaults |
| `AIWAF_STORAGE_MODE` / `AIWAF_CSV_DATA_DIR` / `AIWAF_RATE_MAX` / `AIWAF_RATE_WINDOW` / `AIWAF_RATE_CACHE_BACKEND` / `AIWAF_RATE_CACHE_KEY_PREFIX` / `AIWAF_RATE_SOFT_BLOCK_BLACKLIST` / `AIWAF_MAX_PAGE_TIME` / `AIWAF_HONEYPOT_SKIP_AUTHENTICATED` / `AIWAF_GEOIP_DB_PATH` / `AIWAF_ENABLE_KEYWORD_LEARNING` / `AIWAF_MALICIOUS_KEYWORDS` / `AIWAF_WINDOW_SECONDS` / `AIWAF_UUID_SCORE_MALFORMED_WEIGHT` / `AIWAF_UUID_SCORE_NOT_FOUND_WEIGHT` / `AIWAF_UUID_SCORE_SUCCESS_DECAY` / `AIWAF_MIDDLEWARE_LOGGING` / `AIWAF_LOG_DIR` / `AIWAF_LOG_FORMAT` / `AIWAF_CAPTURE_EXTENDED_REQUEST_INFO` / `AIWAF_EXTENDED_REQUEST_INFO_REDACT_HEADERS` / `AIWAF_INPUTS_FILE` / `AIWAF_MAX_HEADER_COUNT` / `AIWAF_MAX_ACCEPT_LENGTH` | Python/Django/Flask setting aliases (see `tests/fixtures/settings_aliases.json`); `diagnose` warns when both names are set and differ | same as canonical settings |
| `AIWAF_TELEMETRY_ENABLED` / `AIWAF_TELEMETRY_ENDPOINT` | Opt-in remote rule/init telemetry | `false` / `""` |
| `DO_NOT_TRACK` / `AIWAF_TELEMETRY` | `DO_NOT_TRACK=1` or `AIWAF_TELEMETRY=off` turns telemetry off even after consent was saved, as in the other AIWAF packages; `AIWAF_TELEMETRY=on` turns it on | unset |

## Repository Layout

```text
.
├── bin/
│   ├── aiwaf                      CLI management, audit, route-shell, & trainer tool
│   └── aiwaf-detect               Standalone anomaly detection & training CLI
├── src/
│   ├── AIWAF.php                  Core request protection & response lifecycle engine
│   ├── Attributes/                PHP 8 attributes (#[AiwafExempt], RateLimit, Only, Except, Require)
│   ├── Adapters/                  Rate-limit & WebSocket adapters (Ratchet, Swoole, Generic, Redis, Db, APCu)
│   ├── Core/                      Tokenizer SQL/RCE, Anomaly, AST ProjectIndex/InjectionAnalysis, MMDB GeoIP, StorageBackend, PolicyCsvStorage
│   ├── Frameworks/                Laravel (Provider, Middleware, Blade, Artisan), Symfony (Bundle, Subscriber, Twig, Console), WordPress
│   └── RateLimit/                 Sliding-window Redis, APCu, SQLite, MySQL, & InMemory drivers
├── resources/                     Bundled default forest model, feature log, & blocklist templates
├── tests/                         PHPUnit unit, fixture, HTTP adapter, & runtime integration suites
├── examples/sandbox/              Docker Compose testbeds (OWASP Juice Shop + Laravel, Symfony, WordPress)
├── fuzz/                          nikic/php-fuzzer targets (SqlTokenizer, RcePolicy, RouteRisks::compileRoute)
└── tools/                         check_fixtures.php, sql_benchmark.php, audit_benchmark.php, cover-everything.php, test-adapters-matrix.php, validate-all.php
```

## Deployment Guidance

- Configure `AIWAF_TRUSTED_PROXIES` to match your exact reverse proxy/CDN CIDRs and configure your outermost proxy to overwrite client-supplied `X-Forwarded-For` / `X-Real-IP`.
- Use `redis`, `db`, `apcu`, or `csv` backends when multiple PHP-FPM workers or containers must share rate-limit, blocklist, or honeypot state.
- Narrowly exempt health checks, static assets, and webhook endpoints using `#[AiwafExempt]`, `exempt_paths`, or `AIWAF_PATH_RULES` rather than disabling protection globally.
- Test new strict rules (`AIWAF_PROFILE=strict`, `AIWAF_ROUTE_SCHEMA_MODE=enforce`, `AIWAF_STRICT_INPUTS=true`) in `monitor` mode first and review logs before switching to enforcement.
- Rotate access logs regularly and keep `resources/`, `aiwaf_data/`, and `aiwaf_logs/` out of version control.

## Security & Limitations

- Process-local `memory` rate limits and storage do not coordinate across PHP-FPM or multi-container workers.
- Post-response `404` UUID scoring and response-time tracking act after the downstream handler finishes; already-sent responses cannot be recalled, though repeat requests from the offending IP are blocked on subsequent hits.
- Static AST analysis follows imports, inheritance, helper summaries, and `FormRequest` schemas, but dynamic reflection, dynamic variable calls (`$fn()`), and third-party vendor internals can require explicit declarations (`AIWAF_DECLARED_INPUTS_PATH`) or live recording (`AIWAF_RECORD_INPUTS`).
- GeoIP lookups are only as accurate as the underlying `.mmdb` file and should not serve as the sole access-control check.

## Testing & Verification

Run the full local unit + HTTP adapter suite:

```bash
AIWAF_TEST_HTTP=1 ./vendor/bin/phpunit --colors=never --do-not-cache-result
```

Or via Composer scripts:

```bash
composer test                                    # PHPUnit suite
php -d apc.enable_cli=1 vendor/bin/phpunit       # Include APCu tests locally
php tools/check_fixtures.php                     # Verify shared fixture SHA-256 hashes (add --monorepo=... to also check RceRulesGenerated.php)
php tools/sql_benchmark.php --require --misses=10 # Measure SQL inspection against pinned libinjection & OWASP CRS 942
php tools/audit_benchmark.php --source=/path/to/BenchmarkPHP # Score InjectionAnalysis on an OWASP Benchmark checkout
composer run test-adapters-matrix                # Docker Redis + MariaDB + APCu live matrix
composer run cover-everything                    # PHPUnit + Juice Shop / Laravel / Symfony / WordPress Docker sandbox
composer run validate-all                        # Full cover-everything + repeated adapter matrix pipeline
```

`src/Core/RceRulesGenerated.php` is generated from `aiwaf-rust`'s `rce.rs` via the monorepo's `scripts/sync_rce_rules.py --php-out src/Core/RceRulesGenerated.php`. Fuzz targets for `nikic/php-fuzzer` live under `fuzz/` (see [`fuzz/README.md`](fuzz/README.md)).

Common script flags:
- `composer run test-adapters-matrix -- --retries=3 --no-build --keep-up`
- `composer run cover-everything -- --build-sandbox --reset-state --keep-up --skip-docker`
- `composer run validate-all -- --repeat-adapter-matrix=5 --skip-cover-everything --skip-adapter-matrix`

## Troubleshooting

- **No model generated**: Ensure `AIWAF_ACCESS_LOG` points to a readable log file and lower `AIWAF_MIN_TRAIN_LOGS` for small datasets (or pass `--force-ai` when below `AIWAF_MIN_AI_LOGS=10000`).
- **False-positive blocks on prose or routes**: Test with `AIWAF_PROFILE=monitor`, run `vendor/bin/aiwaf init` (or `php artisan aiwaf:init`) so known routes and typed inputs are recorded in `.aiwaf/paths.json`, and configure `AIWAF_KNOWN_PATHS` or `AIWAF::setPathExistsResolver()`.
- **HTTP 503 responses**: Shared rate-limit backends fail closed with `503` in `balanced`/`strict` mode (`php bin/aiwaf diagnose` highlights backend issues; `monitor` mode logs and allows traffic through).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contributor setup and expectations, [`CHANGELOG.md`](CHANGELOG.md) for release history, and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for community standards.

## License

Original AIWAF project code in this checkout is licensed under the [Apache License, Version 2.0](LICENSE), with separately licensed material identified in [NOTICE](NOTICE). Apache 2.0 permits commercial use, modification, redistribution and use in hosted services, provided you keep the license and notices and mark files you change. It grants no rights to the AIWAF name or other trademarks.

Version 1.2.1 is the first release under Apache 2.0. Version 1.2.0 was released under the Elastic License 2.0 and keeps those terms, and previously distributed MIT copies retain their MIT permissions; the same code is available under Apache 2.0 from 1.2.1. Do not republish an existing version under new licensing terms. Retained MIT contributions keep their rights and notices in [licenses/MIT.txt](licenses/MIT.txt). The bundled IPinfo Lite database (`src/geolock/ipinfo_lite.mmdb`) is provided by [IPinfo](https://ipinfo.io/) under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); the Apache license does not apply to that data. Composer metadata (`composer.json`) declares `Apache-2.0`; [NOTICE](NOTICE) lists the separately licensed components. Dependencies retain their respective terms.

Redistributions must include the applicable `LICENSE`, `NOTICE`, and `licenses/` files. See [NOTICE](NOTICE) for historical rights, contributor notices, and attribution.
