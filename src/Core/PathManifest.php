<?php

namespace AIWAF\Core;

class PathManifest
{
    const SCHEMA_VERSION = "1.0";
    const DEFAULT_MANIFEST_PATH = ".aiwaf/paths.json";

    /** loadManifest() ignores a larger file, so the runtime would run without it. */
    const MAX_MANIFEST_BYTES = 2097152;

    /** Written by every build and not part of the policy: comparisons leave them out. */
    const VOLATILE_FIELDS = ['generated_at', 'context_hash', 'policy_hash'];

    /** Lists whose order carries no meaning, sorted before policies are compared; others keep theirs. */
    const UNORDERED_LISTS = [
        'methods', 'implicit_methods', 'inferred_methods', 'handlers', 'injection_risks',
        'inputs_incomplete', 'request_declarations',
    ];

    /**
     * Input-schema fields that describe one handler. When a path has more than one handler (GET
     * and POST served by different actions, or the same path on two hosts), these are written
     * on each entry of the route's `handlers` list instead of on the route, so one handler's
     * schema is never applied to another's requests.
     */
    const HANDLER_SCHEMA_FIELDS = [
        'inputs', 'inputs_complete', 'inputs_incomplete', 'inputs_by_method', 'inputs_types_by_method',
        'inputs_types_by_location', 'inputs_nested', 'inferred_methods', 'methods_inferred', 'request_declarations',
    ];

    /** The host of a handler whose route domain is computed at runtime and couldn't be read. */
    const UNRESOLVED_HOST = '?';

    /** The methods of a route declared without any, such as Symfony's #[Route] with no methods. */
    const ALL_METHODS = ['DELETE', 'GET', 'PATCH', 'POST', 'PUT'];

    /**
     * Add a handler (host, methods, controller action) to a route's handler list, as a router
     * registers it: a later handler for the same host and method replaces the earlier one.
     *
     * @param array<int, array<string, mixed>> $handlers
     * @param array<int, string> $methods
     * @return array<int, array<string, mixed>>
     */
    public static function addHandler(array $handlers, string $host, array $methods, string $view): array
    {
        $host = strtolower(trim($host));
        if ($methods === []) {
            $methods = self::ALL_METHODS;
        }
        $methods = array_values(array_diff(array_unique(array_map('strtoupper', $methods)), ['HEAD', 'OPTIONS']));
        sort($methods);
        if ($methods === []) {
            return $handlers;
        }
        $out = [];
        $merged = false;
        foreach ($handlers as $handler) {
            if (!is_array($handler)) {
                continue;
            }
            $sameHost = strtolower((string) ($handler['host'] ?? '')) === $host;
            if ($sameHost && (string) ($handler['view'] ?? '') === $view) {
                $handler['methods'] = array_values(array_unique(array_merge((array) ($handler['methods'] ?? []), $methods)));
                sort($handler['methods']);
                $merged = true;
            } elseif ($sameHost) {
                $handler['methods'] = array_values(array_diff((array) ($handler['methods'] ?? []), $methods));
                if ($handler['methods'] === []) {
                    continue;
                }
            }
            $out[] = $handler;
        }
        if (!$merged) {
            $out[] = ['host' => $host, 'methods' => $methods, 'view' => $view];
        }
        return $out;
    }

    /** Whether a route's input schemas are kept per handler rather than on the route itself. */
    public static function hasSeparateHandlers(array $entry): bool
    {
        return isset($entry['handlers']) && is_array($entry['handlers']) && count($entry['handlers']) > 1;
    }

    /** Whether an audit entry for function $fn in $file belongs to a route or handler with this view. */
    public static function viewMatches(string $view, string $fn, string $file): bool
    {
        return $view !== '' && ($view === $fn || $view === basename($file) || strpos($fn, $view) !== false);
    }

    /**
     * Whether an audited function (an audit report's inputs or findings entry) is the route
     * action $view. A qualified view (App\Http\Controllers\Shop\OrderController::store) is
     * compared with the entry's qualified name, so two controllers with the same short name, or
     * one imported under an alias, stay apart. Short views (from plain-PHP scans and older
     * manifests) fall back to the short name.
     */
    public static function sameAction(string $view, array $entry): bool
    {
        $view = ltrim($view, '\\');
        $qualified = ltrim((string) ($entry['qualified'] ?? ''), '\\');
        if (strpos($view, '\\') !== false) {
            if ($qualified !== '') {
                // Equal, or a view relative to a route namespace that the qualified name ends with.
                return strcasecmp($view, $qualified) === 0
                    || strcasecmp('\\' . $view, substr($qualified, -strlen($view) - 1)) === 0;
            }
            $view = substr($view, strrpos($view, '\\') + 1);
        }
        return self::viewMatches($view, (string) ($entry['function'] ?? ''), (string) ($entry['file'] ?? ''));
    }

    /** The class's short name and the method, for display: OrderController::store. */
    public static function shortView(string $view): string
    {
        [$class, $method] = array_pad(explode('::', $view, 2), 2, null);
        $parts = explode('\\', (string) $class);
        return end($parts) . ($method !== null ? '::' . $method : '');
    }

    /**
     * How a manifest's routes differ from the routes the framework serves now: routes it lacks
     * (missing), routes whose methods, domains or actions changed (changed, renamed parameters
     * included) and routes no longer served (removed). Empty when the manifest is current.
     * Only routes are compared: a change inside an action that reads other inputs needs `init`
     * (its audit) to show.
     *
     * @param array<string, mixed> $manifestRoutes
     * @param array<string, mixed> $liveRoutes
     * @return array<int, array{kind: string, path: string, detail: string}>
     */
    public static function compareRoutes(array $manifestRoutes, array $liveRoutes): array
    {
        $index = static function (array $routes): array {
            $out = [];
            foreach ($routes as $path => $entry) {
                if (is_string($path) && is_array($entry)) {
                    $out[RouteRisks::templateKey($path)] = [$path, self::handlerMap($entry)];
                }
            }
            return $out;
        };
        $manifest = $index($manifestRoutes);
        $live = $index($liveRoutes);
        $issues = [];
        $missing = array_diff_key($live, $manifest);
        $removed = array_diff_key($manifest, $live);

        // A parameter renamed in the route (or not yet in an older manifest): the one unmatched
        // manifest route of the same shape, which is the one the firewall falls back to.
        $shape = static fn (string $key): string => RouteRisks::compileRoute(Exemptions::normalizePath($key, false))['pattern'];
        $removedShapes = [];
        foreach (array_keys($removed) as $key) {
            $removedShapes[$shape((string) $key)][] = $key;
        }
        foreach ($missing as $key => [$path, $handlers]) {
            $same = $removedShapes[$shape((string) $key)] ?? [];
            if (count($same) !== 1) {
                continue;
            }
            [$oldPath, $oldHandlers] = $removed[$same[0]];
            $detail = 'parameters renamed from ' . $oldPath;
            $diff = self::handlerDiff($oldHandlers, $handlers);
            $issues[] = ['kind' => 'changed', 'path' => $path, 'detail' => $diff === '' ? $detail : $detail . '; ' . $diff];
            unset($missing[$key], $removed[$same[0]]);
        }

        foreach ($missing as [$path, $handlers]) {
            $issues[] = ['kind' => 'missing', 'path' => $path, 'detail' => self::describeHandlers($handlers)];
        }
        foreach (array_intersect_key($live, $manifest) as $key => [$path, $handlers]) {
            $diff = self::handlerDiff($manifest[$key][1], $handlers);
            if ($diff !== '') {
                $issues[] = ['kind' => 'changed', 'path' => $path, 'detail' => $diff];
            }
        }
        foreach ($removed as [$path, $handlers]) {
            $issues[] = ['kind' => 'removed', 'path' => $path, 'detail' => self::describeHandlers($handlers)];
        }
        usort($issues, static fn (array $a, array $b): int => [$a['path'], $a['kind']] <=> [$b['path'], $b['kind']]);
        return $issues;
    }

    /**
     * "host METHOD" => action for each method a route serves, from its handlers or, in manifests
     * without them, its methods and view.
     *
     * @return array<string, string>
     */
    private static function handlerMap(array $entry): array
    {
        $handlers = isset($entry['handlers']) && is_array($entry['handlers']) && $entry['handlers'] !== []
            ? $entry['handlers']
            : [['host' => '', 'methods' => (array) ($entry['methods'] ?? []), 'view' => (string) ($entry['view'] ?? '')]];
        $map = [];
        foreach ($handlers as $handler) {
            if (!is_array($handler)) {
                continue;
            }
            $methods = array_map('strtoupper', array_map('strval', (array) ($handler['methods'] ?? [])));
            $methods = array_diff($methods === [] ? self::ALL_METHODS : $methods, ['HEAD', 'OPTIONS']);
            foreach ($methods as $method) {
                $map[ltrim(strtolower((string) ($handler['host'] ?? '')) . ' ' . $method)] = ltrim((string) ($handler['view'] ?? ''), '\\');
            }
        }
        ksort($map);
        return $map;
    }

    /** What changed between two handler maps, as one line; '' when they agree. */
    private static function handlerDiff(array $old, array $new): string
    {
        $parts = [];
        $added = array_keys(array_diff_key($new, $old));
        $gone = array_keys(array_diff_key($old, $new));
        if ($added !== []) {
            $parts[] = implode(', ', $added) . ' added';
        }
        if ($gone !== []) {
            $parts[] = implode(', ', $gone) . ' no longer served';
        }
        foreach (array_intersect_key($new, $old) as $key => $view) {
            if (!self::sameActionName($old[$key], $view)) {
                [$was, $now] = self::shortView($old[$key]) === self::shortView($view)
                    ? [$old[$key], $view] : [self::shortView($old[$key]), self::shortView($view)];
                $parts[] = $key . ' now ' . ($now === '' ? 'a closure' : $now) . ', was ' . ($was === '' ? 'a closure' : $was);
            }
        }
        return implode('; ', $parts);
    }

    /**
     * Whether two recorded actions are the same: equal, or one relative to a namespace the
     * other ends with (manifests from a file scan may record OrderController::show).
     */
    private static function sameActionName(string $a, string $b): bool
    {
        $a = strtolower(ltrim($a, '\\'));
        $b = strtolower(ltrim($b, '\\'));
        if ($a === $b) {
            return true;
        }
        [$short, $long] = strlen($a) < strlen($b) ? [$a, $b] : [$b, $a];
        return substr($long, -strlen($short) - 1) === '\\' . $short;
    }

    private static function describeHandlers(array $map): string
    {
        $byView = [];
        foreach ($map as $key => $view) {
            $byView[$view][] = $key;
        }
        $parts = [];
        foreach ($byView as $view => $keys) {
            $parts[] = implode(', ', $keys) . ' ' . ($view === '' ? 'closure' : self::shortView((string) $view));
        }
        return implode('; ', $parts);
    }

    /**
     * Why AIWAF couldn't use this manifest as written, or [] when it can: it must have routes of
     * the shape the route checks read, and encode as JSON within the size loadManifest() reads.
     *
     * @return array<int, string>
     */
    public static function validateManifest(array $manifest): array
    {
        $routes = $manifest['routes'] ?? null;
        if (!is_array($routes) || $routes === []) {
            return ['no routes were found'];
        }
        $errors = [];
        foreach ($routes as $path => $entry) {
            if (!is_array($entry)) {
                $errors[] = "route $path is not an object";
                continue;
            }
            foreach (array_merge([$entry], array_values(array_filter((array) ($entry['handlers'] ?? []), 'is_array'))) as $part) {
                $methods = $part['methods'] ?? [];
                if (!is_array($methods) || array_filter($methods, static fn ($m): bool => !is_string($m)) !== []) {
                    $errors[] = "route $path has methods that aren't a list of names";
                }
                $inputs = $part['inputs'] ?? [];
                if (!is_array($inputs) || array_filter($inputs, static fn ($t): bool => !is_string($t)) !== []) {
                    $errors[] = "route $path has inputs that aren't name => type";
                }
            }
            // The route checks skip entries of the wrong shape rather than fail, so a risk or a
            // handler written wrongly would silently not apply.
            $risks = $entry['injection_risks'] ?? [];
            if (!is_array($risks) || array_filter($risks, static fn ($r): bool => !is_array($r) || !is_string($r['sink'] ?? null)) !== []) {
                $errors[] = "route $path has injection_risks that aren't objects with a sink";
            }
            $handlers = $entry['handlers'] ?? [];
            if (!is_array($handlers) || array_filter($handlers, static fn ($h): bool => !is_array($h)) !== []) {
                $errors[] = "route $path has handlers that aren't objects";
            }
            if (!is_array($entry['protections'] ?? [])) {
                $errors[] = "route $path has protections that aren't an object";
            }
        }
        if ($errors !== []) {
            return array_values(array_unique($errors));
        }
        $json = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if ($json === false) {
            return ["it can't be written as JSON (" . json_last_error_msg() . ')'];
        }
        if (strlen($json) + 1 > self::MAX_MANIFEST_BYTES) {
            return ['it would be ' . (strlen($json) + 1) . ' bytes, over the ' . self::MAX_MANIFEST_BYTES . ' AIWAF loads'];
        }
        return [];
    }

    /**
     * How a deployed manifest's policy differs from a freshly generated one: routes it lacks
     * (missing), routes whose policy differs (changed: methods, limits, input schemas, risks,
     * handlers) and routes no longer generated (removed). The build's timestamp and hashes, key
     * order and formatting are ignored; [] when the policies are the same. Without $audited, what
     * the audit infers (input schemas, injection risks) is left out on both sides.
     *
     * @return array<int, array{kind: string, path: string, detail: string}>
     */
    public static function comparePolicies(array $deployed, array $generated, bool $audited = true): array
    {
        [$deployed, $generated] = [self::canonicalPolicy($deployed, $audited), self::canonicalPolicy($generated, $audited)];
        $issues = [];
        $deployedRoutes = is_array($deployed['routes'] ?? null) ? $deployed['routes'] : [];
        $generatedRoutes = is_array($generated['routes'] ?? null) ? $generated['routes'] : [];
        unset($deployed['routes'], $generated['routes']);
        $top = self::fieldDiff($deployed, $generated);
        if ($top !== []) {
            $issues[] = ['kind' => 'changed', 'path' => '(manifest)', 'detail' => implode('; ', $top)];
        }
        foreach ($generatedRoutes as $path => $entry) {
            $path = (string) $path;
            if (!array_key_exists($path, $deployedRoutes)) {
                $issues[] = ['kind' => 'missing', 'path' => $path, 'detail' => ''];
            } elseif ($deployedRoutes[$path] !== $entry) {
                $old = is_array($deployedRoutes[$path]) ? $deployedRoutes[$path] : [];
                $issues[] = ['kind' => 'changed', 'path' => $path, 'detail' => implode('; ', self::fieldDiff($old, is_array($entry) ? $entry : []))];
            }
        }
        foreach (array_diff_key($deployedRoutes, $generatedRoutes) as $path => $_) {
            $issues[] = ['kind' => 'removed', 'path' => (string) $path, 'detail' => ''];
        }
        usort($issues, static fn (array $a, array $b): int => [$a['path'], $a['kind']] <=> [$b['path'], $b['kind']]);
        return $issues;
    }

    /**
     * Where init couldn't infer a route's inputs completely, so a matching policy isn't proof the
     * schema is right: closures and actions the audit never read (not analyzed), and actions that
     * read inputs it couldn't name. $report is the audit's report; its reasons are given where an
     * action has them.
     *
     * @return array<int, array{path: string, action: string, reason: string}>
     */
    public static function inferenceGaps(array $manifest, array $report): array
    {
        $incomplete = array_values(array_filter((array) ($report['inputs'] ?? []), static fn ($e): bool =>
            is_array($e) && ($e['inputs_complete'] ?? true) === false));
        $analyzed = isset($report['analyzed']) && is_array($report['analyzed'])
            ? array_values(array_filter($report['analyzed'], 'is_array')) : null;
        $gaps = [];
        foreach ((array) ($manifest['routes'] ?? []) as $path => $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $parts = self::hasSeparateHandlers($entry) ? array_filter($entry['handlers'], 'is_array') : [$entry];
            foreach ($parts as $part) {
                $view = (string) ($part['view'] ?? '');
                if ($view === '') {
                    $gaps[] = ['path' => (string) $path, 'action' => 'closure', 'reason' => "closures aren't analyzed"];
                    continue;
                }
                if ($analyzed !== null && array_filter($analyzed, static fn (array $fn): bool => self::sameAction($view, $fn)) === []) {
                    $gaps[] = ['path' => (string) $path, 'action' => self::shortView($view),
                        'reason' => "its code wasn't among the analyzed files (vendor/ is skipped)"];
                    continue;
                }
                if (($part['inputs_complete'] ?? null) !== false) {
                    continue;
                }
                $reasons = [];
                foreach ($incomplete as $e) {
                    if (self::sameAction($view, $e)) {
                        foreach ((array) ($e['inputs_incomplete'] ?? []) as $r) {
                            if (is_array($r)) {
                                $reasons[] = trim((string) ($r['code'] ?? '') . ' ' . (string) ($r['detail'] ?? ''));
                            }
                        }
                    }
                }
                $reasons = array_values(array_unique(array_filter($reasons)));
                $gaps[] = ['path' => (string) $path, 'action' => self::shortView($view),
                    'reason' => $reasons === [] ? 'some inputs could not be named' : 'reads ' . implode(', ', $reasons)];
            }
        }
        return $gaps;
    }

    /** The policy as data: JSON round trip, volatile fields dropped, keys sorted, lists in a fixed order. */
    private static function canonicalPolicy(array $manifest, bool $audited = true): array
    {
        $manifest = json_decode((string) json_encode($manifest), true);
        $manifest = is_array($manifest) ? $manifest : [];
        foreach (self::VOLATILE_FIELDS as $field) {
            unset($manifest[$field]);
        }
        if (is_array($manifest['routes'] ?? null)) {
            $routes = [];
            foreach ($manifest['routes'] as $path => $entry) {
                if (!$audited && is_array($entry)) {
                    $entry = self::withoutAuditFields($entry);
                    foreach ((array) ($entry['handlers'] ?? []) as $i => $handler) {
                        $entry['handlers'][$i] = is_array($handler) ? self::withoutAuditFields($handler) : $handler;
                    }
                }
                $routes[Exemptions::normalizePath((string) $path, null)] = $entry;
            }
            $manifest['routes'] = $routes;
        }
        if (!$audited) {
            unset($manifest['input_sources']);
        }
        return self::canonical($manifest);
    }

    private static function withoutAuditFields(array $entry): array
    {
        foreach (array_merge(self::HANDLER_SCHEMA_FIELDS, ['injection_risks']) as $field) {
            unset($entry[$field]);
        }
        return $entry;
    }

    /**
     * Keys sorted, and the lists in UNORDERED_LISTS in a fixed order. Other arrays keep their
     * order: a map with numeric keys (inputs named 0 and 1) reads like a list after JSON.
     *
     * @param mixed $value
     * @return mixed
     */
    private static function canonical($value, string $field = '')
    {
        if (!is_array($value)) {
            return $value;
        }
        foreach ($value as $key => $item) {
            $value[$key] = self::canonical($item, is_string($key) ? $key : '');
        }
        if (in_array($field, self::UNORDERED_LISTS, true) && array_is_list($value)) {
            usort($value, static fn ($a, $b): int => strcmp((string) json_encode($a), (string) json_encode($b)));
            return $value;
        }
        if (!array_is_list($value)) {
            ksort($value, SORT_STRING);
        }
        return $value;
    }

    /**
     * A short fingerprint of each external input source merged into the policy (OpenAPI,
     * recorded, declared inputs), so a check run with other sources says so.
     *
     * @param array<string, mixed> $sources
     * @return array<string, string>
     */
    public static function sourceFingerprints(array $sources): array
    {
        $out = [];
        foreach ($sources as $name => $data) {
            $out[(string) $name] = substr(hash('sha256', (string) json_encode(self::canonical($data))), 0, 16);
        }
        ksort($out);
        return $out;
    }

    /**
     * The fields that differ between two canonical objects, inputs and handlers in detail.
     *
     * @return array<int, string>
     */
    private static function fieldDiff(array $old, array $new, string $prefix = ''): array
    {
        $parts = [];
        $fields = array_keys($old + $new);
        sort($fields, SORT_STRING);
        foreach ($fields as $field) {
            $was = $old[$field] ?? null;
            $now = $new[$field] ?? null;
            if ($was === $now && array_key_exists($field, $old) === array_key_exists($field, $new)) {
                continue;
            }
            if ($field === 'inputs' && is_array($was) && is_array($now)) {
                $changes = [];
                foreach ($now as $name => $type) {
                    if (!array_key_exists($name, $was)) {
                        $changes[] = '+' . $name;
                    } elseif ($was[$name] !== $type) {
                        $changes[] = $name . ' ' . json_encode($was[$name]) . ' -> ' . json_encode($type);
                    }
                }
                foreach (array_diff_key($was, $now) as $name => $_) {
                    $changes[] = '-' . $name;
                }
                $parts[] = $prefix . 'inputs ' . implode(', ', $changes);
            } elseif ($field === 'handlers' && is_array($was) && is_array($now)) {
                $index = static function (array $handlers): array {
                    $out = [];
                    foreach ($handlers as $h) {
                        if (is_array($h)) {
                            $key = trim(implode(',', (array) ($h['methods'] ?? [])) . ' ' . (string) ($h['host'] ?? ''))
                                . ' ' . ((string) ($h['view'] ?? '') === '' ? 'closure' : self::shortView((string) $h['view']));
                            $out[$key] = $h;
                        }
                    }
                    return $out;
                };
                [$oldHandlers, $newHandlers] = [$index($was), $index($now)];
                foreach ($newHandlers as $key => $h) {
                    if (!isset($oldHandlers[$key])) {
                        $parts[] = $prefix . 'handler ' . $key . ' added';
                    } elseif ($oldHandlers[$key] !== $h) {
                        $parts = array_merge($parts, self::fieldDiff($oldHandlers[$key], $h, $prefix . $key . ': '));
                    }
                }
                foreach (array_diff_key($oldHandlers, $newHandlers) as $key => $_) {
                    $parts[] = $prefix . 'handler ' . $key . ' removed';
                }
            } else {
                $parts[] = $prefix . $field . (array_key_exists($field, $old) ? (array_key_exists($field, $new) ? ' changed' : ' removed') : ' added');
            }
        }
        return $parts;
    }

    public static function loadManifest(string $manifestPath = self::DEFAULT_MANIFEST_PATH): ?array
    {
        $manifestPath = self::resolvePath($manifestPath);
        if (!is_file($manifestPath) || filesize($manifestPath) > self::MAX_MANIFEST_BYTES) {
            return null;
        }
        $manifest = json_decode((string) file_get_contents($manifestPath), true);
        return is_array($manifest) ? $manifest : null;
    }

    /**
     * A relative path is looked up in the app root (Paths::appRoot()), then in the current folder.
     * `init` runs from the project root, while web requests usually run from public/: looking there first
     * would let a stray copy under public/ win over the policy `init` wrote and checked.
     */
    public static function resolvePath(string $manifestPath): string
    {
        if (self::isAbsolutePath($manifestPath)) {
            return $manifestPath;
        }
        $fromRoot = Paths::appRoot() . '/' . $manifestPath;
        return is_file($fromRoot) ? $fromRoot : $manifestPath;
    }

    /**
     * The one file a relative path names, for reading and writing alike: the file resolvePath()
     * finds (the app root, then the current folder), or, when there is none yet, the app root,
     * where the runtime looks first. Absolute paths are kept.
     */
    public static function locate(string $path): string
    {
        if (self::isAbsolutePath($path)) {
            return $path;
        }
        $resolved = self::resolvePath($path);
        return is_file($resolved) ? $resolved : Paths::appRoot() . '/' . $path;
    }

    /** '' counts as absolute: there is nothing to look up. */
    public static function isAbsolutePath(string $path): bool
    {
        return $path === '' || $path[0] === '/' || $path[0] === '\\'
            || preg_match('#^[A-Za-z]:[/\\\\]#', $path) === 1;
    }

    public static function loadRoutes(string $manifestPath): array
    {
        $manifest = self::loadManifest($manifestPath);
        return is_array($manifest) && isset($manifest['routes']) && is_array($manifest['routes'])
            ? $manifest['routes'] : [];
    }

    /**
     * Find the allowed HTTP methods for $path from a loaded manifest routes map, or null if unknown.
     *
     * @return array<int, string>|null
     */
    public static function routeMethods(array $routes, string $path): ?array
    {
        $normalized = Exemptions::normalizePath($path, null);
        $candidates = [$path, $normalized, rtrim($normalized, '/') ?: '/', rtrim($normalized, '/') . '/'];
        foreach ($candidates as $candidate) {
            if (isset($routes[$candidate]) && is_array($routes[$candidate])) {
                $methods = $routes[$candidate]['methods'] ?? null;
                if (is_array($methods) && $methods !== []) {
                    return array_values(array_map('strtoupper', array_map('strval', $methods)));
                }
            }
        }
        foreach ($routes as $template => $entry) {
            if (!is_string($template) || !is_array($entry)) {
                continue;
            }
            $compiled = RouteRisks::compileRoute($template);
            if (RegexGuard::match($compiled['pattern'], $path) === 1) {
                $methods = $entry['methods'] ?? null;
                if (is_array($methods) && $methods !== []) {
                    return array_values(array_map('strtoupper', array_map('strval', $methods)));
                }
            }
        }
        return null;
    }

    public static function loadRules(string $manifestPath): array
    {
        $rules = [];
        foreach (self::loadRoutes($manifestPath) as $path => $entry) {
            if (!is_string($path) || !is_array($entry)) continue;
            $protections = $entry['protections'] ?? [];
            if (!is_array($protections)) continue;
            // SOURCE marks generated rules, whose rate limits yield to the global limit (PathRulePolicy::rateLimit).
            $rule = ['PREFIX' => Exemptions::normalizePath($path, true), 'SOURCE' => 'manifest'];
            $disabled = [];
            foreach (self::MIDDLEWARE_NAMES as $name) {
                $setting = $protections[$name] ?? null;
                if ($setting === false || (is_array($setting) && ($setting['enabled'] ?? null) === false)) {
                    $disabled[] = $name;
                }
            }
            $rate = $protections['rate_limit'] ?? $protections['api_rate_limit'] ?? null;
            if (is_array($rate)) {
                $overrides = [];
                if (isset($rate['requests'])) $overrides['MAX'] = (int) $rate['requests'];
                if (isset($rate['window_seconds'])) $overrides['WINDOW'] = (int) $rate['window_seconds'];
                if (isset($rate['flood'])) $overrides['FLOOD'] = (int) $rate['flood'];
                if ($overrides !== []) $rule['RATE_LIMIT'] = $overrides;
            }
            if ($disabled !== []) $rule['DISABLE'] = $disabled;
            if (isset($rule['DISABLE']) || isset($rule['RATE_LIMIT'])) $rules[] = $rule;
        }
        return $rules;
    }

    const MIDDLEWARE_NAMES = [
        "geo_block",
        "ip_keyword_block",
        "rate_limit",
        "ai_anomaly",
        "honeypot",
        "uuid_tamper",
        "header_validation",
        "logging"
    ];

    public static function classifyRoute(string $path, array $methods = [], array $metadata = []): array
    {
        $normalized = Exemptions::normalizePath($path, null);
        $pathLower = strtolower($normalized);
        $methodsSet = array_map('strtoupper', array_filter($methods));
        
        $category = "unknown";
        $responseType = "html";
        $protectedAppPrefixes = [
            "/portal/", "/dashboard/", "/account/", "/accounts/", "/profile/", "/settings/"
        ];
        
        $authRequired = !empty($metadata['auth_required']);
        foreach ($protectedAppPrefixes as $prefix) {
            if (strpos($pathLower, $prefix) === 0) {
                $authRequired = true;
                break;
            }
        }
        
        $protections = [
            "rate_limit" => ["requests" => 60, "window_seconds" => 60],
            "header_validation" => ["enabled" => true],
            "ip_keyword_block" => ["enabled" => true],
            "ai_anomaly" => ["enabled" => true],
        ];

        $staticExts = [".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2"];
        $isStatic = false;
        foreach ($staticExts as $ext) {
            if (substr($pathLower, -strlen($ext)) === $ext) {
                $isStatic = true;
                break;
            }
        }

        if (strpos($pathLower, '/static/') === 0 || strpos($pathLower, '/media/') === 0 || strpos($pathLower, '/assets/') === 0 || $isStatic) {
            $category = "static";
            $protections["header_validation"]["enabled"] = false;
            $protections["ai_anomaly"]["enabled"] = false;
            $protections["honeypot"]["enabled"] = false;
        } elseif (strpos($pathLower, '/admin/') !== false || strpos($pathLower, '/admin') !== false) {
            $category = "admin";
            $authRequired = true;
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
        } elseif (!empty($metadata["auth_action"]) || !empty($metadata["auth_confidence"]) || strpos($pathLower, '/login') !== false || strpos($pathLower, '/signin') !== false || strpos($pathLower, '/auth/login') !== false) {
            $category = "auth";
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
            $protections["honeypot"] = ["enabled" => true];
        } elseif ((!empty($metadata["payload_type"]) && $metadata["payload_type"] === "form") || !empty($metadata["form_confidence"])) {
            $category = "form";
            $responseType = !empty($metadata["response_type"]) ? $metadata["response_type"] : "mixed";
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
            $protections["payload_validation"] = ["max_body_bytes" => 1048576];
            $protections["honeypot"] = ["enabled" => true];
        } elseif (!empty($metadata["api_confidence"]) || strpos($pathLower, '/api/') === 0 || (!empty($metadata["response_type"]) && $metadata["response_type"] === "json" && (empty($metadata["payload_type"]) || $metadata["payload_type"] !== "form"))) {
            $category = "api";
            $responseType = "json";
            $protections["rate_limit"] = ["requests" => 120, "window_seconds" => 60];
            $protections["api_rate_limit"] = ["requests" => 120, "window_seconds" => 60];
            $protections["payload_validation"] = ["max_body_bytes" => 1048576, "max_json_depth" => 8];
            $protections["content_type_validation"] = ["require_valid_content_type" => true];
            $protections["honeypot"] = ["enabled" => false];
        } elseif (strpos($pathLower, '/upload') !== false || strpos($pathLower, '/uploads') !== false || strpos($pathLower, '/files') !== false) {
            $category = "upload";
            $protections["rate_limit"] = ["requests" => 20, "window_seconds" => 60];
            $protections["payload_validation"] = ["max_body_bytes" => 1048576];
        } elseif ($authRequired) {
            $category = "app";
            $protections["rate_limit"] = ["requests" => 90, "window_seconds" => 60];
        }

        if (in_array("POST", $methodsSet) && !in_array($category, ["api", "upload"])) {
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
        }

        $result = [
            "category" => $category,
            "response_type" => !empty($metadata["response_type"]) ? $metadata["response_type"] : $responseType,
            "auth_required" => $authRequired,
            "protections" => $protections,
        ];
        
        $keys = ['auth_action', 'auth_confidence', 'auth_signals', 'api_confidence', 'api_signals', 'payload_type', 'form_confidence', 'form_signals', 'request_body'];
        foreach ($keys as $key) {
            if (isset($metadata[$key])) {
                $result[$key] = $metadata[$key];
            }
        }
        
        return $result;
    }

    public static function buildRouteEntry(string $path, array $methods = [], string $view = "", string $name = "", array $metadata = []): array
    {
        $normalized = Exemptions::normalizePath($path, null);
        $methodsList = array_unique(array_filter(array_map('strtoupper', $methods)));
        $methodsList = array_values(array_filter($methodsList, function($m) { return !in_array($m, ['HEAD', 'OPTIONS']); }));
        sort($methodsList);
        
        $classified = self::classifyRoute($normalized, $methodsList, $metadata);
        
        $entry = array_merge([
            "methods" => $methodsList,
            "view" => $view,
            "name" => $name,
        ], $classified);
        
        return [$normalized, $entry];
    }

    public static function computeContextHash(array $context): string
    {
        self::ksortRecursive($context);
        return hash('sha256', json_encode($context, JSON_UNESCAPED_SLASHES) ?: '{}');
    }

    public static function computePolicyHash(array $manifest): string
    {
        $policyFields = [
            'methods', 'methods_inferred', 'implicit_methods', 'protections', 'injection_risks', 'inputs', 'handlers',
            'inputs_complete', 'inputs_by_method', 'inputs_types_by_method',
            'inputs_types_by_location', 'inputs_nested', 'inputs_lists_by_method',
        ];
        $rawRoutes = is_array($manifest['routes'] ?? null) ? $manifest['routes'] : [];
        $routes = [];
        foreach ($rawRoutes as $path => $data) {
            $norm = Exemptions::normalizePath((string) $path, null);
            if (is_array($data)) {
                $filtered = [];
                foreach ($policyFields as $f) {
                    if (array_key_exists($f, $data)) {
                        $filtered[$f] = $data[$f];
                    }
                }
                $routes[$norm] = $filtered;
            } else {
                $routes[$norm] = $data;
            }
        }
        ksort($routes);
        return self::computeContextHash([
            'schema_version' => $manifest['schema_version'] ?? self::SCHEMA_VERSION,
            'framework' => $manifest['framework'] ?? '',
            'routes' => $routes,
        ]);
    }

    public static function buildManifest(string $framework, array $routes, array $appContext = []): array
    {
        $normalizedRoutes = [];
        foreach ($routes as $path => $data) {
            $norm = Exemptions::normalizePath((string) $path, null);
            $normalizedRoutes[$norm] = is_array($data) ? $data : [];
        }
        ksort($normalizedRoutes);
        $context = [
            'framework' => $framework,
            'routes' => $normalizedRoutes,
            'app_context' => $appContext,
        ];
        $manifest = [
            'schema_version' => self::SCHEMA_VERSION,
            'framework' => $framework,
            'context_hash' => self::computeContextHash($context),
            'generated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'routes' => $normalizedRoutes,
        ];
        $manifest['policy_hash'] = self::computePolicyHash($manifest);
        return $manifest;
    }

    public static function writeManifest(array $manifest, string $outputPath = self::DEFAULT_MANIFEST_PATH): string
    {
        $dir = dirname($outputPath);
        if (!is_dir($dir) && !@mkdir($dir, 0777, true) && !is_dir($dir)) {
            throw new \RuntimeException('Unable to create manifest directory: ' . $dir);
        }
        $json = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if ($json === false) {
            throw new \RuntimeException('Unable to encode manifest: ' . json_last_error_msg());
        }
        $json .= "\n";
        $tmp = $dir . DIRECTORY_SEPARATOR . '.' . basename($outputPath) . '.' . bin2hex(random_bytes(6)) . '.tmp';
        if (@file_put_contents($tmp, $json, LOCK_EX) === false || !@rename($tmp, $outputPath)) {
            @unlink($tmp);
            throw new \RuntimeException('Unable to write manifest: ' . $outputPath);
        }
        return $outputPath;
    }

    /**
     * Declared routes that match no route in $manifest, which applyAuditReport() would skip, so a
     * mistyped path would silently declare nothing. Only declared inputs are checked: recorded
     * traffic and OpenAPI documents may well name routes the app doesn't serve.
     *
     * @param array<string, mixed> $manifest
     * @param array<string, array<string, mixed>> $sources
     * @return array<int, string>
     */
    public static function unmatchedDeclaredRoutes(array $manifest, array $sources): array
    {
        $routes = is_array($manifest['routes'] ?? null) ? $manifest['routes'] : [];
        return array_values(array_filter(
            array_map('strval', array_keys((array) ($sources['declared'] ?? []))),
            static fn (string $path): bool => !isset($routes[$path])
        ));
    }

    /**
     * Link static audit findings and extracted/external input schemas into a manifest.
     *
     * @param array<string, mixed> $manifest
     * @param array<string, mixed> $report
     * @param array<string, array<string, mixed>> $sources
     * @return array<string, int>
     */
    public static function applyAuditReport(array &$manifest, array $report, array $sources = []): array
    {
        $routes =& $manifest['routes'];
        if (!is_array($routes)) {
            throw new \InvalidArgumentException('The manifest has no routes');
        }

        foreach ($routes as &$data) {
            if (is_array($data)) {
                unset(
                    $data['injection_risks'],
                    $data['inputs'],
                    $data['inputs_complete'],
                    $data['inputs_incomplete'],
                    $data['inputs_by_method'],
                    $data['inputs_nested'],
                    $data['inputs_types_by_method'],
                    $data['inputs_types_by_location']
                );
                if (self::hasSeparateHandlers($data)) {
                    foreach ($data['handlers'] as &$handler) {
                        foreach (self::HANDLER_SCHEMA_FIELDS as $field) {
                            if ($field !== 'inferred_methods' && $field !== 'methods_inferred' && $field !== 'request_declarations') {
                                unset($handler[$field]);
                            }
                        }
                    }
                    unset($handler);
                }
            }
        }
        unset($data);

        $linked = 0;
        $unlinked = 0;
        $collected = [];

        foreach ((array) ($report['findings'] ?? []) as $finding) {
            if (!is_array($finding)) {
                continue;
            }
            $matches = self::routesForEntry($finding, $routes);
            if ($matches !== []) {
                $linked++;
            } else {
                $unlinked++;
            }
            $inputName = self::inputFromSource((string) ($finding['source'] ?? ''));
            foreach ($matches as $routePath) {
                $sig = ($finding['sink'] ?? '') . "\0" . $inputName;
                $collected[$routePath][$sig] = [
                    'sink' => (string) ($finding['sink'] ?? ''),
                    'input' => $inputName,
                    'confidence' => (string) ($finding['confidence'] ?? 'medium'),
                ];
            }
        }

        foreach ($collected as $routePath => $risks) {
            ksort($risks);
            $routes[$routePath]['injection_risks'] = array_values($risks);
        }

        foreach ((array) ($report['inputs'] ?? []) as $entry) {
            if (!is_array($entry) || !($entry['has_inputs'] ?? true)) {
                continue;
            }
            foreach (self::routesForEntry($entry, $routes) as $routePath) {
                if (self::hasSeparateHandlers($routes[$routePath])) {
                    // Only the handlers this function serves get its schema.
                    foreach ($routes[$routePath]['handlers'] as &$handler) {
                        if (self::sameAction((string) ($handler['view'] ?? ''), $entry)) {
                            self::applyInputEntry($handler, $entry);
                        }
                    }
                    unset($handler);
                    continue;
                }
                $existing = $routes[$routePath]['inputs'] ?? [];
                foreach ((array) ($entry['inputs'] ?? []) as $k => $v) {
                    $existing[(string) $k] = (!isset($existing[$k]) || $existing[$k] === $v) ? $v : 'text';
                }
                $routes[$routePath]['inputs'] = $existing;
                $routes[$routePath]['inputs_complete'] = (bool) ($entry['inputs_complete'] ?? false);
                if (!empty($entry['inputs_types_by_location'])) {
                    $routes[$routePath]['inputs_types_by_location'] = $entry['inputs_types_by_location'];
                }
                if (!empty($entry['inputs_nested'])) {
                    $routes[$routePath]['inputs_nested'] = $entry['inputs_nested'];
                }
            }
        }

        foreach ($sources as $sourceRoutes) {
            if (!is_array($sourceRoutes)) {
                continue;
            }
            foreach ($sourceRoutes as $srcPath => $srcData) {
                if (!is_array($srcData) || !isset($routes[$srcPath]) || !is_array($routes[$srcPath])) {
                    continue;
                }
                if (self::hasSeparateHandlers($routes[$srcPath])) {
                    foreach ($routes[$srcPath]['handlers'] as &$handler) {
                        self::applySourceToHandler($handler, $srcData);
                    }
                    unset($handler);
                    continue;
                }
                foreach (['inputs', 'inputs_by_method', 'inputs_types_by_location', 'inputs_nested'] as $field) {
                    if (!empty($srcData[$field]) && is_array($srcData[$field])) {
                        $routes[$srcPath][$field] = array_merge((array) ($routes[$srcPath][$field] ?? []), $srcData[$field]);
                    }
                }
                if (isset($srcData['inputs_complete'])) {
                    $routes[$srcPath]['inputs_complete'] = (bool) $srcData['inputs_complete'];
                }
            }
        }

        $manifest['policy_hash'] = self::computePolicyHash($manifest);

        return ['linked' => $linked, 'unlinked' => $unlinked, 'routes' => count($routes)];
    }

    /**
     * @return array<int, string>
     */
    private static function routesForEntry(array $entry, array $routes): array
    {
        $matches = [];
        foreach ($routes as $path => $data) {
            if (!is_array($data)) {
                continue;
            }
            $views = [(string) ($data['view'] ?? '')];
            foreach ((array) ($data['handlers'] ?? []) as $handler) {
                if (is_array($handler)) {
                    $views[] = (string) ($handler['view'] ?? '');
                }
            }
            foreach (array_unique($views) as $view) {
                if (self::sameAction($view, $entry)) {
                    $matches[] = (string) $path;
                    break;
                }
            }
        }
        return $matches;
    }

    /** One audit input entry's schema, merged into a route or handler. */
    private static function applyInputEntry(array &$target, array $entry): void
    {
        $existing = (array) ($target['inputs'] ?? []);
        foreach ((array) ($entry['inputs'] ?? []) as $k => $v) {
            $existing[(string) $k] = (!isset($existing[$k]) || $existing[$k] === $v) ? $v : 'text';
        }
        $target['inputs'] = $existing;
        $target['inputs_complete'] = (bool) ($entry['inputs_complete'] ?? false);
        if (!empty($entry['inputs_types_by_location'])) {
            $target['inputs_types_by_location'] = $entry['inputs_types_by_location'];
        }
        if (!empty($entry['inputs_nested'])) {
            $target['inputs_nested'] = $entry['inputs_nested'];
        }
    }

    /**
     * Recorded or external inputs for a path, applied to one of its handlers: inputs seen with a
     * method go only to the handler serving that method.
     */
    private static function applySourceToHandler(array &$handler, array $srcData): void
    {
        $methods = array_map('strtoupper', (array) ($handler['methods'] ?? []));
        $byMethod = is_array($srcData['inputs_by_method'] ?? null) ? $srcData['inputs_by_method'] : null;
        $inputs = is_array($srcData['inputs'] ?? null) ? $srcData['inputs'] : [];
        if ($byMethod !== null) {
            $names = [];
            $own = [];
            foreach ($byMethod as $method => $list) {
                $method = strtoupper((string) $method);
                if (in_array($method, $methods, true) || ($method === 'HEAD' && in_array('GET', $methods, true))) {
                    $own[$method] = (array) $list;
                    $names = array_merge($names, array_map('strval', (array) $list));
                }
            }
            if ($own === []) {
                return;
            }
            $inputs = array_intersect_key($inputs, array_flip($names));
            $handler['inputs_by_method'] = array_merge((array) ($handler['inputs_by_method'] ?? []), $own);
        }
        foreach (['inputs' => $inputs, 'inputs_types_by_location' => $srcData['inputs_types_by_location'] ?? null, 'inputs_nested' => $srcData['inputs_nested'] ?? null] as $field => $value) {
            if (!empty($value) && is_array($value)) {
                $handler[$field] = array_merge((array) ($handler[$field] ?? []), $value);
            }
        }
        if (isset($srcData['inputs_complete'])) {
            $handler['inputs_complete'] = (bool) $srcData['inputs_complete'];
        }
    }

    private static function inputFromSource(string $source): string
    {
        if (strpos($source, 'route parameter ') === 0) {
            return substr($source, strlen('route parameter '));
        }
        if (preg_match('/\[\'([^\']+)\'\]/', $source, $m) === 1) {
            return $m[1];
        }
        return '';
    }

    private static function ksortRecursive(array &$array): void
    {
        $isList = $array === [] || array_keys($array) === range(0, count($array) - 1);
        if (!$isList) {
            ksort($array);
        }
        foreach ($array as &$v) {
            if (is_array($v)) {
                self::ksortRecursive($v);
            }
        }
    }
}
