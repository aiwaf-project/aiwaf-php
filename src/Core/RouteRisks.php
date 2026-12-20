<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Route-specific injection risk inspection and schema review ported from aiwaf_core::route_risks.
 */
final class RouteRisks
{
    public const MAX_VALUE_CHARS = 4096;
    public const MAX_ITEMS = 512;
    public const MAX_DEPTH = 8;
    public const MAX_NESTED_DEPTH = 6;
    public const MAX_LOGGED_NAME = 64;

    public const SINKS = [
        'sql', 'nosql', 'command', 'path', 'ssrf', 'code', 'template', 'deserialization',
        'xss', 'redirect', 'ldap', 'xpath', 'xxe', 'redos', 'prototype',
    ];

    public const RELAXED_RULES = ['sql_function', 'sql_comment', 'sql_breakout_numeric'];

    public const INPUT_TYPES = ['int', 'float', 'bool', 'uuid', 'text'];

    public const STRICT_ALLOWED = [
        'csrfmiddlewaretoken', 'csrf_token', '_csrf', '_token', 'authenticity_token',
        'utm_*', 'fbclid', 'gclid', 'msclkid', '_',
    ];

    private const COMMANDS = 'cat|curl|wget|nc|ncat|bash|sh|zsh|cmd|powershell|rm|id|whoami|uname|ping|ls|echo|sleep|nslookup|python|perl';
    private const NOSQL = 'where|ne|eq|gt|gte|lt|lte|in|nin|regex|exists|or|and|nor|not|expr';

    /** @var array<int, array<string, mixed>> */
    private array $routes = [];
    /** @var array{allow:array<int, string>, exempt:array<int, string>}|null */
    private ?array $strict = null;
    public bool $hasInputs = false;
    private string $requestHost = '';
    /**
     * The route the framework matched: its template (uri), the method it routed by, its domain,
     * action (view) and raw path parameters.
     *
     * @var array{uri?: string, method?: string, domain?: string|null, view?: string, parameters?: array<string, string>}|null
     */
    private ?array $matchedRoute = null;
    /** @var array<string, int> template key => index in $routes */
    private array $templates = [];
    /** @var array<string, array<int, int>> template pattern (its shape, names aside) => indexes */
    private array $shapes = [];
    /**
     * Set when the matched template isn't in the manifest but one template of the same shape is
     * (parameters renamed since `init`): [matched template, manifest template], for a log line.
     *
     * @var array{0: string, 1: string}|null
     */
    public ?array $staleTemplate = null;
    /**
     * Set when the framework matched a route with an action the manifest doesn't record for it
     * (the route now points at a different controller, or a closure): [template, manifest
     * action(s), matched action]. That route's schema and risks aren't applied, and the request
     * gets the general checks.
     *
     * @var array{0: string, 1: string, 2: string}|null
     */
    public ?array $staleAction = null;

    public function __construct(?array $manifest)
    {
        if (!is_array($manifest)) {
            return;
        }
        $entries = $manifest['routes'] ?? null;
        if (!is_array($entries)) {
            return;
        }

        foreach ($entries as $path => $entry) {
            if (!is_string($path) || !is_array($entry)) {
                continue;
            }
            $saved = isset($entry['injection_risks']) && is_array($entry['injection_risks']) ? $entry['injection_risks'] : [];
            $risks = [];
            foreach ($saved as $risk) {
                if (!is_array($risk)) {
                    continue;
                }
                $risks[] = [
                    'sink' => self::textField($risk, 'sink'),
                    'input' => self::textField($risk, 'input'),
                    'confidence' => self::textField($risk, 'confidence'),
                ];
            }

            // A route served by several handlers keeps one schema per handler; the request's
            // method, host or matched route picks one at review time (selectHandler).
            $handlers = null;
            if (PathManifest::hasSeparateHandlers($entry)) {
                $handlers = [];
                foreach ($entry['handlers'] as $handler) {
                    if (!is_array($handler)) {
                        continue;
                    }
                    $schema = self::schemaOf($handler);
                    if ($schema['inputs'] !== null) {
                        $this->hasInputs = true;
                    }
                    $host = strtolower((string) ($handler['host'] ?? ''));
                    $handlers[] = $schema + [
                        'host' => $host,
                        // An unresolved domain never matches a Host header; only a matched route picks it.
                        'host_pattern' => $host === '' ? null : ($host === PathManifest::UNRESOLVED_HOST ? '~(?!)~' : self::hostPattern($host)),
                        'methods' => array_values(array_map('strtoupper', array_map('strval', (array) ($handler['methods'] ?? [])))),
                        'view' => strtolower((string) ($handler['view'] ?? '')),
                    ];
                }
                $schema = self::schemaOf([]);
            } else {
                $schema = self::schemaOf($entry);
                if ($schema['inputs'] !== null) {
                    $this->hasInputs = true;
                }
            }

            if ($risks === [] && $schema['inputs'] === null && $handlers === null) {
                continue;
            }

            $compiled = self::compileRoute($path);
            $pathTypes = [];
            foreach (explode('/', $path) as $seg) {
                if ($seg === '') {
                    continue;
                }
                $firstChar = $seg[0];
                if ($firstChar === '<' || $firstChar === '{' || $firstChar === ':' || $firstChar === '*') {
                    $pathTypes[] = self::segmentType($seg);
                }
            }

            $this->routes[] = [
                'path' => $path,
                'compiled' => $compiled,
                'risks' => $risks,
                'path_types' => $pathTypes,
                'handlers' => $handlers,
                'view' => $handlers === null ? strtolower(ltrim((string) ($entry['view'] ?? ''), '\\')) : '',
            ] + $schema;
        }

        usort($this->routes, static function (array $a, array $b): int {
            $cmp = count($a['compiled']['names']) <=> count($b['compiled']['names']);
            if ($cmp !== 0) {
                return $cmp;
            }
            return strlen($b['path']) <=> strlen($a['path']);
        });
        foreach ($this->routes as $index => $route) {
            $this->templates[self::templateKey($route['path'])] ??= $index;
            $this->shapes[$route['compiled']['pattern']][] = $index;
        }

        $strictCfg = $manifest['strict_inputs'] ?? null;
        if (is_array($strictCfg)) {
            $allow = self::STRICT_ALLOWED;
            if (isset($strictCfg['allow']) && is_array($strictCfg['allow'])) {
                foreach ($strictCfg['allow'] as $item) {
                    if (is_string($item)) {
                        $allow[] = $item;
                    }
                }
            }
            $exempt = [];
            if (isset($strictCfg['exempt']) && is_array($strictCfg['exempt'])) {
                foreach ($strictCfg['exempt'] as $prefix) {
                    if (is_string($prefix)) {
                        $trimmed = rtrim($prefix, '*');
                        if ($trimmed !== '') {
                            $exempt[] = $trimmed;
                        }
                    }
                }
            }
            $this->strict = ['allow' => $allow, 'exempt' => $exempt];
        }
    }

    /**
     * The input schema of a route or handler entry, normalized.
     *
     * @return array{inputs: array<string, string>|null, complete: bool, by_method: array, nested: array, method_types: array, location_types: array}
     */
    private static function schemaOf(array $entry): array
    {
        $inputs = null;
        if (isset($entry['inputs']) && is_array($entry['inputs'])) {
            $inputs = [];
            foreach ($entry['inputs'] as $name => $kind) {
                $k = is_string($kind) && in_array($kind, self::INPUT_TYPES, true) ? $kind : 'text';
                $inputs[(string) $name] = $k;
            }
        }
        $complete = $inputs !== null && (($entry['inputs_complete'] ?? false) === true);

        $nested = [];
        if (isset($entry['inputs_nested']) && is_array($entry['inputs_nested'])) {
            foreach ($entry['inputs_nested'] as $name => $keys) {
                if (!is_array($keys)) {
                    continue;
                }
                $set = [];
                foreach ($keys as $k) {
                    if (is_string($k)) {
                        $set[$k] = true;
                    }
                }
                $nested[(string) $name] = $set;
            }
        }

        $byMethod = [];
        if (isset($entry['inputs_by_method']) && is_array($entry['inputs_by_method'])) {
            foreach ($entry['inputs_by_method'] as $method => $names) {
                if (!is_array($names)) {
                    continue;
                }
                $set = [];
                foreach ($names as $n) {
                    if (is_string($n)) {
                        $set[$n] = true;
                    }
                }
                $byMethod[strtoupper((string) $method)] = $set;
            }
        }

        $methodTypes = [];
        if (isset($entry['inputs_types_by_method']) && is_array($entry['inputs_types_by_method'])) {
            foreach ($entry['inputs_types_by_method'] as $method => $types) {
                if (!is_array($types)) {
                    continue;
                }
                $typed = [];
                foreach ($types as $name => $kind) {
                    if (is_string($kind) && in_array($kind, self::INPUT_TYPES, true)) {
                        $typed[(string) $name] = $kind;
                    }
                }
                $methodTypes[strtoupper((string) $method)] = $typed;
            }
        }

        $locationTypes = [];
        if (isset($entry['inputs_types_by_location']) && is_array($entry['inputs_types_by_location'])) {
            foreach ($entry['inputs_types_by_location'] as $method => $locations) {
                if (!is_array($locations)) {
                    continue;
                }
                $locs = [];
                foreach ($locations as $loc => $types) {
                    if (!in_array((string) $loc, ['query', 'body'], true) || !is_array($types)) {
                        continue;
                    }
                    $typed = [];
                    foreach ($types as $name => $kind) {
                        if (is_string($kind) && in_array($kind, self::INPUT_TYPES, true)) {
                            $typed[(string) $name] = $kind;
                        }
                    }
                    $locs[(string) $loc] = $typed;
                }
                $locationTypes[strtoupper((string) $method)] = $locs;
            }
        }

        return [
            'inputs' => $inputs,
            'complete' => $complete,
            'by_method' => $byMethod,
            'nested' => $nested,
            'method_types' => $methodTypes,
            'location_types' => $locationTypes,
        ];
    }

    /** A host template such as "{account}.example.com" as a regular expression. */
    private static function hostPattern(string $host): string
    {
        $parts = preg_split('/(\{[^}]+\})/', $host, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [$host];
        $regex = '';
        foreach ($parts as $part) {
            $regex .= ($part !== '' && $part[0] === '{') ? '[^.]+' : preg_quote($part, '~');
        }
        return '~^' . $regex . '$~i';
    }

    /**
     * What this request is, for routes with several handlers: its host (from the Host header,
     * without the port) and, when the framework has already routed it, the route it matched as
     * ['domain' => string|null, 'view' => "Controller::action"].
     */
    /**
     * Whether a manifest view is the action the framework matched. Both are qualified normally;
     * a short manifest view (from a plain-PHP scan) is compared by the class's short name.
     */
    private static function sameView(string $manifestView, string $matchedView): bool
    {
        $manifestView = ltrim($manifestView, '\\');
        $matchedView = ltrim($matchedView, '\\');
        if ($matchedView !== '' && strpos($matchedView, '::') === false) {
            // Symfony names an invokable controller by its class alone.
            $matchedView .= '::__invoke';
        }
        if ($manifestView === $matchedView) {
            return true;
        }
        if (strpos($manifestView, '\\') !== false) {
            // A view relative to a route namespace: Admin\OrderController::store for
            // App\Http\Controllers\Admin\OrderController::store.
            return substr($matchedView, -strlen($manifestView) - 1) === '\\' . $manifestView;
        }
        return strpos($manifestView, '\\') === false
            && $manifestView === PathManifest::shortView($matchedView);
    }

    public function setRequestContext(string $host, ?array $matched = null): void
    {
        $host = strtolower(trim($host));
        $this->requestHost = RegexGuard::replace('/:\d+$/', '', $host);
        $this->matchedRoute = $matched;
        // Notes about the previous request (long-running workers reuse this object).
        $this->staleTemplate = null;
        $this->staleAction = null;
    }

    /**
     * Whether the framework matched this route with an action the manifest doesn't record for it
     * (the route now points at another controller, or at a closure). Notes it in staleAction;
     * such a route's schema and risks belong to the old action and aren't applied. False when
     * they agree, or when either side doesn't name its action.
     */
    private function actionChanged(array $route): bool
    {
        $matched = $this->matchedRoute['view'] ?? null;
        if (!is_string($matched)) {
            return false;
        }
        $matched = strtolower($matched);
        $known = $route['handlers'] === null ? [$route['view']] : array_column($route['handlers'], 'view');
        if ($known === [] || in_array('', $known, true)) {
            return false;
        }
        foreach ($known as $view) {
            if (self::sameView($view, $matched)) {
                return false;
            }
        }
        $this->staleAction = [$route['path'], implode(', ', array_unique($known)), $matched === '' ? 'a closure' : $matched];
        return true;
    }

    /**
     * The route with the schema of the handler that serves this request, the route unchanged when
     * it has one schema, null when no handler serves the method, or ['ambiguous' => true] when
     * more than one could and nothing says which. An ambiguous request is not checked against any
     * handler's schema, rather than against the wrong one.
     */
    private function selectHandler(array $route, string $method): ?array
    {
        if ($this->actionChanged($route)) {
            return null;
        }
        if ($route['handlers'] === null) {
            return $route;
        }
        $method = strtoupper($method);
        $candidates = [];
        foreach ($route['handlers'] as $handler) {
            $methods = $handler['methods'];
            if ($method === '' || in_array($method, $methods, true) || ($method === 'HEAD' && in_array('GET', $methods, true))) {
                $candidates[] = $handler;
            }
        }
        if ($this->matchedRoute !== null) {
            // The framework already chose the handler: use exactly that one.
            $domain = strtolower((string) ($this->matchedRoute['domain'] ?? ''));
            $view = strtolower((string) ($this->matchedRoute['view'] ?? ''));
            $exact = array_values(array_filter($candidates, static function (array $h) use ($domain, $view): bool {
                return $h['host'] === $domain && ($view === '' || self::sameView($h['view'], $view));
            }));
            if ($exact === [] && $view !== '') {
                // The manifest may not know the domain as Laravel resolved it (a computed domain,
                // or a stale manifest): the action Laravel matched still identifies the handler.
                $exact = array_values(array_filter($candidates, static function (array $h) use ($view): bool {
                    return self::sameView($h['view'], $view);
                }));
            }
            $candidates = $exact;
        } else {
            $host = $this->requestHost;
            $candidates = array_values(array_filter($candidates, static function (array $h) use ($host): bool {
                return $h['host_pattern'] === null || ($host !== '' && RegexGuard::match($h['host_pattern'], $host) === 1);
            }));
        }
        $schemaKeys = array_flip(['inputs', 'complete', 'by_method', 'nested', 'method_types', 'location_types']);
        $distinct = [];
        foreach ($candidates as $candidate) {
            $distinct[serialize(array_intersect_key($candidate, $schemaKeys))] = true;
        }
        if (count($distinct) > 1) {
            // Only ambiguous when the candidates would be checked differently.
            return ['ambiguous' => true, 'path' => $route['path']];
        }
        if ($candidates === []) {
            return null;
        }
        $handler = $candidates[0];
        foreach (['inputs', 'complete', 'by_method', 'nested', 'method_types', 'location_types'] as $key) {
            $route[$key] = $handler[$key];
        }
        return $route;
    }

    public function isEmpty(): bool
    {
        return $this->routes === [];
    }

    public function isStrict(): bool
    {
        return $this->strict !== null;
    }

    public static function ruleFor(string $sink, string $value): ?string
    {
        $text = function_exists('mb_substr') ? mb_substr($value, 0, self::MAX_VALUE_CHARS, 'UTF-8') : substr($value, 0, self::MAX_VALUE_CHARS);
        $rule = self::checkSink($sink, $text);
        if ($rule !== null) {
            return $rule;
        }
        if (strpos($text, '%') !== false) {
            return self::checkSink($sink, RcePolicy::decodeBytes($text, true));
        }
        return null;
    }

    /**
     * @return array{pattern:string, names:array<int, string>}
     */
    public static function compileRoute(string $path): array
    {
        $pattern = '^';
        $names = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '') {
                continue;
            }
            $name = null;
            $optional = false;
            if (RegexGuard::match('/^(?:<(?:[^:>]+:)?([^>]+)>|\{\*?([^:}]+)(?::[^}]*)?\}|:([^\/?*]+)[?*]?)$/', $segment, $m) === 1) {
                $name = ($m[1] ?? '') !== '' ? $m[1] : (($m[2] ?? '') !== '' ? $m[2] : ($m[3] ?? ''));
                // Laravel's optional {id?}, Symfony's {page?1} (a default) and inline requirement
                // {id<\d+>}: the name is id or page, and a ? segment may be left out.
                if (RegexGuard::match('/^!?([A-Za-z0-9_]+)(?:<[^>]*>)?(\?.*)?$/', $name, $nm) === 1) {
                    $optional = isset($nm[2]);
                    $name = $nm[1];
                }
            }
            if (RegexGuard::match('/^(?:<path:[^>]+>|\{\*?[^:}]+:(?:path|\.\*|\.\+)\}|\{\*[^}]+\}|:[^\/?*]+\*|\*\*)$/', $segment) === 1) {
                $names[] = $name ?? '';
                $pattern .= '/(.*)';
            } elseif ($segment === '*') {
                $names[] = '';
                $pattern .= '/([^/]+)';
            } elseif ($name !== null) {
                $names[] = $name;
                $pattern .= $optional ? '(?:/([^/]+))?' : '/([^/]+)';
            } else {
                $pattern .= '/' . preg_quote($segment, '~');
            }
        }
        $pattern .= '/?$';
        return ['pattern' => '~' . $pattern . '~', 'names' => $names];
    }

    /**
     * @return array<int, array{route:string, sink:string, input:string, rule:string, confidence:string}>
     */
    public function inspect(string $path, string $query = '', string $body = ''): array
    {
        $path = $path !== '' ? $path : '/';
        $route = $this->findRoute($path);
        if ($route !== null && !$this->actionChanged($route)) {
            $items = self::requestInputs($query, $body);
            foreach ($this->pathParameters($route, $path) ?? [] as [$name, $value, $_offset]) {
                $items[] = [$name, $value];
            }
            $events = [];
            $seen = [];
            foreach ($route['risks'] as $risk) {
                foreach ($items as [$name, $value]) {
                    if ($risk['input'] !== '' && $name !== $risk['input']) {
                        continue;
                    }
                    $rule = self::ruleFor($risk['sink'], $value);
                    if ($rule !== null) {
                        $sig = $risk['sink'] . "\0" . $risk['input'] . "\0" . $rule;
                        if (!isset($seen[$sig])) {
                            $seen[$sig] = true;
                            $events[] = [
                                'route' => $route['path'],
                                'sink' => $risk['sink'],
                                'input' => $risk['input'],
                                'rule' => $rule,
                                'confidence' => $risk['confidence'],
                            ];
                        }
                    }
                }
            }
            return $events;
        }
        return [];
    }

    /**
     * @return array{action:string, route:string, input?:string, type?:string, rule?:string}|null
     * @deprecated Passes no request method, so on a path with several handlers (see the
     *             manifest's `handlers`) it can't pick one and returns action 'ambiguous'.
     *             Use reviewFoundMethod().
     */
    public function review(string $path, string $query, string $body, int $budget, ?string $found): ?array
    {
        return $this->reviewMethod('', $path, $query, $body, $budget, $found);
    }

    /**
     * @return array{action:string, route:string, input?:string, type?:string, rule?:string}|null
     * @deprecated Passes no request method, so on a path with several handlers (see the
     *             manifest's `handlers`) it can't pick one and returns action 'ambiguous'.
     *             Use reviewFoundMethod().
     */
    public function reviewFound(string $path, string $query, string $body, int $budget, ?string $found, string $source = 'payload'): ?array
    {
        return $this->reviewFoundMethod('', $path, $query, $body, $budget, $found, $source);
    }

    /**
     * @return array{action:string, route:string, input?:string, type?:string, rule?:string}|null
     */
    public function reviewFoundMethod(
        string $method,
        string $path,
        string $query,
        string $body,
        int $budget,
        ?string $found,
        string $source = 'payload'
    ): ?array {
        // The method the framework routed by (Laravel honours a form's _method override).
        $method = (string) ($this->matchedRoute['method'] ?? $method);
        if ($found === null) {
            return $this->reviewMethod($method, $path, $query, $body, $budget, null);
        }
        if ($source === 'headers') {
            return null;
        }
        if ($source === 'path') {
            return $this->reviewPath($path, $budget, $found, $method);
        }
        return $this->reviewMethod($method, $path, $query, $body, $budget, $found);
    }

    /**
     * @return array{action:string, route:string, input?:string, type?:string, rule?:string}|null
     */
    public function reviewPath(string $path, int $budget, string $found, string $method = ''): ?array
    {
        $route = $this->findRoute($path);
        $route = $route === null ? null : $this->selectHandler($route, $method);
        if ($route !== null && isset($route['ambiguous'])) {
            return ['action' => 'ambiguous', 'route' => $route['path']];
        }
        if ($route === null || $route['inputs'] === null) {
            return null;
        }
        $path = $path !== '' ? $path : '/';
        $parameters = $this->pathParameters($route, $path);
        if ($parameters === null) {
            return null;
        }
        $hasEmptyRiskInput = false;
        foreach ($route['risks'] as $risk) {
            if ($risk['input'] === '') {
                $hasEmptyRiskInput = true;
                break;
            }
        }
        $relaxable = in_array($found, self::RELAXED_RULES, true) && !$hasEmptyRiskInput;

        $rebuilt = '';
        $last = 0;
        foreach ($parameters as $index => [$name, $matchedText, $matchedOffset]) {
            $kind = $route['path_types'][$index] ?? ($route['inputs'][$name] ?? 'text');
            $text = RcePolicy::decodeBytes($matchedText, true);

            if ($kind !== 'text') {
                if (!self::fits($kind, $text)) {
                    return ['action' => 'mismatch', 'route' => $route['path'], 'input' => $name, 'type' => $kind];
                }
            } else {
                $reaches = false;
                foreach ($route['risks'] as $risk) {
                    if ($risk['input'] === $name) {
                        $reaches = true;
                        break;
                    }
                }
                if ($name === '' || $reaches) {
                    continue;
                }
                if (self::highConfidence($text, $budget) !== null) {
                    return null;
                }
            }

            if ($matchedOffset === null) {
                // Parameters from the framework, not found in the path by this template's
                // pattern (a constraint such as where('path', '.*')): no path to rebuild.
                $relaxable = false;
                continue;
            }
            $rebuilt .= substr($path, $last, $matchedOffset - $last) . '1';
            $last = $matchedOffset + strlen($matchedText);
        }
        $rebuilt .= substr($path, $last);

        if (!$relaxable) {
            return null;
        }
        if (SqlInjectionPolicy::inspectPath($rebuilt, $budget) === null) {
            return ['action' => 'relax', 'route' => $route['path'], 'rule' => $found];
        }
        return null;
    }

    /**
     * @return array{action:string, route:string, input?:string, type?:string, rule?:string}|null
     */
    public function reviewMethod(string $method, string $path, string $query, string $body, int $budget, ?string $found): ?array
    {
        $route = $this->findRoute($path);
        $route = $route === null ? null : $this->selectHandler($route, $method);
        if ($route !== null && isset($route['ambiguous'])) {
            return ['action' => 'ambiguous', 'route' => $route['path']];
        }
        if ($route === null || $route['inputs'] === null) {
            return null;
        }
        $inputs = $route['inputs'];
        $fields = self::extractFields($query, $body);

        $all = [];
        foreach ($fields['query'] as [$name, $value, $_raw]) {
            $all[] = [$name, $value, 'query'];
        }
        if ($fields['body_kind'] === 'form' || $fields['body_kind'] === 'multipart') {
            foreach ($fields['body_items'] as [$name, $value, $_raw]) {
                $all[] = [$name, $value, 'body'];
            }
        } elseif ($fields['body_kind'] === 'json') {
            foreach ($fields['body_json'] as $name => $value) {
                $all[] = [(string) $name, $value, 'body'];
            }
        }

        foreach ($all as [$name, $value, $location]) {
            $kind = self::kindAt($route, $method, $location, $name);
            if ($kind !== null && $kind !== 'text' && !self::fits($kind, $value)) {
                $inputName = self::canonicalInputName($route, $name);
                return ['action' => 'mismatch', 'route' => $route['path'], 'input' => $inputName, 'type' => $kind];
            }
        }

        $requestPath = $path !== '' ? $path : '/';
        if ($this->strict !== null && $route['complete'] && !self::isStrictExempt($requestPath, $this->strict['exempt'])) {
            $allow = $this->strict['allow'];
            if ($this->matchedRoute !== null) {
                // The framework that routed the request reads a form's _method (Laravel, Symfony).
                $allow[] = '_method';
            }
            foreach ($all as [$name, $_value, $_loc]) {
                if (!self::routeReads($route, $method, $name) && !self::allowed($allow, $name)) {
                    return ['action' => 'unexpected', 'route' => $route['path'], 'input' => $name];
                }
            }
            $nested = $route['nested'];
            if ($fields['body_kind'] === 'json') {
                foreach ($fields['body_json'] as $top => $val) {
                    $top = (string) $top;
                    if (is_array($val) && !self::isListArray($val) && isset($nested[$top])) {
                        foreach ($val as $key => $_child) {
                            $key = (string) $key;
                            if (!isset($nested[$top][$key]) && !self::allowed($allow, $top . '.' . $key)) {
                                return ['action' => 'unexpected', 'route' => $route['path'], 'input' => $top . '.' . $key];
                            }
                        }
                    }
                    if (($deep = self::deepUnexpected($nested, $allow, $top, $val, 0)) !== null) {
                        return ['action' => 'unexpected', 'route' => $route['path'], 'input' => $deep];
                    }
                }
            }

            $rawPairs = [];
            foreach ($fields['query'] as $qItem) {
                $rawPairs[] = $qItem[2];
            }
            if ($fields['body_kind'] === 'form' || $fields['body_kind'] === 'multipart') {
                foreach ($fields['body_items'] as $bItem) {
                    $rawPairs[] = $bItem[2];
                }
            }
            foreach ($rawPairs as $rawPair) {
                $bk = self::bracketKey($rawPair);
                if ($bk !== null) {
                    [$top, $key] = $bk;
                    if (isset($nested[$top]) && !isset($nested[$top][$key]) && !self::allowed($allow, $top . '.' . $key)) {
                        return ['action' => 'unexpected', 'route' => $route['path'], 'input' => $top . '.' . $key];
                    }
                }
            }
        }

        if ($found === null || !in_array($found, self::RELAXED_RULES, true) || !$route['complete']) {
            return null;
        }
        foreach ($route['risks'] as $risk) {
            if ($risk['input'] === '') {
                return null;
            }
        }
        if ($fields['body_kind'] === 'unparsed' || $fields['body_kind'] === 'multipart') {
            return null;
        }
        if (SqlInjectionPolicy::inspectSql($query, $body, $budget, false) === null) {
            return null;
        }

        $reaches = static function (string $name) use ($route): bool {
            foreach ($route['risks'] as $risk) {
                if ($risk['input'] === $name) {
                    return true;
                }
            }
            return false;
        };

        $isCleared = static function (string $name, $value) use ($inputs, $reaches, $budget): ?bool {
            if (isset($inputs[$name])) {
                if ($inputs[$name] !== 'text') {
                    return true;
                }
                if ($reaches($name)) {
                    return false;
                }
            }
            $text = is_string($value) ? $value : (json_encode($value) ?: '');
            if (self::highConfidence($text, $budget) !== null) {
                return null;
            }
            return true;
        };

        $keptQuery = [];
        foreach ($fields['query'] as [$name, $value, $raw]) {
            $cleared = $isCleared($name, $value);
            if ($cleared === null) {
                return null;
            }
            if (!$cleared) {
                $keptQuery[] = $raw;
            }
        }

        $keptBody = '';
        if ($fields['body_kind'] === 'form') {
            $kept = [];
            foreach ($fields['body_items'] as [$name, $value, $raw]) {
                $cleared = $isCleared($name, $value);
                if ($cleared === null) {
                    return null;
                }
                if (!$cleared) {
                    $kept[] = $raw;
                }
            }
            $keptBody = implode('&', $kept);
        } elseif ($fields['body_kind'] === 'json') {
            $kept = [];
            foreach ($fields['body_json'] as $name => $value) {
                $name = (string) $name;
                $cleared = $isCleared($name, $value);
                if ($cleared === null) {
                    return null;
                }
                if (!$cleared) {
                    $kept[$name] = $value;
                }
            }
            $keptBody = $kept === [] ? '' : (json_encode($kept) ?: '');
        }

        if (SqlInjectionPolicy::inspectSql(implode('&', $keptQuery), $keptBody, $budget, false) === null) {
            return ['action' => 'relax', 'route' => $route['path'], 'rule' => $found];
        }
        return null;
    }

    /**
     * @return array<int, array{0:string, 1:string}>
     */
    public static function requestInputs(string $query, string $body): array
    {
        $items = [];
        self::collectPairs($query, $items);
        if ($body !== '') {
            $stripped = ltrim($body);
            if ($stripped !== '' && ($stripped[0] === '{' || $stripped[0] === '[')) {
                $decoded = json_decode($stripped, true);
                if (json_last_error() === JSON_ERROR_NONE && is_array($decoded)) {
                    self::walkJsonInputs($decoded, '', '', $items, 0);
                } else {
                    $items[] = ['', $body];
                }
            } elseif (strpos($body, '=') !== false) {
                self::collectPairs($body, $items);
            } else {
                $items[] = ['', $body];
            }
        }
        return array_slice($items, 0, self::MAX_ITEMS);
    }

    public static function fits(string $kind, $value): bool
    {
        if (is_array($value)) {
            if (self::isListArray($value)) {
                $checked = 0;
                foreach ($value as $item) {
                    if ($checked >= self::MAX_ITEMS) {
                        break;
                    }
                    $checked++;
                    if (is_array($item) && !self::isListArray($item)) {
                        return false;
                    }
                    if (!self::fits($kind, $item)) {
                        return false;
                    }
                }
                return true;
            }
            return $kind === 'text';
        }
        if (!is_string($value)) {
            return true;
        }
        $text = trim($value);
        if ($text === '') {
            return true;
        }
        if ($kind === 'int') {
            return RegexGuard::match('/^[+-]?[0-9]{1,20}$/', $text) === 1;
        }
        if ($kind === 'float') {
            return RegexGuard::match('/^[+-]?(?:[0-9]{1,40}\.?[0-9]{0,40}|\.[0-9]{1,40})(?:e[+-]?[0-9]{1,4})?$/i', $text) === 1;
        }
        if ($kind === 'bool') {
            return in_array(strtolower($text), ['true', 'false', '1', '0', 'on', 'off', 'yes', 'no', 't', 'f', 'y', 'n'], true);
        }
        if ($kind === 'uuid') {
            return RegexGuard::match('/^(?:urn:uuid:)?\{?[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}\}?$/i', $text) === 1;
        }
        return true;
    }

    /**
     * The manifest route for this request. When the framework has matched a route, that route's
     * template is the identity: two templates that both fit the path (Laravel tells
     * /orders/{id} where id is numeric from /orders/{slug} by their constraints) are never
     * confused, and a template the manifest doesn't know gets no policy rather than another's.
     */
    private function findRoute(string $path): ?array
    {
        $uri = $this->matchedRoute['uri'] ?? null;
        if (is_string($uri) && $uri !== '') {
            $index = $this->templates[self::templateKey($uri)] ?? null;
            if ($index === null) {
                // Parameters named differently in the manifest (a resource's ->parameters([...]),
                // or a manifest from an older init): the one template of the same shape.
                $same = $this->shapes[self::compileRoute(Exemptions::normalizePath($uri, false))['pattern']] ?? [];
                if (count($same) !== 1) {
                    return null;
                }
                $index = $same[0];
                $this->staleTemplate = [$uri, $this->routes[$index]['path']];
            }
            return $this->routes[$index];
        }
        $path = $path !== '' ? $path : '/';
        foreach ($this->routes as $route) {
            if (RegexGuard::match($route['compiled']['pattern'], $path) === 1) {
                return $route;
            }
        }
        return null;
    }

    /**
     * A template's identity: normalized, with Symfony's inline requirements and defaults
     * ({id<\d+>}, {page?1}) and Laravel's optional marker ({year?}) left out, since the router
     * reports /orders/{id} for a route written /orders/{id<\d+>}.
     */
    public static function templateKey(string $template): string
    {
        $key = RegexGuard::replace('/\{!?([A-Za-z0-9_]+)(?:<[^>]*>)?(?:\?[^}]*)?\}/', '{$1}', $template);
        return Exemptions::normalizePath($key, false);
    }

    /**
     * The route's path parameters as [name, value, offset in $path] in template order. Read from
     * the path with the template's pattern; when that doesn't fit (a framework constraint lets a
     * parameter span segments), from the parameters the framework matched, with no offset.
     *
     * @return array<int, array{0: string, 1: string, 2: int|null}>|null
     */
    private function pathParameters(array $route, string $path): ?array
    {
        $out = [];
        if (RegexGuard::match($route['compiled']['pattern'], $path, $matches, PREG_OFFSET_CAPTURE) === 1) {
            foreach ($route['compiled']['names'] as $index => $name) {
                if (isset($matches[$index + 1]) && $matches[$index + 1][1] >= 0 && $matches[$index + 1][0] !== '') {
                    $out[$index] = [$name, $matches[$index + 1][0], $matches[$index + 1][1]];
                }
            }
            return $out;
        }
        $given = $this->matchedRoute['parameters'] ?? null;
        if (!is_array($given)) {
            return null;
        }
        // By name, or by position when the manifest names the parameter differently.
        $positional = array_values($given);
        foreach ($route['compiled']['names'] as $index => $name) {
            $value = $given[$name] ?? $positional[$index] ?? null;
            if (is_scalar($value) && (string) $value !== '') {
                $out[$index] = [$name, (string) $value, null];
            }
        }
        return $out;
    }

    private static function checkSink(string $sink, string $text): ?string
    {
        if ($sink === 'sql') {
            return SqlTokenizer::classifyFields($text);
        }
        foreach (self::sinkRules() as [$ruleSink, $name, $pattern]) {
            if ($ruleSink === $sink && RegexGuard::match($pattern, $text) === 1) {
                return $name;
            }
        }
        return null;
    }

    /**
     * @return array<int, array{0:string, 1:string, 2:string}>
     */
    private static function sinkRules(): array
    {
        static $rules = null;
        if ($rules !== null) {
            return $rules;
        }
        $c = self::COMMANDS;
        $n = self::NOSQL;
        $rules = [
            ['command', 'command_chain', '~[;&|]\s*(?:' . $c . ')(?:\s*$|\s*[;&|`)]|\s+\S*[-/.$\~\'"0-9:\\\\])~'],
            ['command', 'command_substitution', '~\$\(\s*(?:' . $c . ')\b[^)]{0,200}\)|(?:^|\S)`\s*(?:' . $c . ')\b[^`]{0,200}`~'],
            ['path', 'path_traversal', '~(?:^|[/\\\\])\.\.(?:[/\\\\]|$)~'],
            ['path', 'path_sensitive_location', '~^(?:/etc/|/proc/|/root/|/var/log/|[a-z]:[/\\\\]|\\\\\\\\)~i'],
            ['path', 'path_null_byte', '/\x00/'],
            ['ssrf', 'ssrf_scheme', '~^\s*(?:file|gopher|dict|ftp|ldap|tftp|netdoc)://~i'],
            ['ssrf', 'ssrf_internal_host', '~^\s*(?:https?:)?//(?:[^/@?#\s]{0,128}@)?(?:localhost|127\.\d|0\.0\.0\.0|10\.\d|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|metadata\.google\.internal)~i'],
            ['nosql', 'nosql_operator', '~^\$(?:' . $n . ')$|\[\$(?:' . $n . ')\]|\{\s*"?\$(?:' . $n . ')\b~i'],
            ['code', 'code_expression', '/__import__|\b(?:eval|exec|compile)\s*\(|\brequire\s*\(|\bprocess\.(?:env|exit|mainModule)|java\.lang\.|Runtime\.getRuntime|\bT\s*\(\s*java/i'],
            ['template', 'template_expression', '/\{\{.{0,200}\}\}|\{%.{0,200}%\}|\$\{.{0,200}\}|<%.{0,200}%>|#\{.{0,200}\}/is'],
            ['deserialization', 'deserialization_marker', '~^rO0AB|^aced0005|^gASV|!!python/|!!javax\.|^O:\d+:"|__reduce__|_\$\$ND_FUNC\$\$_~'],
            ['xss', 'xss_markup', '~<\s*/?\s*(?:script|iframe|object|embed|svg|math|img|body|link|meta|style|base|form|input|video|audio|details)\b~i'],
            ['xss', 'xss_event_handler', '/[\s"\'\/]on[a-z]{3,}\s*=/i'],
            ['xss', 'xss_script_url', '~(?:java|vb)script\s*:|data\s*:\s*text/html~i'],
            ['redirect', 'redirect_external', '~^\s*(?:[/\\\\]{2}|/\s*\\\\|(?:java|vb)script\s*:|data\s*:|https?:(?:[^/\\\\]|[/\\\\][^/\\\\])|https?:[/\\\\]{2}[^/?#\s]*@)~i'],
            ['ldap', 'ldap_filter', '/\)\(|\(\s*[|&!]\s*\(|^\s*\*\s*\)|\x00/i'],
            ['xpath', 'xpath_quote_break', '/[\'"]\s*(?:or|and)\s+[\'"]?\w+[\'"]?\s*!?=|[\'"]\s*\]|[\'"]\s*\|\s*\//i'],
            ['xpath', 'xpath_tautology', '/\bor\s+[\'"]?1[\'"]?\s*=\s*[\'"]?1/i'],
            ['xxe', 'xxe_entity', '/<!\s*(?:DOCTYPE|ENTITY)/i'],
            ['redos', 'redos_nested_quantifier', '/\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d)/i'],
            ['prototype', 'prototype_key', '/__proto__|\bconstructor\s*(?:[.\]" \']\s*)+\[?\s*["\']?prototype|^\s*(?:constructor|prototype)\s*$/i'],
        ];
        return $rules;
    }

    private static function highConfidence(string $value, int $budget): ?string
    {
        $found = SqlInjectionPolicy::inspectSql('', $value, $budget, false);
        if ($found === null) {
            return null;
        }
        return in_array($found[0], self::RELAXED_RULES, true) ? null : $found[0];
    }

    private static function collectPairs(string $text, array &$items): void
    {
        foreach (explode('&', $text) as $part) {
            if ($part === '') {
                continue;
            }
            if (count($items) >= self::MAX_ITEMS) {
                return;
            }
            $eq = strpos($part, '=');
            if ($eq !== false) {
                $rawKey = substr($part, 0, $eq);
                $rawVal = substr($part, $eq + 1);
            } else {
                $rawKey = $part;
                $rawVal = '';
            }
            $key = RcePolicy::decodeBytes($rawKey, true);
            $name = self::inputName($key);
            $items[] = [$name, $key];
            $items[] = [$name, RcePolicy::decodeBytes($rawVal, true)];
        }
    }

    private static function walkJsonInputs($value, string $name, string $root, array &$items, int $depth): void
    {
        if (count($items) >= self::MAX_ITEMS || $depth > self::MAX_DEPTH) {
            return;
        }
        if (is_array($value)) {
            if (self::isListArray($value)) {
                foreach ($value as $item) {
                    self::walkJsonInputs($item, $name, $root, $items, $depth + 1);
                }
            } else {
                foreach ($value as $key => $item) {
                    $key = (string) $key;
                    $top = $root === '' ? $key : $root;
                    $items[] = [$key, $key];
                    if ($top !== $key) {
                        $items[] = [$top, $key];
                    }
                    self::walkJsonInputs($item, $key, $top, $items, $depth + 1);
                }
            }
        } elseif (is_string($value)) {
            $items[] = [$name, $value];
            if ($root !== '' && $root !== $name) {
                $items[] = [$root, $value];
            }
        }
    }

    /**
     * @return array{query:array<int, array{0:string, 1:string, 2:string}>, body_kind:string, body_items:array, body_json:array}
     */
    private static function extractFields(string $query, string $body): array
    {
        $queryFields = self::formFields($query);
        $parts = MultipartPolicy::parseParts($body);
        if ($parts !== null) {
            $items = [];
            foreach (array_slice($parts, 0, self::MAX_ITEMS) as $part) {
                if ($part['name'] === '') {
                    continue;
                }
                $val = $part['filename'] !== null
                    ? null
                    : substr($part['content'], 0, self::MAX_VALUE_CHARS);
                $items[] = [self::inputName($part['name']), $val, $part['name']];
            }
            return ['query' => $queryFields, 'body_kind' => 'multipart', 'body_items' => $items, 'body_json' => []];
        }
        if (trim($body) === '') {
            return ['query' => $queryFields, 'body_kind' => 'empty', 'body_items' => [], 'body_json' => []];
        }
        $trimmed = ltrim($body);
        if (strncmp($trimmed, '{', 1) === 0) {
            $decoded = json_decode($body);
            if ($decoded instanceof \stdClass) {
                return [
                    'query' => $queryFields,
                    'body_kind' => 'json',
                    'body_items' => [],
                    'body_json' => json_decode($body, true) ?: [],
                ];
            }
            return ['query' => $queryFields, 'body_kind' => 'unparsed', 'body_items' => [], 'body_json' => []];
        }
        if (strpos($body, '=') !== false && !in_array($trimmed[0], ['[', '<', '-'], true) && preg_match('//u', $body) === 1) {
            return ['query' => $queryFields, 'body_kind' => 'form', 'body_items' => self::formFields($body), 'body_json' => []];
        }
        return ['query' => $queryFields, 'body_kind' => 'unparsed', 'body_items' => [], 'body_json' => []];
    }

    /**
     * @return array<int, array{0:string, 1:string, 2:string}>
     */
    private static function formFields(string $text): array
    {
        $items = [];
        foreach (explode('&', $text) as $part) {
            if ($part === '') {
                continue;
            }
            if (count($items) >= self::MAX_ITEMS) {
                break;
            }
            $eq = strpos($part, '=');
            if ($eq !== false) {
                $k = substr($part, 0, $eq);
                $v = substr($part, $eq + 1);
            } else {
                $k = $part;
                $v = '';
            }
            $items[] = [self::inputName(RcePolicy::decodeBytes($k, true)), RcePolicy::decodeBytes($v, true), $part];
        }
        return $items;
    }

    private static function kindAt(array $route, string $method, string $location, string $name): ?string
    {
        $upper = strtoupper($method);
        $locOwn = $route['location_types'][$upper] ?? ($upper === 'HEAD' ? ($route['location_types']['GET'] ?? null) : null);
        if (is_array($locOwn) && isset($locOwn[$location][$name])) {
            return $locOwn[$location][$name];
        }
        $methodOwn = $route['method_types'][$upper] ?? ($upper === 'HEAD' ? ($route['method_types']['GET'] ?? null) : null);
        if (is_array($methodOwn) && isset($methodOwn[$name])) {
            return $methodOwn[$name];
        }
        return $route['inputs'][$name] ?? null;
    }

    private static function canonicalInputName(array $route, string $name): string
    {
        if (isset($route['inputs'][$name])) {
            return $name;
        }
        foreach ($route['method_types'] as $types) {
            if (isset($types[$name])) {
                return $name;
            }
        }
        foreach ($route['location_types'] as $locs) {
            foreach ($locs as $types) {
                if (isset($types[$name])) {
                    return $name;
                }
            }
        }
        return '';
    }

    private static function routeReads(array $route, string $method, string $name): bool
    {
        $upper = strtoupper($method);
        $own = $route['by_method'][$upper] ?? ($upper === 'HEAD' ? ($route['by_method']['GET'] ?? null) : null);
        if (is_array($own)) {
            return isset($own[$name]);
        }
        return isset($route['inputs'][$name]);
    }

    private static function deepUnexpected(array $nested, array $allow, string $path, $value, int $depth): ?string
    {
        if ($depth >= self::MAX_NESTED_DEPTH || !is_array($value)) {
            return null;
        }
        if (self::isListArray($value)) {
            $itemPath = $path . '[]';
            foreach (array_slice($value, 0, 256) as $item) {
                if (is_array($item) && !self::isListArray($item)) {
                    if (isset($nested[$itemPath])) {
                        foreach ($item as $key => $_v) {
                            $key = (string) $key;
                            $candidate = $itemPath . '.' . $key;
                            if (!isset($nested[$itemPath][$key]) && !self::allowed($allow, $candidate)) {
                                return $candidate;
                            }
                        }
                    }
                    foreach ($item as $key => $child) {
                        $found = self::deepUnexpected($nested, $allow, $itemPath . '.' . $key, $child, $depth + 1);
                        if ($found !== null) {
                            return $found;
                        }
                    }
                }
            }
            return null;
        }
        foreach ($value as $key => $child) {
            $key = (string) $key;
            $childPath = $path . '.' . $key;
            if ($depth > 0 && isset($nested[$path]) && !isset($nested[$path][$key]) && !self::allowed($allow, $childPath)) {
                return $childPath;
            }
            $found = self::deepUnexpected($nested, $allow, $childPath, $child, $depth + 1);
            if ($found !== null) {
                return $found;
            }
        }
        return null;
    }

    /**
     * @return array{0:string, 1:string}|null
     */
    private static function bracketKey(string $raw): ?array
    {
        $eq = strpos($raw, '=');
        $keyPart = $eq === false ? $raw : substr($raw, 0, $eq);
        $key = RcePolicy::decodeBytes($keyPart, true);
        $open = strpos($key, '[');
        if ($open === false) {
            return null;
        }
        $top = substr($key, 0, $open);
        $rest = substr($key, $open + 1);
        $close = strpos($rest, ']');
        if ($close === false) {
            return null;
        }
        $inner = substr($rest, 0, $close);
        if ($top === '' || $inner === '') {
            return null;
        }
        return [$top, $inner];
    }

    private static function allowed(array $patterns, string $name): bool
    {
        foreach ($patterns as $pattern) {
            $pattern = (string) $pattern;
            if ($pattern !== '' && substr($pattern, -1) === '*') {
                $prefix = substr($pattern, 0, -1);
                if (strpos($name, $prefix) === 0) {
                    return true;
                }
            } elseif ($pattern === $name) {
                return true;
            }
        }
        return false;
    }

    private static function isStrictExempt(string $path, array $exemptPrefixes): bool
    {
        foreach ($exemptPrefixes as $prefix) {
            if ($prefix !== '' && strpos($path, $prefix) === 0) {
                return true;
            }
        }
        return false;
    }

    private static function segmentType(string $segment): ?string
    {
        $converter = null;
        if (strncmp($segment, '<', 1) === 0 && strpos($segment, ':') !== false) {
            $converter = explode(':', substr($segment, 1), 2)[0];
        } elseif (strncmp($segment, '{', 1) === 0 && substr($segment, -1) === '}' && strpos($segment, ':') !== false) {
            $inner = substr($segment, 1, -1);
            $converter = explode(':', $inner, 2)[1];
        }
        if (in_array($converter, ['int', 'float', 'uuid'], true)) {
            return $converter;
        }
        return null;
    }

    private static function inputName(string $name): string
    {
        $pos = strpos($name, '[');
        return $pos === false ? $name : substr($name, 0, $pos);
    }

    private static function textField(array $row, string $key): string
    {
        $v = $row[$key] ?? '';
        if (is_string($v)) {
            return $v;
        }
        if ($v === null) {
            return '';
        }
        return is_scalar($v) ? (string) $v : (json_encode($v) ?: '');
    }

    private static function isListArray(array $value): bool
    {
        if ($value === []) {
            return true;
        }
        return array_keys($value) === range(0, count($value) - 1);
    }
}
