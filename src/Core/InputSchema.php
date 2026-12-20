<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Discovers routes and input schemas from Laravel, Symfony, or plain PHP projects.
 */
final class InputSchema
{
    /** @var array<int, string> */
    private static array $warnings = [];

    /**
     * What the last discoverRoutes() call couldn't read, for init to show: route files that
     * didn't parse, and routing set up in code (withRouting(using: ...)) that only the running
     * app can resolve.
     *
     * @return array<int, string>
     */
    public static function discoveryWarnings(): array
    {
        return self::$warnings;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public static function discoverRoutes(string $rootPath, string $framework = 'auto'): array
    {
        self::$warnings = [];
        $root = realpath($rootPath) ?: $rootPath;
        if (!is_dir($root)) {
            return [];
        }

        if ($framework === 'auto') {
            $framework = self::detectFramework($root);
        }

        $routes = [];
        if ($framework === 'laravel') {
            $routes = self::discoverLaravelRoutes($root);
        } elseif ($framework === 'symfony') {
            $routes = self::discoverSymfonyRoutes($root);
        } elseif ($framework === 'wordpress') {
            $routes = self::discoverWordPressRoutes($root);
        } else {
            // Try framework files if present, then plain PHP entry scripts.
            $routes = array_merge(
                self::discoverLaravelRoutes($root),
                self::discoverSymfonyRoutes($root),
                self::discoverPlainPhpRoutes($root)
            );
        }

        return $routes;
    }

    public static function detectFramework(string $root): string
    {
        if (is_dir($root . '/routes') && (is_file($root . '/artisan') || (glob($root . '/routes/*.php') ?: []) !== [])) {
            return 'laravel';
        }
        if (is_dir($root . '/src') && (is_dir($root . '/config/routes') || is_file($root . '/symfony.lock'))) {
            return 'symfony';
        }
        return self::looksLikeWordPress($root) ? 'wordpress' : 'php';
    }

    private static function looksLikeWordPress(string $root): bool
    {
        if (is_file($root . '/wp-load.php') || is_dir($root . '/wp-content')
            || (is_file($root . '/functions.php') && is_file($root . '/style.css'))) {
            return true;
        }
        foreach (glob($root . '/*.php') ?: [] as $file) {
            $header = @file_get_contents($file, false, null, 0, 8192);
            if (is_string($header) && preg_match('/Plugin Name\s*:/i', $header) === 1) {
                return true;
            }
        }
        return false;
    }

    /** Discover literal register_rest_route() registrations in a plugin or theme source tree. */
    private static function discoverWordPressRoutes(string $root): array
    {
        if (!class_exists(\PhpParser\ParserFactory::class)) {
            return [];
        }
        $factory = new \PhpParser\ParserFactory();
        $parser = method_exists($factory, 'createForNewestSupportedVersion')
            ? $factory->createForNewestSupportedVersion()
            : $factory->create(\PhpParser\ParserFactory::PREFER_PHP7);
        $routes = [];
        $iterator = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            static fn (\SplFileInfo $item): bool => !$item->isDir() || !in_array($item->getFilename(), ['vendor', 'node_modules', 'tests', '.git'], true)
        ));
        $finder = new \PhpParser\NodeFinder();
        foreach ($iterator as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile() || !str_ends_with(strtolower($file->getFilename()), '.php')) {
                continue;
            }
            $code = @file_get_contents($file->getPathname());
            if (!is_string($code) || !str_contains($code, 'register_rest_route')) {
                continue;
            }
            try {
                $stmts = $parser->parse($code);
            } catch (\Throwable $error) {
                self::$warnings[] = 'Could not parse ' . $file->getPathname() . '; WordPress REST routes in it were skipped.';
                continue;
            }
            if (!is_array($stmts)) {
                continue;
            }
            $imports = self::importsOf($code);
            foreach ($finder->findInstanceOf($stmts, \PhpParser\Node\Expr\FuncCall::class) as $call) {
                if (!$call->name instanceof \PhpParser\Node\Name || strtolower($call->name->getLast()) !== 'register_rest_route') {
                    continue;
                }
                $args = $call->getArgs();
                if (count($args) < 3 || !$args[0]->value instanceof \PhpParser\Node\Scalar\String_
                    || !$args[1]->value instanceof \PhpParser\Node\Scalar\String_ || !$args[2]->value instanceof \PhpParser\Node\Expr\Array_) {
                    self::$warnings[] = 'Could not statically resolve a WordPress REST route in ' . $file->getPathname() . ':' . $call->getStartLine();
                    continue;
                }
                $namespace = trim($args[0]->value->value, '/');
                $route = trim($args[1]->value->value, '/');
                $route = preg_replace('/\(\?P<([A-Za-z_][A-Za-z0-9_]*)>[^)]*\)/', '{$1}', $route) ?? $route;
                $path = '/wp-json/' . $namespace . ($route !== '' ? '/' . $route : '');
                $configs = $args[2]->value->items;
                $isList = isset($configs[0]) && $configs[0]?->key === null;
                $options = $isList ? array_map(static fn ($item) => $item?->value, $configs) : [$args[2]->value];
                foreach ($options as $option) {
                    if (!$option instanceof \PhpParser\Node\Expr\Array_) {
                        continue;
                    }
                    $methods = [];
                    $view = '';
                    foreach ($option->items as $item) {
                        if ($item === null || !$item->key instanceof \PhpParser\Node\Scalar\String_) {
                            continue;
                        }
                        if ($item->key->value === 'methods') {
                            $methods = self::wordPressMethods($item->value);
                        } elseif ($item->key->value === 'callback') {
                            $view = self::wordPressCallback($item->value, $imports);
                        }
                    }
                    $inferred = $methods === [];
                    if ($inferred) {
                        $methods = PathManifest::ALL_METHODS;
                    }
                    [$norm, $entry] = PathManifest::buildRouteEntry($path, $methods, $view);
                    if ($inferred) {
                        $entry['methods_inferred'] = true;
                    }
                    self::mergeRouteEntry($routes, $norm, $entry);
                }
            }
        }
        return $routes;
    }

    /** @return array<int, string> */
    private static function wordPressMethods(\PhpParser\Node\Expr $value): array
    {
        if ($value instanceof \PhpParser\Node\Expr\Array_) {
            $methods = [];
            foreach ($value->items as $item) {
                if ($item !== null) {
                    $methods = array_merge($methods, self::wordPressMethods($item->value));
                }
            }
            return array_values(array_unique($methods));
        }
        if ($value instanceof \PhpParser\Node\Expr\ClassConstFetch && $value->name instanceof \PhpParser\Node\Identifier) {
            return match (strtoupper($value->name->toString())) {
                'READABLE' => ['GET'], 'CREATABLE' => ['POST'],
                'EDITABLE' => ['POST', 'PUT', 'PATCH'], 'DELETABLE' => ['DELETE'],
                'ALLMETHODS' => PathManifest::ALL_METHODS,
                default => [],
            };
        }
        if ($value instanceof \PhpParser\Node\Scalar\String_) {
            return array_values(array_filter(array_map('strtoupper', preg_split('/[\s,|]+/', $value->value) ?: [])));
        }
        return [];
    }

    /** @param array<string, string> $imports */
    private static function wordPressCallback(\PhpParser\Node\Expr $value, array $imports): string
    {
        if ($value instanceof \PhpParser\Node\Scalar\String_) {
            return str_replace('@', '::', $value->value);
        }
        if (!$value instanceof \PhpParser\Node\Expr\Array_ || count($value->items) < 2) {
            return '';
        }
        $class = $value->items[0]?->value;
        $method = $value->items[1]?->value;
        if (!$method instanceof \PhpParser\Node\Scalar\String_) {
            return '';
        }
        if ($class instanceof \PhpParser\Node\Expr\ClassConstFetch && $class->class instanceof \PhpParser\Node\Name) {
            $raw = $class->class->toString();
            $parts = explode('\\', $raw);
            $first = strtolower(array_shift($parts));
            $resolved = isset($imports[$first]) ? $imports[$first] . ($parts !== [] ? '\\' . implode('\\', $parts) : '') : $raw;
            return ltrim($resolved, '\\') . '::' . $method->value;
        }
        return '';
    }

    /** Read Symfony's registered routes, including YAML/PHP configuration and service routes. */
    public static function discoverSymfonyRouter(object $router): array
    {
        if (!method_exists($router, 'getRouteCollection')) {
            return [];
        }
        $collection = $router->getRouteCollection();
        if (!is_object($collection) || !method_exists($collection, 'all')) {
            return [];
        }
        $routes = [];
        foreach ($collection->all() as $route) {
            if (!is_object($route) || !method_exists($route, 'getPath') || !method_exists($route, 'getMethods')) {
                continue;
            }
            $path = (string) $route->getPath();
            $declared = array_values(array_filter(array_map('strval', (array) $route->getMethods())));
            $methods = $declared === [] ? PathManifest::ALL_METHODS : $declared;
            $view = method_exists($route, 'getDefault') ? $route->getDefault('_controller') : '';
            if (!is_string($view)) {
                $view = '';
            }
            $view = str_replace('@', '::', ltrim($view, '\\'));
            [$norm, $entry] = PathManifest::buildRouteEntry($path, $methods, $view);
            $host = method_exists($route, 'getHost') ? (string) $route->getHost() : '';
            $entry['handlers'] = PathManifest::addHandler([], $host, $methods, $view);
            self::mergeRouteEntry($routes, $norm, $entry);
        }
        return $routes;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function discoverLaravelRoutes(string $root): array
    {
        $routesDir = $root . '/routes';
        if (!is_dir($routesDir)) {
            return [];
        }
        $routes = [];
        $scan = glob($routesDir . '/*.php') ?: [];
        if (class_exists(\PhpParser\ParserFactory::class)) {
            // Prefixes, groups, chained and resource routes, as Laravel registers them.
            foreach (LaravelRoutes::discover($root, $failed, $unresolved) as $route) {
                [$norm, $entry] = PathManifest::buildRouteEntry($route['path'], $route['methods'], $route['view']);
                $entry['handlers'] = $route['handlers'] ?? [];
                self::mergeRouteEntry($routes, $norm, $entry);
            }
            // A file the parser couldn't read still gets the plain scan below, with a warning,
            // rather than leaving its routes out of the manifest.
            $scan = $failed;
            foreach ($failed as $file) {
                self::$warnings[] = 'Could not parse ' . $file . '; its routes were found by a plain scan, without group prefixes.';
            }
            foreach ($unresolved as $what) {
                self::$warnings[] = ucfirst($what) . '. Run `php artisan aiwaf:init` instead: it reads the routes from Laravel itself.';
            }
        }
        // Without php-parser, a plain scan of route files that knows only the /api prefix.
        foreach ($scan as $file) {
            $code = @file_get_contents($file);
            if ($code === false) {
                continue;
            }
            $prefix = basename($file) === 'api.php' ? '/api' : '';
            $imports = self::importsOf($code);
            if (preg_match_all(
                '/Route::(get|post|put|patch|delete|options|any)\s*\(\s*[\'"]([^\'"]+)[\'"]\s*,\s*([^;]+)\)/i',
                $code,
                $matches,
                PREG_SET_ORDER
            ) > 0) {
                foreach ($matches as $m) {
                    $method = strtoupper($m[1]);
                    $methods = $method === 'ANY' ? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] : [$method];
                    $rawPath = $prefix . '/' . ltrim($m[2], '/');
                    $target = trim($m[3]);
                    $view = self::extractTargetView($target, $imports);
                    [$norm, $entry] = PathManifest::buildRouteEntry($rawPath, $methods, $view);
                    self::mergeRouteEntry($routes, $norm, $entry);
                }
            }
        }
        return $routes;
    }

    /**
     * The class imports of a file read without a parser: lowercased alias => qualified name.
     *
     * @return array<string, string>
     */
    private static function importsOf(string $code): array
    {
        $imports = [];
        if (preg_match_all('/^\s*use\s+\\\\?([A-Za-z0-9_\\\\]+)(?:\s+as\s+([A-Za-z0-9_]+))?\s*;/m', $code, $uses, PREG_SET_ORDER) > 0) {
            foreach ($uses as $use) {
                $parts = explode('\\', $use[1]);
                $imports[strtolower(($use[2] ?? '') !== '' ? $use[2] : end($parts))] = $use[1];
            }
        }
        // Group imports: use App\Http\Controllers\{OrderController, Admin\UserController as Users};
        if (preg_match_all('/^\s*use\s+\\\\?([A-Za-z0-9_\\\\]+)\\\\\{([^}]*)\}\s*;/m', $code, $groups, PREG_SET_ORDER) > 0) {
            foreach ($groups as $group) {
                foreach (explode(',', $group[2]) as $member) {
                    if (preg_match('/^\s*([A-Za-z0-9_\\\\]+)(?:\s+as\s+([A-Za-z0-9_]+))?\s*$/', $member, $mm) === 1) {
                        $parts = explode('\\', $mm[1]);
                        $imports[strtolower(($mm[2] ?? '') !== '' ? $mm[2] : end($parts))] = $group[1] . '\\' . $mm[1];
                    }
                }
            }
        }
        return $imports;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function discoverSymfonyRoutes(string $root): array
    {
        $routes = [];
        $srcDir = is_dir($root . '/src') ? $root . '/src' : $root;
        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($srcDir, \FilesystemIterator::SKIP_DOTS)
        );
        foreach ($it as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile() || substr($file->getFilename(), -4) !== '.php') {
                continue;
            }
            $code = @file_get_contents($file->getPathname());
            if ($code === false || strpos($code, '#[') === false) {
                continue;
            }
            if (class_exists(\PhpParser\ParserFactory::class)) {
                try {
                    $factory = new \PhpParser\ParserFactory();
                    $parser = method_exists($factory, 'createForNewestSupportedVersion')
                        ? $factory->createForNewestSupportedVersion()
                        : $factory->create(\PhpParser\ParserFactory::PREFER_PHP7);
                    $stmts = $parser->parse($code);
                    if (is_array($stmts)) {
                        self::symfonyAstRoutes($stmts, $routes);
                        continue;
                    }
                } catch (\Throwable $error) {
                    self::$warnings[] = 'Could not parse ' . $file->getPathname() . '; Symfony routes were found by a plain scan.';
                }
            }
            $className = '';
            if (preg_match('/\bclass\s+([A-Za-z0-9_]+)/', $code, $cm) === 1) {
                $className = $cm[1];
                // Qualified, as the audit names the action: App\Controller\OrderController.
                if (preg_match('/^\s*namespace\s+([A-Za-z0-9_\\\\]+)\s*;/m', $code, $nm) === 1) {
                    $className = $nm[1] . '\\' . $className;
                }
            }
            if (preg_match_all(
                '/#\[Route\(\s*[\'"]([^\'"]+)[\'"]([^\)]*)\)\]\s*(?:public\s+)?function\s+([A-Za-z0-9_]+)/s',
                $code,
                $matches,
                PREG_SET_ORDER
            ) > 0) {
                foreach ($matches as $m) {
                    $rawPath = $m[1];
                    $attrs = $m[2];
                    $fn = $m[3];
                    $methods = [];
                    $declaredMethods = preg_match('/methods\s*:\s*\[([^\]]+)\]/i', $attrs, $mm) === 1;
                    if ($declaredMethods) {
                        preg_match_all('/[\'"]([A-Za-z]+)[\'"]/', $mm[1], $mList);
                        $methods = array_map('strtoupper', $mList[1] ?? []);
                    }
                    if ($methods === []) {
                        $methods = PathManifest::ALL_METHODS;
                    }
                    $view = $className !== '' ? $className . '::' . $fn : $fn;
                    [$norm, $entry] = PathManifest::buildRouteEntry($rawPath, $methods, $view);
                    self::mergeRouteEntry($routes, $norm, $entry);
                }
            }
        }
        return $routes;
    }

    /** @param array<int, \PhpParser\Node> $stmts @param array<string, array<string, mixed>> $routes */
    private static function symfonyAstRoutes(array $stmts, array &$routes): bool
    {
        $found = false;
        $walk = static function (array $nodes, string $namespace) use (&$walk, &$routes, &$found): void {
            foreach ($nodes as $node) {
                if ($node instanceof \PhpParser\Node\Stmt\Namespace_) {
                    $walk($node->stmts ?? [], $node->name?->toString() ?? '');
                    continue;
                }
                if (!$node instanceof \PhpParser\Node\Stmt\Class_ || $node->name === null) {
                    continue;
                }
                $class = ($namespace !== '' ? $namespace . '\\' : '') . $node->name->toString();
                $prefixes = self::symfonyRouteAttributes($node->attrGroups);
                $hasMethodRoutes = false;
                foreach ($node->getMethods() as $method) {
                    foreach (self::symfonyRouteAttributes($method->attrGroups) as $route) {
                        $hasMethodRoutes = true;
                        $prefix = $prefixes[0]['path'] ?? '';
                        $path = '/' . trim($prefix . '/' . ltrim($route['path'], '/'), '/');
                        $declared = $route['methods'] !== [];
                        $methods = $declared ? $route['methods'] : ($prefixes[0]['methods'] ?? []);
                        if ($methods === []) {
                            $methods = PathManifest::ALL_METHODS;
                        }
                        [$norm, $entry] = PathManifest::buildRouteEntry($path, $methods, $class . '::' . $method->name->toString());
                        self::mergeRouteEntry($routes, $norm, $entry);
                        $found = true;
                    }
                }
                if (!$hasMethodRoutes && $prefixes !== []) {
                    foreach ($node->getMethods() as $method) {
                        if (strtolower($method->name->toString()) !== '__invoke') {
                            continue;
                        }
                        foreach ($prefixes as $route) {
                            $methods = $route['methods'] !== [] ? $route['methods'] : PathManifest::ALL_METHODS;
                            [$norm, $entry] = PathManifest::buildRouteEntry($route['path'], $methods, $class . '::__invoke');
                            self::mergeRouteEntry($routes, $norm, $entry);
                            $found = true;
                        }
                    }
                }
            }
        };
        $walk($stmts, '');
        return $found;
    }

    /** @param array<int, \PhpParser\Node\AttributeGroup> $groups @return array<int, array{path:string, methods:array<int, string>}> */
    private static function symfonyRouteAttributes(array $groups): array
    {
        $routes = [];
        foreach ($groups as $group) {
            foreach ($group->attrs as $attribute) {
                if (strtolower($attribute->name->getLast()) !== 'route') {
                    continue;
                }
                $path = '';
                $methods = [];
                foreach ($attribute->args as $arg) {
                    $name = $arg->name?->toString();
                    if (($name === null || $name === 'path') && $arg->value instanceof \PhpParser\Node\Scalar\String_) {
                        $path = $arg->value->value;
                    } elseif ($name === 'methods' && $arg->value instanceof \PhpParser\Node\Expr\Array_) {
                        foreach ($arg->value->items as $item) {
                            if ($item !== null && $item->value instanceof \PhpParser\Node\Scalar\String_) {
                                $methods[] = strtoupper($item->value->value);
                            }
                        }
                    }
                }
                if ($path !== '') {
                    $routes[] = ['path' => $path, 'methods' => $methods];
                }
            }
        }
        return $routes;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function discoverPlainPhpRoutes(string $root): array
    {
        $routes = [];
        $candidates = array_merge(
            glob($root . '/*.php') ?: [],
            glob($root . '/public/*.php') ?: []
        );
        foreach ($candidates as $file) {
            $base = basename($file);
            if ($base === 'setup.php' || $base === 'aiwaf_loader.php') {
                continue;
            }
            $rel = '/' . ltrim(str_replace($root, '', $file), DIRECTORY_SEPARATOR);
            [$norm, $entry] = PathManifest::buildRouteEntry($rel, ['GET', 'POST'], $base);
            $entry['methods_inferred'] = true;
            self::mergeRouteEntry($routes, $norm, $entry);
        }
        return $routes;
    }

    /** @param array<string, string> $imports */
    private static function extractTargetView(string $target, array $imports = []): string
    {
        if (preg_match('/(\\\\?[A-Za-z0-9_\\\\]+)::class\s*,\s*[\'"]([A-Za-z0-9_]+)[\'"]/', $target, $m) === 1) {
            $class = $m[1];
            if ($class[0] !== '\\') {
                // Resolve an imported name or alias, as PHP does: by its first segment.
                $parts = explode('\\', $class);
                $first = strtolower(array_shift($parts));
                if (isset($imports[$first])) {
                    $class = implode('\\', array_merge([$imports[$first]], $parts));
                }
            }
            return ltrim($class, '\\') . '::' . $m[2];
        }
        if (preg_match('/[\'"]\\\\?([A-Za-z0-9_\\\\]+@[A-Za-z0-9_]+)[\'"]/', $target, $m) === 1) {
            return str_replace('@', '::', $m[1]);
        }
        return '';
    }

    private static function mergeRouteEntry(array &$routes, string $path, array $entry): void
    {
        // Each handler of the path (host, methods, controller action) is kept, so a GET and a POST
        // served by different actions keep their own input schemas.
        $handlers = isset($entry['handlers']) && is_array($entry['handlers'])
            ? $entry['handlers']
            : PathManifest::addHandler([], '', (array) ($entry['methods'] ?? []), (string) ($entry['view'] ?? ''));
        if (!isset($routes[$path])) {
            $entry['handlers'] = $handlers;
            $routes[$path] = $entry;
            return;
        }
        if (!empty($entry['methods_inferred'])) {
            $routes[$path]['methods_inferred'] = true;
        }
        $routes[$path]['methods'] = array_values(array_unique(array_merge(
            (array) ($routes[$path]['methods'] ?? []),
            (array) ($entry['methods'] ?? [])
        )));
        sort($routes[$path]['methods']);
        if (!empty($entry['view']) && empty($routes[$path]['view'])) {
            $routes[$path]['view'] = $entry['view'];
        }
        foreach ($handlers as $handler) {
            $routes[$path]['handlers'] = PathManifest::addHandler(
                (array) ($routes[$path]['handlers'] ?? []),
                (string) ($handler['host'] ?? ''),
                (array) ($handler['methods'] ?? []),
                (string) ($handler['view'] ?? '')
            );
        }
    }

    /**
     * Enrich discovered route entries with AST-derived input schemas (including FormRequest rules).
     *
     * @param array<string, array<string, mixed>> $routes
     * @param array<string, mixed> $astReport Output of InjectionAnalysis::analyzePath()
     * @return array<string, array<string, mixed>>
     */
    public static function enrichRoutesWithAst(array $routes, array $astReport): array
    {
        $byShort = [];
        $byQualified = [];
        foreach ((array) ($astReport['inputs'] ?? []) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $fn = strtolower((string) ($item['function'] ?? ''));
            if ($fn !== '') {
                $byShort[$fn][] = $item;
            }
            $qualified = strtolower(ltrim((string) ($item['qualified'] ?? ''), '\\'));
            if ($qualified !== '') {
                $byQualified[$qualified] = $item;
            }
        }

        $schemaFor = static function (string $view) use ($byShort, $byQualified): ?array {
            $view = strtolower(ltrim($view, '\\'));
            if ($view === '') {
                return null;
            }
            if (strpos($view, '\\') !== false && $byQualified !== []) {
                // A qualified action is matched by its qualified name only: a short-name match
                // could be another controller with the same name in another namespace.
                if (isset($byQualified[$view])) {
                    return $byQualified[$view];
                }
                // A view relative to a route namespace (Admin\OrderController::store under
                // RouteServiceProvider's $namespace): the one audited action it ends.
                $ends = array_values(array_filter(array_keys($byQualified), static function (string $q) use ($view): bool {
                    return substr($q, -strlen($view) - 1) === '\\' . $view;
                }));
                return count($ends) === 1 ? $byQualified[$ends[0]] : null;
            }
            $short = PathManifest::shortView($view);
            // A short name shared by several audited actions can't say whose schema this is.
            return count($byShort[$short] ?? []) === 1 ? $byShort[$short][0] : null;
        };

        foreach ($routes as $path => &$entry) {
            if (PathManifest::hasSeparateHandlers($entry)) {
                // Several handlers: each gets its own action's schema, and the route none.
                foreach (PathManifest::HANDLER_SCHEMA_FIELDS as $field) {
                    unset($entry[$field]);
                }
                foreach ($entry['handlers'] as &$handler) {
                    $schema = $schemaFor((string) ($handler['view'] ?? ''));
                    if ($schema !== null) {
                        self::applySchema($handler, $schema);
                        if (!empty($handler['methods_inferred'])) {
                            $entry['methods_inferred'] = true;
                        }
                    }
                }
                unset($handler);
                continue;
            }
            $schema = $schemaFor((string) ($entry['view'] ?? ''));
            if ($schema !== null) {
                self::applySchema($entry, $schema);
            } elseif (empty($entry['methods'])) {
                // A guess from words in the path is a hint only. Writing it to 'methods' would make
                // runtime method validation reject GET on pages like /blog/post/hello or /user/edit.php.
                $hinted = MethodInference::hintedMethodsFromPath((string) $path);
                if ($hinted !== []) {
                    $entry['inferred_methods'] = $hinted;
                }
            }
        }
        unset($entry);

        return $routes;
    }

    /** An audited action's input schema, written onto a route or one of its handlers. */
    private static function applySchema(array &$target, array $schema): void
    {
        if ($schema['has_inputs'] ?? true) {
            $target['inputs'] = (array) ($schema['inputs'] ?? []);
            $target['inputs_complete'] = (bool) ($schema['inputs_complete'] ?? true);
            $target['inputs_incomplete'] = (array) ($schema['inputs_incomplete'] ?? []);
            $target['inputs_types_by_location'] = (array) ($schema['inputs_types_by_location'] ?? []);
            $target['inputs_nested'] = (array) ($schema['inputs_nested'] ?? []);
        }
        if (!empty($schema['inferred_methods']) && is_array($schema['inferred_methods'])) {
            $target['inferred_methods'] = $schema['inferred_methods'];
            $target['methods_inferred'] = true;
        }
        if (!empty($schema['request_declarations']) && is_array($schema['request_declarations'])) {
            $target['request_declarations'] = $schema['request_declarations'];
        }
    }
}
