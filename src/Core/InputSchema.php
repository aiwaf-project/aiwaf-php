<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Discovers routes and input schemas from Laravel, Symfony, or plain PHP projects.
 */
final class InputSchema
{
    /**
     * @return array<string, array<string, mixed>>
     */
    public static function discoverRoutes(string $rootPath, string $framework = 'auto'): array
    {
        $root = realpath($rootPath) ?: $rootPath;
        if (!is_dir($root)) {
            return [];
        }

        if ($framework === 'auto') {
            if (is_dir($root . '/routes') && file_exists($root . '/artisan')) {
                $framework = 'laravel';
            } elseif (is_dir($root . '/src') && (is_dir($root . '/config/routes') || file_exists($root . '/symfony.lock'))) {
                $framework = 'symfony';
            } else {
                $framework = 'php';
            }
        }

        $routes = [];
        if ($framework === 'laravel') {
            $routes = self::discoverLaravelRoutes($root);
        } elseif ($framework === 'symfony') {
            $routes = self::discoverSymfonyRoutes($root);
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
            foreach (LaravelRoutes::discover($root, $failed) as $route) {
                [$norm, $entry] = PathManifest::buildRouteEntry($route['path'], $route['methods'], $route['view']);
                self::mergeRouteEntry($routes, $norm, $entry);
            }
            // A file the parser couldn't read still gets the plain scan below, with a warning,
            // rather than leaving its routes out of the manifest.
            $scan = $failed;
            foreach ($failed as $file) {
                trigger_error('AIWAF: could not parse ' . $file . '; its routes were found by a plain scan, without group prefixes.', E_USER_WARNING);
            }
        }
        // Without php-parser, a plain scan of route files that knows only the /api prefix.
        foreach ($scan as $file) {
            $code = @file_get_contents($file);
            if ($code === false) {
                continue;
            }
            $prefix = basename($file) === 'api.php' ? '/api' : '';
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
                    $view = self::extractTargetView($target);
                    [$norm, $entry] = PathManifest::buildRouteEntry($rawPath, $methods, $view);
                    self::mergeRouteEntry($routes, $norm, $entry);
                }
            }
        }
        return $routes;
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
            if ($code === false || strpos($code, '#[Route') === false) {
                continue;
            }
            $className = '';
            if (preg_match('/\bclass\s+([A-Za-z0-9_]+)/', $code, $cm) === 1) {
                $className = $cm[1];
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
                    if (preg_match('/methods\s*:\s*\[([^\]]+)\]/i', $attrs, $mm) === 1) {
                        preg_match_all('/[\'"]([A-Za-z]+)[\'"]/', $mm[1], $mList);
                        $methods = array_map('strtoupper', $mList[1] ?? []);
                    }
                    if ($methods === []) {
                        $methods = ['GET'];
                    }
                    $view = $className !== '' ? $className . '::' . $fn : $fn;
                    [$norm, $entry] = PathManifest::buildRouteEntry($rawPath, $methods, $view);
                    self::mergeRouteEntry($routes, $norm, $entry);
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
            self::mergeRouteEntry($routes, $norm, $entry);
        }
        return $routes;
    }

    private static function extractTargetView(string $target): string
    {
        if (preg_match('/([A-Za-z0-9_\\\\]+)::class\s*,\s*[\'"]([A-Za-z0-9_]+)[\'"]/', $target, $m) === 1) {
            $parts = explode('\\', $m[1]);
            return end($parts) . '::' . $m[2];
        }
        if (preg_match('/[\'"]([A-Za-z0-9_\\\\]+@[A-Za-z0-9_]+)[\'"]/', $target, $m) === 1) {
            return str_replace('@', '::', $m[1]);
        }
        return '';
    }

    private static function mergeRouteEntry(array &$routes, string $path, array $entry): void
    {
        if (!isset($routes[$path])) {
            $routes[$path] = $entry;
            return;
        }
        $routes[$path]['methods'] = array_values(array_unique(array_merge(
            (array) ($routes[$path]['methods'] ?? []),
            (array) ($entry['methods'] ?? [])
        )));
        sort($routes[$path]['methods']);
        if (!empty($entry['view']) && empty($routes[$path]['view'])) {
            $routes[$path]['view'] = $entry['view'];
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
        $byView = [];
        foreach ((array) ($astReport['inputs'] ?? []) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $fn = (string) ($item['function'] ?? '');
            if ($fn !== '') {
                $byView[strtolower($fn)] = $item;
            }
        }

        foreach ($routes as $path => &$entry) {
            $view = strtolower((string) ($entry['view'] ?? ''));
            $schema = null;
            if ($view !== '') {
                $schema = $byView[$view] ?? null;
                if ($schema === null) {
                    $shortView = strpos($view, '\\') !== false ? substr($view, strrpos($view, '\\') + 1) : $view;
                    $schema = $byView[$shortView] ?? null;
                }
            }
            if ($schema !== null) {
                if ($schema['has_inputs'] ?? true) {
                    $entry['inputs'] = (array) ($schema['inputs'] ?? []);
                    $entry['inputs_complete'] = (bool) ($schema['inputs_complete'] ?? true);
                    $entry['inputs_incomplete'] = (array) ($schema['inputs_incomplete'] ?? []);
                    $entry['inputs_types_by_location'] = (array) ($schema['inputs_types_by_location'] ?? []);
                    $entry['inputs_nested'] = (array) ($schema['inputs_nested'] ?? []);
                }
                if (!empty($schema['inferred_methods']) && is_array($schema['inferred_methods'])) {
                    $entry['inferred_methods'] = $schema['inferred_methods'];
                }
                if (!empty($schema['request_declarations']) && is_array($schema['request_declarations'])) {
                    $entry['request_declarations'] = $schema['request_declarations'];
                }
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
}
