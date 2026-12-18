<?php

namespace AIWAF\Core;

class PathManifest
{
    const SCHEMA_VERSION = "1.0";
    const DEFAULT_MANIFEST_PATH = ".aiwaf/paths.json";

    public static function loadManifest(string $manifestPath = self::DEFAULT_MANIFEST_PATH): ?array
    {
        $manifestPath = self::resolvePath($manifestPath);
        if (!is_file($manifestPath) || filesize($manifestPath) > 2097152) {
            return null;
        }
        $manifest = json_decode((string) file_get_contents($manifestPath), true);
        return is_array($manifest) ? $manifest : null;
    }

    /**
     * A relative path is looked up in the current folder, then in the project root. `init` runs
     * from the project root, while web requests usually run from public/, so a relative path
     * written by `init` would otherwise never be found.
     */
    public static function resolvePath(string $manifestPath): string
    {
        $isAbsolute = $manifestPath === '' || $manifestPath[0] === '/' || $manifestPath[0] === '\\'
            || preg_match('#^[A-Za-z]:[/\\\\]#', $manifestPath) === 1;
        if ($isAbsolute || is_file($manifestPath)) {
            return $manifestPath;
        }
        $fromRoot = Paths::projectRoot() . '/' . $manifestPath;
        return is_file($fromRoot) ? $fromRoot : $manifestPath;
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
            if (preg_match($compiled['pattern'], $path) === 1) {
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
            'methods', 'implicit_methods', 'protections', 'injection_risks', 'inputs',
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
        if (!is_dir($dir) && !mkdir($dir, 0777, true) && !is_dir($dir)) {
            throw new \RuntimeException('Unable to create manifest directory: ' . $dir);
        }
        $json = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        $tmp = $dir . DIRECTORY_SEPARATOR . '.' . basename($outputPath) . '.' . bin2hex(random_bytes(6)) . '.tmp';
        if (file_put_contents($tmp, $json, LOCK_EX) === false || !@rename($tmp, $outputPath)) {
            @unlink($tmp);
            throw new \RuntimeException('Unable to write manifest: ' . $outputPath);
        }
        return $outputPath;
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
        $fn = (string) ($entry['function'] ?? '');
        $file = (string) ($entry['file'] ?? '');
        $matches = [];
        foreach ($routes as $path => $data) {
            if (!is_array($data)) {
                continue;
            }
            $view = (string) ($data['view'] ?? '');
            if ($view !== '' && ($view === $fn || $view === basename($file) || strpos($fn, $view) !== false)) {
                $matches[] = (string) $path;
            }
        }
        return $matches;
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
