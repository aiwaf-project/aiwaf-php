<?php

declare(strict_types=1);

namespace AIWAF\Core;

use AIWAF\Config;
use AIWAF\DynamicKeywordManager;
use AIWAF\IPBlocker;

/**
 * Runtime rule counters, training telemetry, and diagnostic reporting.
 */
final class Telemetry
{
    /** @var array<string, int> */
    private static array $ruleCounts = [];

    public static function countRuntimeRule(string $rule, string $framework = 'php', string $mode = 'block'): void
    {
        $key = $framework . ':' . $rule;
        self::$ruleCounts[$key] = (self::$ruleCounts[$key] ?? 0) + 1;
        TelemetryHook::countRuntimeRule($rule, $framework, $mode);
    }

    /**
     * @return array<string, int>
     */
    public static function getRuntimeRuleCounts(): array
    {
        return self::$ruleCounts;
    }

    public static function resetRuntimeRuleCounts(): void
    {
        self::$ruleCounts = [];
    }

    /**
     * @return array<string, mixed>
     */
    /**
     * Settings that are valid but probably not what was meant.
     *
     * @return array<int, string>
     */
    public static function warnings(RuntimeConfig $config): array
    {
        $warnings = [];
        $rateBackend = strtolower((string) $config->get('rate_limiting.backend', 'memory'));
        if ((bool) $config->get('rate_limiting.enabled', true) && ($rateBackend === '' || $rateBackend === 'memory')) {
            $warnings[] = 'Rate limiting uses the memory backend, which keeps counts per PHP process. Under PHP-FPM, '
                . 'CGI or mod_php no limit is ever reached; set AIWAF_RATE_LIMIT_BACKEND to db, redis or apcu. '
                . 'It only works in long-running servers such as Swoole, RoadRunner or Octane.';
        }
        return array_merge($warnings, $config->environmentWarnings());
    }

    public static function diagnose(?RuntimeConfig $config = null): array
    {
        $config = $config ?? Config::toRuntimeConfig();
        $manifestPath = (string) $config->get('manifest_path', PathManifest::DEFAULT_MANIFEST_PATH);
        $manifest = PathManifest::loadManifest($manifestPath);
        $modelPath = ModelStorage::path();
        try {
            $modelStorage = ModelStorage::mode();
            $modelExists = ModelStorage::exists($config);
        } catch (\Throwable $error) {
            $modelStorage = 'invalid';
            $modelExists = false;
        }

        return [
            'profile' => $config->get('profile', 'balanced'),
            'validation_errors' => $config->validate(),
            'warnings' => self::warnings($config),
            'storage_backend' => $config->get('storage.backend', 'memory'),
            'rate_limit_backend' => $config->get('rate_limiting.backend', 'memory'),
            'sql_injection_mode' => $config->get('ip_keyword_block.sql_injection_mode', 'block'),
            'injection_risk_mode' => $config->get('injection_risk.mode', 'block'),
            'route_schema_mode' => $config->get('route_schema.mode', 'monitor'),
            'strict_inputs' => (bool) $config->get('route_schema.strict_inputs', false),
            'manifest' => [
                'path' => $manifestPath,
                'exists' => is_file(PathManifest::resolvePath($manifestPath)),
                // False for a file that isn't valid JSON or is over 2 MB: AIWAF runs without it.
                'readable' => $manifest !== null,
                'framework' => $manifest['framework'] ?? null,
                'routes_count' => is_array($manifest['routes'] ?? null) ? count($manifest['routes']) : 0,
                'policy_hash' => $manifest['policy_hash'] ?? null,
            ],
            'model' => [
                'path' => $modelPath,
                'storage' => $modelStorage,
                'exists' => $modelExists,
                'size_bytes' => $modelStorage === 'file' && $modelExists ? filesize($modelPath) : 0,
            ],
            'blocked_ips_count' => count(IPBlocker::getBlockedIps()),
            'dynamic_keywords_count' => count(DynamicKeywordManager::getKeywords()),
            'runtime_rule_counts' => self::$ruleCounts,
            'php_extensions' => [
                'pdo_sqlite' => extension_loaded('pdo_sqlite'),
                'redis' => class_exists(\Redis::class),
                'apcu' => function_exists('apcu_enabled') && apcu_enabled(),
                'zlib' => extension_loaded('zlib'),
            ],
        ];
    }
}
