<?php
namespace AIWAF;

use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\Defaults;

class Config
{
    public static $exemptPaths = Defaults::EXEMPT_PATHS;
    public static $knownPaths = [];
    public static $rateLimitPerMinute = 60;
    public static $keywordDetectionThreshold = 5;
    public static $uuidTamperThreshold = 3;
    public static $aiAnomalyThreshold = 0.65;
    /** @deprecated Paths are resolved by \AIWAF\Core\Paths; these name the in-repository defaults. */
    public const FEATURE_LOG = __DIR__ . '/../resources/request_features.csv';

    public const BLOCKED_IPS_PATH = __DIR__ . '/../resources/blocked_ips.json';
    public const DYNAMIC_KEYWORDS_PATH = __DIR__ . '/../resources/dynamic_keywords.json';
    public const HEADER_MIN_SCORE = 3;
    public const REQUIRED_HEADERS = ['HTTP_USER_AGENT', 'HTTP_ACCEPT'];

    /**
     * The application's config('aiwaf') when running inside Laravel, otherwise [].
     *
     * @return array<string, mixed>
     */
    private static function laravelConfig(): array
    {
        if (!function_exists('config') || self::laravelApp() === null) {
            return [];
        }
        try {
            $values = config('aiwaf');
        } catch (\Throwable $e) {
            return [];
        }
        return is_array($values) ? self::withoutUnset($values) : [];
    }

    /** Drop null and '' entries, so an unset env() in config/aiwaf.php keeps AIWAF's own default. */
    private static function withoutUnset(array $values): array
    {
        foreach ($values as $key => $value) {
            if ($value === null || $value === '') {
                unset($values[$key]);
            } elseif (is_array($value) && array_values($value) !== $value) {
                $values[$key] = self::withoutUnset($value);
            }
        }
        return $values;
    }

    /**
     * The Laravel (or Lumen) application's base path, or null outside one. Any container with a
     * basePath(), as `aiwaf:init` uses, so both resolve relative paths the same way.
     */
    private static function laravelBasePath(): ?string
    {
        $app = self::laravelApp();
        $base = $app !== null ? rtrim((string) $app->basePath(), '/\\') : '';
        return $base !== '' ? $base : null;
    }

    /**
     * The running Laravel or Lumen application: a container with a basePath(), as `aiwaf:init`
     * expects, so the runtime reads the same config and resolves paths the same way.
     *
     * @return object|null
     */
    private static function laravelApp(): ?object
    {
        if (!function_exists('app') || !class_exists('Illuminate\\Container\\Container', false)) {
            return null;
        }
        try {
            $app = app();
        } catch (\Throwable $e) {
            return null;
        }
        return $app instanceof \Illuminate\Container\Container && method_exists($app, 'basePath') ? $app : null;
    }

    /**
     * Make the relative manifest, input-source, recorder and storage paths relative to $base.
     * Artisan runs from the app root and PHP-FPM from public/, so a path left relative could name
     * another file over HTTP (a stray copy under public/) than the one `aiwaf:init --check`
     * verified, or keep blocks and policies apart from the ones Artisan commands manage.
     *
     * @internal
     */
    public static function anchorPaths(RuntimeConfig $config, string $base): void
    {
        $base = rtrim($base, '/\\');
        // Storage too: under PHP-FPM a relative data folder would otherwise land in public/, apart
        // from the one Artisan commands use (and served to anyone).
        $keys = ['manifest_path', 'storage.data_dir', 'storage.db_path', 'rate_limiting.db_path'];
        // storage.file_path's default is a marker for "no unified file", not a file.
        $file = $config->get('storage.file_path');
        if (is_string($file) && $file !== 'aiwaf_data.json') {
            $keys[] = 'storage.file_path';
        }
        foreach (\AIWAF\Core\InputSources::SETTINGS as [, $key]) {
            $keys[] = $key;
        }
        // AIWAF_RECORD_INPUTS is on, off or a file; only a file is a path.
        $record = $config->get(\AIWAF\Core\InputRecorder::CONFIG_KEY);
        if (is_string($record) && !\AIWAF\Core\InputRecorder::isOn($record) && !\AIWAF\Core\InputRecorder::isOff($record)) {
            $keys[] = \AIWAF\Core\InputRecorder::CONFIG_KEY;
        }
        foreach ($keys as $key) {
            $path = $config->get($key);
            if ($key === 'manifest_path' && ($path === null || $path === '')) {
                $path = \AIWAF\Core\PathManifest::DEFAULT_MANIFEST_PATH;
            }
            if (is_string($path) && $path !== '' && $path !== ':memory:' && !\AIWAF\Core\PathManifest::isAbsolutePath($path)) {
                $config->set($key, $base . '/' . $path);
            }
        }
    }

    public static function toRuntimeConfig(): RuntimeConfig
    {
        $hasEnvStorage = getenv('AIWAF_STORAGE_BACKEND') !== false
            || isset($_ENV['AIWAF_STORAGE_BACKEND'])
            || isset($_SERVER['AIWAF_STORAGE_BACKEND']);
        $overrides = [
            'exempt_paths' => self::$exemptPaths,
            'known_paths' => self::$knownPaths,
            'rate_limit_per_minute' => self::$rateLimitPerMinute,
            'keyword_detection_threshold' => self::$keywordDetectionThreshold,
            'uuid_tamper_threshold' => self::$uuidTamperThreshold,
            'ai_anomaly_threshold' => self::$aiAnomalyThreshold,
            'blocked_ips_path' => \AIWAF\Core\Paths::resource('blocked_ips.json'),
            'keyword_store_path' => \AIWAF\Core\Paths::resource('dynamic_keywords.json'),
            'header_min_score' => self::HEADER_MIN_SCORE,
            'required_headers' => self::REQUIRED_HEADERS,
        ];
        if (!$hasEnvStorage) {
            $overrides['storage'] = ['backend' => 'file'];
        }
        $config = new RuntimeConfig(
            $overrides,
            null,
            true
        );
        foreach (self::laravelConfig() as $key => $value) {
            // Laravel's config/aiwaf.php (merged by AiwafServiceProvider). Lists replace the default
            // rather than merging by index.
            if (is_array($value) && $value !== [] && array_values($value) !== $value) {
                $config->update([$key => $value]);
            } else {
                $config->set((string) $key, $value);
            }
        }
        $base = self::laravelBasePath();
        if ($base !== null) {
            self::anchorPaths($config, $base);
        }
        $profile = strtolower(trim((string) $config->get('profile', 'balanced')));
        if ($profile === '') {
            $profile = 'balanced';
        }
        $config->set('profile', $profile);
        if ($profile === 'strict') {
            if (getenv('AIWAF_RATE_MAX_REQUESTS') === false) {
                $config->set('rate_limiting.max_requests', max(1, intdiv((int) $config->get('rate_limiting.max_requests', 20), 2)));
            }
            if (getenv('AIWAF_RATE_FLOOD_THRESHOLD') === false) {
                $config->set('rate_limiting.flood_threshold', max(2, intdiv((int) $config->get('rate_limiting.flood_threshold', 40), 2)));
            }
            if (getenv('AIWAF_UUID_TAMPER_ENABLED') === false) $config->set('uuid_tamper.enabled', true);
            if (getenv('AIWAF_HEADER_VALIDATION_ENABLED') === false) $config->set('header_validation.enabled', true);
            if (getenv('AIWAF_SQL_INJECTION_MODE') === false) $config->set('ip_keyword_block.sql_injection_mode', 'block');
            if (getenv('AIWAF_INJECTION_RISK_MODE') === false) $config->set('injection_risk.mode', 'block');
        }
        if ($profile === 'monitor') {
            if (getenv('AIWAF_SQL_INJECTION_MODE') === false) {
                $config->set('ip_keyword_block.sql_injection_mode', 'monitor');
            }
            if (getenv('AIWAF_INJECTION_RISK_MODE') === false) {
                $config->set('injection_risk.mode', 'log');
            }
        }
        $manifestRules = \AIWAF\Core\PathManifest::loadRules((string) $config->get('manifest_path', \AIWAF\Core\PathManifest::DEFAULT_MANIFEST_PATH));
        if ($manifestRules !== []) {
            $config->set('path_rules', array_merge((array) $config->get('path_rules', []), $manifestRules));
        }
        return $config;
    }
}
