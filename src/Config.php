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
    /**
     * A fixed anomaly score (0-1) above which a request counts as anomalous. Null (the default) uses
     * the cutoff the model learned from AIWAF_AI_CONTAMINATION, as the other AIWAF packages do.
     */
    public static $aiAnomalyThreshold = null;

    /** @var array<string, mixed> Settings given in code with useSettings(). */
    private static array $settings = [];

    /** @var array<string, mixed>|null Those settings as dotted paths to values, once worked out. */
    private static ?array $givenPaths = null;
    /** @deprecated Paths are resolved by \AIWAF\Core\Paths; these name the in-repository defaults. */
    public const FEATURE_LOG = __DIR__ . '/../resources/request_features.csv';

    public const BLOCKED_IPS_PATH = __DIR__ . '/../resources/blocked_ips.json';
    public const DYNAMIC_KEYWORDS_PATH = __DIR__ . '/../resources/dynamic_keywords.json';
    public const HEADER_MIN_SCORE = 3;
    public const REQUIRED_HEADERS = ['HTTP_USER_AGENT', 'HTTP_ACCEPT'];

    /**
     * Sets AIWAF's settings from code, for hosts that keep them elsewhere than in environment
     * variables or a file (a WordPress plugin's options, say). The array is shaped like the
     * config file, with sections as nested arrays:
     *
     *     Config::useSettings([
     *         'profile' => 'strict',
     *         'storage' => ['backend' => 'db', 'db_dsn' => 'sqlite:/var/lib/aiwaf/aiwaf.sqlite'],
     *         'header_validation' => ['verify_crawlers' => true],
     *     ]);
     *
     * A dotted key ('rate_limiting.max_requests' => 30) sets one value too. These win over the
     * environment, AIWAF_CONFIG_FILE and Laravel's config/aiwaf.php, and a value set here is not
     * changed by the profile's defaults. A list replaces the default list. Each call replaces the
     * previous settings; useSettings([]) clears them.
     *
     * @param array<string, mixed> $settings
     */
    public static function useSettings(array $settings): void
    {
        self::$settings = $settings;
        self::$givenPaths = null;
    }

    /**
     * The value given with useSettings() for one dotted path, or null when none was given. For
     * the few settings read outside the runtime config (the trusted proxies, say).
     *
     * @return mixed
     */
    public static function givenSetting(string $path)
    {
        return self::givenSettings()[$path] ?? null;
    }

    /**
     * The settings given with useSettings(), as dotted paths to values.
     *
     * @return array<string, mixed>
     */
    private static function givenSettings(): array
    {
        if (self::$givenPaths !== null) {
            return self::$givenPaths;
        }
        $flat = [];
        $walk = static function (string $prefix, array $values) use (&$walk, &$flat): void {
            foreach ($values as $key => $value) {
                $path = $prefix === '' ? (string) $key : $prefix . '.' . $key;
                if (is_array($value) && $value !== [] && array_values($value) !== $value) {
                    $walk($path, $value);
                } else {
                    $flat[$path] = $value;
                }
            }
        };
        $walk('', self::$settings);
        return self::$givenPaths = $flat;
    }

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

    /**
     * The AIWAF_* variables Laravel's config/aiwaf.php kept (its `env` entry), or [] outside Laravel.
     *
     * @internal Read through \AIWAF\Core\Env::get().
     * @return array<string, string>
     */
    public static function laravelKeptEnvironment(): array
    {
        $app = function_exists('config') ? self::laravelApp() : null;
        if ($app === null) {
            return [];
        }
        try {
            $repository = $app->make('config');
        } catch (\Throwable $e) {
            return [];
        }
        if (!is_object($repository) || !method_exists($repository, 'get')) {
            return [];
        }
        // Read each time (under a microsecond), so config()->set() at runtime is seen at once.
        $kept = $repository->get('aiwaf.env');
        return is_array($kept) ? $kept : [];
    }

    /**
     * Drop null and '' entries, and sections left empty by that, so an unset env() in config/aiwaf.php
     * keeps AIWAF's own default.
     */
    private static function withoutUnset(array $values): array
    {
        foreach ($values as $key => $value) {
            if ($value === null || $value === '') {
                unset($values[$key]);
            } elseif (is_array($value) && array_values($value) !== $value) {
                // A section with nothing set is dropped too: as [] it would replace AIWAF's defaults.
                $values[$key] = self::withoutUnset($value);
                if ($values[$key] === []) {
                    unset($values[$key]);
                }
            }
        }
        return $values;
    }

    /**
     * The Laravel (or Lumen) application's base path, or null outside one. Any container with a
     * basePath(), as `aiwaf:init` uses, so both resolve relative paths the same way.
     *
     * @internal
     */
    public static function laravelBasePath(): ?string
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
        // The access log folder too: in public/ it would be served to anyone.
        $keys = ['manifest_path', 'storage.data_dir', 'storage.db_path', 'rate_limiting.db_path',
            'logging_middleware.log_dir', 'geo_block.db_path'];
        // storage.file_path's default is a marker for "no unified file", not a file.
        $file = $config->get('storage.file_path');
        if (is_string($file) && $file !== 'aiwaf_data.json') {
            $keys[] = 'storage.file_path';
        }
        // Files AIWAF only reads keep PathManifest::resolvePath()'s fallback: the current folder,
        // when only it has the file (a source checkout used from another project).
        $readOnly = ['manifest_path' => true, 'geo_block.db_path' => true];
        foreach (\AIWAF\Core\InputSources::SETTINGS as [, $key]) {
            $keys[] = $key;
            $readOnly[$key] = true;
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
                if (isset($readOnly[$key]) && !is_file($base . '/' . $path) && is_file($path)) {
                    continue;
                }
                $config->set($key, $base . '/' . $path);
            }
        }
    }

    public static function toRuntimeConfig(): RuntimeConfig
    {
        $laravel = self::laravelConfig();
        // The AIWAF_* values Laravel's config kept from .env: after config:cache, .env isn't loaded,
        // so they stand in for variables the process environment doesn't have.
        // Unfiltered, as Env::get() reads them: an empty value is a value.
        $laravelEnv = self::laravelKeptEnvironment();
        unset($laravel['env']);
        $envSet = static function (string $name) use ($laravelEnv): bool {
            // Set and not empty, as the settings list reads it.
            $value = \AIWAF\Core\Env::process($name);
            if ($value === false) {
                $value = $laravelEnv[$name] ?? false;
            }
            return is_string($value) && trim($value) !== '';
        };
        $envPresent = static function (string $name) use ($laravelEnv): bool {
            $value = \AIWAF\Core\Env::process($name);
            if ($value === false) {
                $value = $laravelEnv[$name] ?? false;
            }
            return is_string($value);
        };
        $hasEnvStorage = $envSet('AIWAF_STORAGE_BACKEND') || $envSet('AIWAF_STORAGE_MODE');
        $overrides = [
            'known_paths' => self::$knownPaths,
            'rate_limit_per_minute' => self::$rateLimitPerMinute,
            'keyword_detection_threshold' => self::$keywordDetectionThreshold,
            'uuid_tamper_threshold' => self::$uuidTamperThreshold,
            'blocked_ips_path' => \AIWAF\Core\Paths::resource('blocked_ips.json'),
            'keyword_store_path' => \AIWAF\Core\Paths::resource('dynamic_keywords.json'),
            'header_min_score' => self::HEADER_MIN_SCORE,
        ];
        if (!$envPresent('AIWAF_EXEMPT_PATHS')) {
            $overrides['exempt_paths'] = self::$exemptPaths;
        }
        if (!$envPresent('AIWAF_REQUIRED_HEADERS')) {
            $overrides['required_headers'] = self::REQUIRED_HEADERS;
        }
        if (!$hasEnvStorage) {
            $overrides['storage'] = ['backend' => 'file'];
        }
        // Set in code, it wins; left null, AIWAF_AI_ANOMALY_THRESHOLD (or nothing: the learned cutoff) decides.
        if (self::$aiAnomalyThreshold !== null) {
            $overrides['ai_anomaly_threshold'] = self::$aiAnomalyThreshold;
        }
        // As new RuntimeConfig($overrides, null, true), with Laravel's kept values as a fallback.
        $config = new RuntimeConfig();
        $configFile = \AIWAF\Core\Env::process('AIWAF_CONFIG_FILE');
        if ($configFile === false && isset($laravelEnv['AIWAF_CONFIG_FILE'])) {
            $configFile = $laravelEnv['AIWAF_CONFIG_FILE'];
        }
        if (is_string($configFile) && trim($configFile) !== '') {
            $resolvedFile = trim($configFile);
            if (!\AIWAF\Core\PathManifest::isAbsolutePath($resolvedFile)) {
                $resolvedFile = rtrim(\AIWAF\Core\Paths::appRoot(), '/\\') . '/' . $resolvedFile;
            }
            $config->loadFromFile($resolvedFile);
        }
        $config->loadFromEnvironment($laravelEnv);
        $config->update($overrides);
        // Laravel's config/aiwaf.php (merged by AiwafServiceProvider), set value by value. Lists,
        // nested ones too, replace the default rather than merging by index.
        $apply = static function (string $prefix, array $values) use (&$apply, $config): void {
            foreach ($values as $key => $value) {
                $path = $prefix === '' ? (string) $key : $prefix . '.' . $key;
                if (is_array($value) && $value !== [] && array_values($value) !== $value) {
                    $apply($path, $value);
                } else {
                    // As its variable would give it: env() leaves "off" or "60" a string.
                    $config->set($path, RuntimeConfig::coerce($path, $value));
                }
            }
        };
        $apply('', $laravel);
        // Settings given in code, last: they win over everything above.
        $given = self::givenSettings();
        foreach ($given as $path => $value) {
            $config->set($path, RuntimeConfig::coerce($path, $value));
        }
        // A variable set, or a value given in code, keeps the profile's defaults off that setting.
        $chosen = static function (string $path, string ...$variables) use ($envSet, $given): bool {
            if (array_key_exists($path, $given)) {
                return true;
            }
            foreach ($variables as $name) {
                if ($envSet($name)) {
                    return true;
                }
            }
            return false;
        };
        // In every framework: under PHP-FPM the current folder is usually public/.
        self::anchorPaths($config, \AIWAF\Core\Paths::appRoot());
        $profile = strtolower(trim((string) $config->get('profile', 'balanced')));
        if ($profile === '') {
            $profile = 'balanced';
        }
        $config->set('profile', $profile);
        if ($profile === 'strict') {
            if (!$chosen('rate_limiting.max_requests', 'AIWAF_RATE_MAX_REQUESTS', 'AIWAF_RATE_MAX')) {
                $config->set('rate_limiting.max_requests', max(1, intdiv((int) $config->get('rate_limiting.max_requests', 20), 2)));
            }
            if (!$chosen('rate_limiting.flood_threshold', 'AIWAF_RATE_FLOOD_THRESHOLD', 'AIWAF_RATE_FLOOD')) {
                $config->set('rate_limiting.flood_threshold', max(2, intdiv((int) $config->get('rate_limiting.flood_threshold', 40), 2)));
            }
            if (!$chosen('uuid_tamper.enabled', 'AIWAF_UUID_TAMPER_ENABLED')) $config->set('uuid_tamper.enabled', true);
            if (!$chosen('header_validation.enabled', 'AIWAF_HEADER_VALIDATION_ENABLED', 'AIWAF_HEADER_VALIDATION')) $config->set('header_validation.enabled', true);
            if (!$chosen('ip_keyword_block.sql_injection_mode', 'AIWAF_SQL_INJECTION_MODE')) $config->set('ip_keyword_block.sql_injection_mode', 'block');
            if (!$chosen('injection_risk.mode', 'AIWAF_INJECTION_RISK_MODE')) $config->set('injection_risk.mode', 'block');
        }
        if ($profile === 'monitor') {
            if (!$chosen('ip_keyword_block.sql_injection_mode', 'AIWAF_SQL_INJECTION_MODE')) {
                $config->set('ip_keyword_block.sql_injection_mode', 'monitor');
            }
            if (!$chosen('injection_risk.mode', 'AIWAF_INJECTION_RISK_MODE')) {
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
