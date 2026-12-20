<?php
namespace AIWAF\Core;

final class RuntimeConfig
{
    private array $config;
    private array $environmentWarnings = [];

    public function environmentWarnings(): array
    {
        return $this->environmentWarnings;
    }

    public function __construct(array $overrides = [], ?string $configFile = null, bool $loadFromEnv = false)
    {
        $this->config = $this->getDefaultConfig();

        if ($configFile !== null && $configFile !== '') {
            $this->loadFromFile($configFile);
        }

        if ($loadFromEnv) {
            $this->loadFromEnvironment();
        }

        $this->update($overrides);
    }

    public function get(string $key, $default = null)
    {
        if (array_key_exists($key, $this->config)) {
            return $this->config[$key];
        }

        if (strpos($key, '.') === false) {
            return $default;
        }

        $segments = explode('.', $key);
        $value = $this->config;
        foreach ($segments as $segment) {
            if (!is_array($value) || !array_key_exists($segment, $value)) {
                return $default;
            }
            $value = $value[$segment];
        }

        return $value;
    }

    public function set(string $key, $value): void
    {
        if (strpos($key, '.') === false) {
            $this->config[$key] = $value;
            return;
        }

        $segments = explode('.', $key);
        $ref =& $this->config;
        foreach ($segments as $segment) {
            if (!isset($ref[$segment]) || !is_array($ref[$segment])) {
                $ref[$segment] = [];
            }
            $ref =& $ref[$segment];
        }
        $ref = $value;
    }

    public function update(array $updates): void
    {
        $this->config = $this->deepMerge($this->config, $updates);
    }

    public function loadFromFile(string $configFile): void
    {
        if (!file_exists($configFile)) {
            return;
        }

        $json = file_get_contents($configFile);
        $decoded = json_decode((string) $json, true);
        if (is_array($decoded)) {
            $this->update($decoded);
        }
    }

    /**
     * Reads the AIWAF_* environment variables. $fallback holds values to use where the process
     * environment has none; by default, those Laravel's config kept from .env (see Env).
     *
     * @param array<string, string> $fallback
     */
    public function loadFromEnvironment(array $fallback = []): void
    {
        // Read once here rather than per variable through Env::get(): there are about a hundred.
        $fallback = $fallback !== [] ? $fallback : \AIWAF\Config::laravelKeptEnvironment();
        $seen = [];
        foreach (self::envMappings() as $env => $target) {
            $raw = Env::process($env);
            if ($raw === false) {
                if (!isset($fallback[$env]) || !is_string($fallback[$env])) {
                    continue;
                }
                $raw = $fallback[$env];
            }
            [$path, $type] = $target;
            // An empty number, switch or JSON value means unset, wherever it came from:
            // AIWAF_RATE_MAX_REQUESTS= is no limit of 0. An empty list still clears the list.
            if (trim((string) $raw) === '' && !in_array($type, ['list', 'string', 'headers'], true)) {
                continue;
            }

            $parsed = self::parseEnvValue((string) $raw, (string) $type);
            if ($env === 'AIWAF_STORAGE_MODE' && is_string($parsed)) {
                $mode = strtolower(trim($parsed));
                $parsed = $mode === 'models' ? 'db' : $mode;
            }
            if (isset($seen[$path]) && $seen[$path][1] !== $parsed) {
                $this->environmentWarnings[] = $seen[$path][0] . ' and ' . $env
                    . ' differ; ' . $env . ' takes precedence.';
            }
            $seen[$path] = [$env, $parsed];
            $this->set((string) $path, $parsed);
        }
    }

    /**
     * A setting's value from a framework config, given as its environment variable would be: a
     * string such as "off" or "60" becomes the bool or int that variable would give. Other values,
     * and settings no variable sets, are returned as they are.
     *
     * @param mixed $value
     * @return mixed
     */
    public static function coerce(string $path, $value)
    {
        if (!is_string($value)) {
            return $value;
        }
        foreach (self::envMappings() as [$target, $type]) {
            if ($target === $path) {
                return $type === 'string' ? $value : self::parseEnvValue($value, (string) $type);
            }
        }
        return $value;
    }

    /** @return array<string, array{0: string, 1: string}> Variable => [setting, type]. */
    private static function envMappings(): array
    {
        return [
            'AIWAF_STORAGE_BACKEND' => ['storage.backend', 'string'],
            'AIWAF_STORAGE_MODE' => ['storage.backend', 'string'],
            'AIWAF_EXEMPT_PATHS' => ['exempt_paths', 'list'],
            'AIWAF_REQUIRED_HEADERS' => ['required_headers', 'headers'],
            'AIWAF_PROFILE' => ['profile', 'string'],
            'AIWAF_PATH_RULES' => ['path_rules', 'json'],
            'AIWAF_PATH_MANIFEST' => ['manifest_path', 'string'],
            'AIWAF_OPENAPI_SPEC' => ['input_sources.openapi_path', 'string'],
            'AIWAF_OBSERVED_INPUTS' => ['input_sources.recorded_path', 'string'],
            'AIWAF_INPUTS_FILE' => ['input_sources.declared_path', 'string'],
            'AIWAF_ROUTE_SCHEMA_MODE' => ['route_schema.mode', 'string'],
            'AIWAF_STRICT_INPUTS' => ['route_schema.strict_inputs', 'bool'],
            'AIWAF_STRICT_INPUTS_ALLOW' => ['route_schema.allow', 'list'],
            'AIWAF_STRICT_INPUTS_EXEMPT' => ['route_schema.exempt', 'list'],
            'AIWAF_STORAGE_FILE_PATH' => ['storage.file_path', 'string'],
            'AIWAF_STORAGE_DB_PATH' => ['storage.db_path', 'string'],
            'AIWAF_STORAGE_DB_DSN' => ['storage.db_dsn', 'string'],
            'AIWAF_DATA_DIR' => ['storage.data_dir', 'string'],
            'AIWAF_CSV_DATA_DIR' => ['storage.data_dir', 'string'],
            'AIWAF_HEADER_VALIDATION_ENABLED' => ['header_validation.enabled', 'bool'],
            'AIWAF_HEADER_VALIDATION' => ['header_validation.enabled', 'bool'],
            'AIWAF_HEADER_BLOCK_SUSPICIOUS' => ['header_validation.block_suspicious', 'bool'],
            'AIWAF_HEADER_QUALITY_THRESHOLD' => ['header_validation.quality_threshold', 'int'],
            'AIWAF_HEADER_QUALITY_MIN_SCORE' => ['header_validation.quality_threshold', 'int'],
            'AIWAF_HEADER_EXEMPT_PATHS' => ['header_validation.exempt_paths', 'list'],
            'AIWAF_TRUST_LEGITIMATE_BOTS' => ['header_validation.trust_legitimate_bots', 'bool'],
            'AIWAF_VERIFY_CRAWLERS' => ['header_validation.verify_crawlers', 'bool'],
            'AIWAF_RATE_LIMITING_ENABLED' => ['rate_limiting.enabled', 'bool'],
            'AIWAF_RATE_LIMIT_BACKEND' => ['rate_limiting.backend', 'string'],
            'AIWAF_RATE_CACHE_BACKEND' => ['rate_limiting.backend', 'string'],
            'AIWAF_RATE_CACHE_KEY_PREFIX' => ['rate_limiting.cache_key_prefix', 'string'],
            'AIWAF_RATE_MAX_REQUESTS' => ['rate_limiting.max_requests', 'int'],
            'AIWAF_RATE_MAX' => ['rate_limiting.max_requests', 'int'],
            'AIWAF_RATE_WINDOW_SECONDS' => ['rate_limiting.window_seconds', 'int'],
            'AIWAF_RATE_WINDOW' => ['rate_limiting.window_seconds', 'int'],
            'AIWAF_RATE_FLOOD_THRESHOLD' => ['rate_limiting.flood_threshold', 'int'],
            'AIWAF_RATE_FLOOD' => ['rate_limiting.flood_threshold', 'int'],
            'AIWAF_RATE_CACHE_FAILURE_MODE' => ['rate_limiting.failure_mode', 'string'],
            'AIWAF_RATE_KEY_MODE' => ['rate_limiting.key_mode', 'string'],
            'AIWAF_RATE_MANIFEST_LIMITS' => ['rate_limiting.manifest_limits', 'string'],
            'AIWAF_RATE_SOFT_BLOCK_BLOCKLIST' => ['rate_limiting.soft_block_blocklist', 'bool'],
            'AIWAF_RATE_SOFT_BLOCK_BLACKLIST' => ['rate_limiting.soft_block_blocklist', 'bool'],
            'AIWAF_EXEMPT_IPS' => ['rate_limiting.exempt_ips', 'list'],
            'AIWAF_ALLOWED_PATH_KEYWORDS' => ['ip_keyword_block.allowed_path_keywords', 'list'],
            'AIWAF_EXEMPT_KEYWORDS' => ['ip_keyword_block.exempt_keywords', 'list'],
            'AIWAF_MALICIOUS_KEYWORDS' => ['ip_keyword_block.malicious_keywords', 'list'],
            'AIWAF_DYNAMIC_TOP_N' => ['ip_keyword_block.dynamic_top_n', 'int'],
            'AIWAF_RATE_LIMIT_DB_PATH' => ['rate_limiting.db_path', 'string'],
            'AIWAF_RATE_LIMIT_DB' => ['rate_limiting.db_path', 'string'],
            'AIWAF_RATE_LIMIT_REDIS_HOST' => ['rate_limiting.redis.host', 'string'],
            'AIWAF_RATE_LIMIT_REDIS_PORT' => ['rate_limiting.redis.port', 'int'],
            'AIWAF_RATE_LIMIT_REDIS_PASSWORD' => ['rate_limiting.redis.password', 'string'],
            'AIWAF_RATE_LIMIT_REDIS_DATABASE' => ['rate_limiting.redis.database', 'int'],
            'AIWAF_RATE_LIMIT_REDIS_TIMEOUT' => ['rate_limiting.redis.timeout', 'float'],
            'AIWAF_REDIS_URL' => ['rate_limiting.redis_url', 'string'],
            'AIWAF_IP_KEYWORD_BLOCK_ENABLED' => ['ip_keyword_block.enabled', 'bool'],
            'AIWAF_KEYWORD_LEARNING_ENABLED' => ['ip_keyword_block.keyword_learning_enabled', 'bool'],
            'AIWAF_ENABLE_KEYWORD_LEARNING' => ['ip_keyword_block.keyword_learning_enabled', 'bool'],
            'AIWAF_INJECTION_RISK_MODE' => ['injection_risk.mode', 'string'],
            'AIWAF_HONEYPOT_ENABLED' => ['honeypot.enabled', 'bool'],
            'AIWAF_HONEYPOT_MIN_FORM_TIME' => ['honeypot.min_form_time', 'float'],
            'AIWAF_MIN_FORM_TIME' => ['honeypot.min_form_time', 'float'],
            'AIWAF_HONEYPOT_MAX_PAGE_TIME' => ['honeypot.max_page_time', 'float'],
            'AIWAF_MAX_PAGE_TIME' => ['honeypot.max_page_time', 'float'],
            'AIWAF_HONEYPOT_SKIP_AUTHENTICATED' => ['honeypot.skip_authenticated', 'bool'],
            'AIWAF_HONEYPOT_STATE_DIR' => ['honeypot.state_dir', 'string'],
            'AIWAF_HONEYPOT_BACKEND' => ['honeypot.backend', 'string'],
            'AIWAF_HONEYPOT_FIELD_NAME' => ['honeypot.field_name', 'string'],
            'AIWAF_GEO_BLOCK_ENABLED' => ['geo_block.enabled', 'bool'],
            'AIWAF_GEOIP_DB_PATH' => ['geo_block.db_path', 'string'],
            'AIWAF_GEO_ALLOW_COUNTRIES' => ['geo_block.allow_countries', 'list'],
            'AIWAF_GEO_BLOCK_COUNTRIES' => ['geo_block.block_countries', 'list'],
            'AIWAF_GEO_CACHE_SECONDS' => ['geo_block.cache_seconds', 'int'],
            'AIWAF_GEO_CACHE_PREFIX' => ['geo_block.cache_prefix', 'string'],
            'AIWAF_ALLOWED_METHODS' => ['method_validation.allowed_methods', 'list'],
            'AIWAF_METHOD_POLICY_ENABLED' => ['method_validation.enabled', 'bool'],
            'AIWAF_MIDDLEWARES' => ['middlewares', 'list'],
            'AIWAF_DISABLE_MIDDLEWARES' => ['disabled_middlewares', 'list'],
            'AIWAF_CONFIG_FILE' => ['config_file', 'string'],
            'AIWAF_AI_ANOMALY_ENABLED' => ['ai_anomaly.enabled', 'bool'],
            'AIWAF_FORCE_AI' => ['ai_anomaly.force_ai', 'bool'],
            'AIWAF_ALLOW_CUSTOM_MODEL_PATH' => ['ai_anomaly.allow_custom_model_path', 'bool'],
            'AIWAF_WINDOW_SECONDS' => ['ai_anomaly.window_seconds', 'float'],
            'AIWAF_UUID_TAMPER_ENABLED' => ['uuid_tamper.enabled', 'bool'],
            'AIWAF_UUID_SCORE_ENABLED' => ['uuid_tamper.score_enabled', 'bool'],
            'AIWAF_UUID_SCORE_WINDOW_SECONDS' => ['uuid_tamper.window_seconds', 'int'],
            'AIWAF_UUID_SCORE_BLOCK_THRESHOLD' => ['uuid_tamper.block_threshold', 'int'],
            'AIWAF_UUID_SCORE_MALFORMED_WEIGHT' => ['uuid_tamper.malformed_weight', 'int'],
            'AIWAF_UUID_SCORE_NOT_FOUND_WEIGHT' => ['uuid_tamper.not_found_weight', 'int'],
            'AIWAF_UUID_SCORE_SUCCESS_DECAY' => ['uuid_tamper.success_decay', 'int'],
            'AIWAF_LOGGING_MIDDLEWARE_ENABLED' => ['logging_middleware.enabled', 'bool'],
            'AIWAF_MIDDLEWARE_LOGGING' => ['logging_middleware.enabled', 'bool'],
            'AIWAF_LOGGING_MIDDLEWARE_DIR' => ['logging_middleware.log_dir', 'string'],
            'AIWAF_LOG_DIR' => ['logging_middleware.log_dir', 'string'],
            'AIWAF_LOGGING_MIDDLEWARE_FORMAT' => ['logging_middleware.log_format', 'string'],
            'AIWAF_LOG_FORMAT' => ['logging_middleware.log_format', 'string'],
            'AIWAF_BLACKLIST_DEFAULT_DURATION' => ['blacklist.default_block_duration', 'int'],
            'AIWAF_BLOCKLIST_DEFAULT_DURATION' => ['blacklist.default_block_duration', 'int'],
            'AIWAF_BLACKLIST_PERMANENT_THRESHOLD' => ['blacklist.permanent_block_threshold', 'int'],
            'AIWAF_BLOCKLIST_PERMANENT_THRESHOLD' => ['blacklist.permanent_block_threshold', 'int'],
            'AIWAF_BLACKLIST_AUTO_UNBLOCK' => ['blacklist.auto_unblock_enabled', 'bool'],
            'AIWAF_BLOCKLIST_AUTO_UNBLOCK' => ['blacklist.auto_unblock_enabled', 'bool'],
            'AIWAF_BLACKLIST_STORE_EXTENDED_INFO' => ['blacklist.store_extended_info', 'bool'],
            'AIWAF_BLOCKLIST_STORE_EXTENDED_INFO' => ['blacklist.store_extended_info', 'bool'],
            'AIWAF_CAPTURE_EXTENDED_REQUEST_INFO' => ['blacklist.store_extended_info', 'bool'],
            'AIWAF_EXTENDED_REQUEST_INFO_HEADERS' => ['blacklist.capture_headers', 'list'],
            'AIWAF_EXTENDED_REQUEST_INFO_MAX_BYTES' => ['blacklist.extended_info_max_bytes', 'int'],
            'AIWAF_BLACKLIST_MAX_HEADERS' => ['blacklist.max_headers', 'int'],
            'AIWAF_BLOCKLIST_MAX_HEADERS' => ['blacklist.max_headers', 'int'],
            'AIWAF_BLACKLIST_MAX_HEADER_VALUE_LENGTH' => ['blacklist.max_header_value_length', 'int'],
            'AIWAF_BLOCKLIST_MAX_HEADER_VALUE_LENGTH' => ['blacklist.max_header_value_length', 'int'],
            'AIWAF_BLACKLIST_REDACT_HEADERS' => ['blacklist.redact_headers', 'list'],
            'AIWAF_BLOCKLIST_REDACT_HEADERS' => ['blacklist.redact_headers', 'list'],
            'AIWAF_EXTENDED_REQUEST_INFO_REDACT_HEADERS' => ['blacklist.redact_headers', 'list'],
            'AIWAF_REPUTATION_ENABLED' => ['blacklist.reputation_enabled', 'bool'],
            'AIWAF_WEBSOCKET_ALLOWED_ORIGINS' => ['websocket.allowed_origins', 'list'],
            'AIWAF_WEBSOCKET_MAX_CONNECTIONS_PER_IP' => ['websocket.max_connections_per_ip', 'int'],
            'AIWAF_WEBSOCKET_MAX_MESSAGES' => ['websocket.max_messages', 'int'],
            'AIWAF_WEBSOCKET_MESSAGE_WINDOW_SECONDS' => ['websocket.message_window_seconds', 'float'],
            'AIWAF_LOG_LEVEL' => ['logging.level', 'string'],
            'AIWAF_LOG_FILE' => ['logging.log_file', 'string'],
            'AIWAF_AI_ANOMALY_THRESHOLD' => ['ai_anomaly_threshold', 'float'],
            'AIWAF_AI_N_ESTIMATORS' => ['ai_training.n_estimators', 'string'],
            'AIWAF_AI_MAX_SAMPLES' => ['ai_training.max_samples', 'string'],
            'AIWAF_AI_CONTAMINATION' => ['ai_training.contamination', 'string'],
            'AIWAF_AI_MAX_FEATURES' => ['ai_training.max_features', 'string'],
            'AIWAF_AI_BOOTSTRAP' => ['ai_training.bootstrap', 'bool'],
            'AIWAF_AI_RANDOM_STATE' => ['ai_training.random_state', 'string'],
            'AIWAF_ENABLE_IP_BLOCKING' => ['blacklist.ip_blocking_enabled', 'bool'],
            'AIWAF_MAX_BODY_BYTES' => ['security.max_body_bytes', 'int'],
            'AIWAF_SQL_INJECTION_MODE' => ['ip_keyword_block.sql_injection_mode', 'string'],
            'AIWAF_PAYLOAD_MAX_BYTES' => ['ip_keyword_block.payload_max_bytes', 'int'],
            'AIWAF_MAX_HEADER_LENGTH' => ['security.max_header_length', 'int'],
            'AIWAF_MAX_HEADER_BYTES' => ['header_validation.max_header_bytes', 'int'],
            'AIWAF_MAX_HEADER_COUNT' => ['header_validation.max_header_count', 'int'],
            'AIWAF_MAX_USER_AGENT_LENGTH' => ['header_validation.max_user_agent_length', 'int'],
            'AIWAF_MAX_ACCEPT_LENGTH' => ['header_validation.max_accept_length', 'int'],
            'AIWAF_LOG_BLOCKED' => ['security.log_blocked_requests', 'bool'],
            'AIWAF_LOG_SUSPICIOUS' => ['security.log_suspicious_requests', 'bool'],
        ];
    }

    /**
     * @return array<int, string>
     */
    public function validate(): array
    {
        $errors = [];

        $backend = (string) $this->get('storage.backend', '');
        if (!in_array($this->get('profile'), ['balanced', 'strict', 'monitor'], true)) {
            $errors[] = 'Invalid AIWAF_PROFILE';
        }
        if (!in_array($this->get('route_schema.mode'), ['monitor', 'enforce', 'off'], true)) {
            $errors[] = 'Invalid AIWAF_ROUTE_SCHEMA_MODE';
        }
        if (!in_array($backend, ['memory', 'file', 'csv', 'db'], true)) {
            $errors[] = 'Invalid storage backend: ' . $backend;
        }

        $rateBackend = strtolower((string) $this->get('rate_limiting.backend', 'memory'));
        if (!in_array($rateBackend, ['memory', 'db', 'redis', 'apcu'], true)) {
            $errors[] = 'Invalid rate limiting backend: ' . $rateBackend;
        }
        if (!in_array($this->get('rate_limiting.key_mode'), ['ip', 'ip_only', 'ip_path'], true)) {
            $errors[] = 'Invalid rate_limiting.key_mode';
        }
        if (!in_array($this->get('rate_limiting.manifest_limits'), PathRulePolicy::MANIFEST_LIMIT_MODES, true)) {
            $errors[] = 'Invalid AIWAF_RATE_MANIFEST_LIMITS';
        }
        if (!in_array($this->get('rate_limiting.failure_mode') ?: 'closed', ['open', 'closed'], true)) {
            $errors[] = 'Invalid AIWAF_RATE_CACHE_FAILURE_MODE';
        }
        $minFormTime = $this->get('honeypot.min_form_time');
        $maxPageTime = $this->get('honeypot.max_page_time');
        if (!is_numeric($minFormTime) || (float) $minFormTime < 0 || !is_numeric($maxPageTime)
            || (float) $maxPageTime <= (float) $minFormTime) {
            $errors[] = 'Invalid honeypot form timing limits';
        }

        $checks = [
            ['header_validation.quality_threshold', 0, 20],
            ['header_validation.max_header_bytes', 1024, 1048576],
            ['header_validation.max_header_count', 1, 1000],
            ['header_validation.max_user_agent_length', 1, 8192],
            ['header_validation.max_accept_length', 1, 65536],
            ['rate_limiting.max_requests', 1, 10000],
            ['rate_limiting.window_seconds', 1, 86400],
            ['rate_limiting.flood_threshold', 1, 100000],
            ['blacklist.default_block_duration', 60, 86400 * 7],
            ['blacklist.permanent_block_threshold', 1, 100],
            ['security.max_header_length', 1024, 65536],
            ['security.max_body_bytes', 1, 1073741824],
            ['ip_keyword_block.payload_max_bytes', 1, 1048576],
        ];

        foreach ($checks as $check) {
            [$key, $min, $max] = $check;
            $value = $this->get((string) $key);
            if (!is_int($value) || $value < $min || $value > $max) {
                $errors[] = 'Invalid ' . $key . ': must be integer between ' . $min . ' and ' . $max;
            }
        }

        $level = (string) $this->get('logging.level', '');
        if (!in_array($this->get('ip_keyword_block.sql_injection_mode'), ['block', 'monitor', 'off'], true)) {
            $errors[] = 'Invalid ip_keyword_block.sql_injection_mode';
        }
        if (!in_array($this->get('injection_risk.mode'), ['block', 'log', 'off'], true)) {
            $errors[] = 'Invalid injection_risk.mode';
        }
        if (!in_array($level, ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'], true)) {
            $errors[] = 'Invalid log level: ' . $level;
        }

        return $errors;
    }

    public function isEnabled(string $feature): bool
    {
        return (bool) $this->get($feature . '.enabled', false);
    }

    public function enableFeature(string $feature): void
    {
        $this->set($feature . '.enabled', true);
    }

    public function disableFeature(string $feature): void
    {
        $this->set($feature . '.enabled', false);
    }

    public function toArray(): array
    {
        return $this->config;
    }

    private function getDefaultConfig(): array
    {
        return [
            'profile' => 'balanced',
            'manifest_path' => PathManifest::DEFAULT_MANIFEST_PATH,
            'input_sources' => ['openapi_path' => null, 'recorded_path' => null, 'declared_path' => null],
            'middlewares' => [],
            'disabled_middlewares' => [],
            'config_file' => '',
            'method_validation' => ['enabled' => true, 'allowed_methods' => []],
            'route_schema' => ['mode' => 'monitor', 'strict_inputs' => false, 'allow' => [], 'exempt' => []],
            'exempt_paths' => Defaults::EXEMPT_PATHS,
            'rate_limit_per_minute' => 60,
            'keyword_detection_threshold' => 5,
            'uuid_tamper_threshold' => 3,
            // Null: the model's learned cutoff decides (see Config::$aiAnomalyThreshold).
            'ai_anomaly_threshold' => null,
            'header_min_score' => 3,
            'required_headers' => ['HTTP_USER_AGENT', 'HTTP_ACCEPT'],
            'blocked_ips_path' => Paths::resource('blocked_ips.json'),
            'keyword_store_path' => Paths::resource('dynamic_keywords.json'),
            'storage' => [
                'backend' => 'memory',
                'failure_mode' => 'closed',
                'file_path' => 'aiwaf_data.json',
                'db_path' => '',
                'db_dsn' => '',
                'data_dir' => StorageSchema::DEFAULT_DATA_DIR,
            ],
            'header_validation' => [
                'enabled' => true,
                'block_suspicious' => true,
                'quality_threshold' => 3,
                'max_header_bytes' => 32768,
                'max_header_count' => 100,
                'max_user_agent_length' => 500,
                'max_accept_length' => 4096,
                'exempt_paths' => ['/health', '/healthz', '/status', '/ping', '/metrics', '/favicon.ico', '/robots.txt'],
                'custom_suspicious_patterns' => [],
                'custom_legitimate_patterns' => [],
                'trust_legitimate_bots' => false,
                'verify_crawlers' => true,
            ],
            'rate_limiting' => [
                'enabled' => true,
                'backend' => 'memory',
                'cache_key_prefix' => 'aiwaf:rate:',
                'max_requests' => 20,
                'window_seconds' => 10,
                'flood_threshold' => 40,
                'key_mode' => 'ip_path',
                // How limits generated into .aiwaf/paths.json combine with this one: tighten, replace or off.
                'manifest_limits' => 'tighten',
                'soft_block_blocklist' => false,
                'exempt_ips' => [],
                'db_path' => Paths::resource('rate_limit.sqlite'),
                'redis' => [
                    'host' => '127.0.0.1',
                    'port' => 6379,
                    'password' => null,
                    'database' => 0,
                    'timeout' => 1.5,
                ],
                'redis_url' => '',
            ],
            'ip_keyword_block' => [
                'enabled' => true,
                'sql_injection_mode' => 'block',
                'payload_max_bytes' => 65536,
                'keyword_learning_enabled' => true,
                // Words the app's own paths use: never learned, and not blocked on known routes.
                'allowed_path_keywords' => [],
                // Words never learned or blocked anywhere.
                'exempt_keywords' => [],
                // Most keywords one training run learns.
                'dynamic_top_n' => 10,
                'malicious_keywords' => [
                    '.php', 'xmlrpc', 'wp-', '.env', '.git', '.bak', 'shell', 'filemanager',
                ],
            ],
            'injection_risk' => [
                'mode' => 'block',
            ],
            'honeypot' => [
                'enabled' => true,
                'min_form_time' => 1.0,
                'max_page_time' => 240,
                'skip_authenticated' => true,
                'state_dir' => Paths::resource('honeypot_timing'),
                'backend' => 'file',
                'field_name' => 'aiwaf_honeytrap',
            ],
            'geo_block' => [
                'enabled' => false,
                'db_path' => '',
                'allow_countries' => [],
                'block_countries' => [],
                'cache_seconds' => 3600,
                'cache_prefix' => 'aiwaf:geo:',
            ],
            'ai_anomaly' => [
                'enabled' => true,
                'force_ai' => false,
                'allow_custom_model_path' => false,
                'window_seconds' => 60.0,
            ],
            'uuid_tamper' => [
                'enabled' => true,
                'score_enabled' => true,
                'window_seconds' => 60,
                'block_threshold' => 5,
                'malformed_weight' => 5,
                'not_found_weight' => 1,
                'success_decay' => 2,
            ],
            'websocket' => [
                'allowed_origins' => [],
                'max_connections_per_ip' => 0,
                'max_messages' => 0,
                'message_window_seconds' => 10.0,
            ],
            'logging_middleware' => [
                'enabled' => true,
                'log_dir' => 'aiwaf_logs',
                'log_format' => 'combined',
            ],
            'blacklist' => [
                'default_block_duration' => 3600,
                'permanent_block_threshold' => 5,
                'auto_unblock_enabled' => true,
                'cleanup_interval' => 3600,
                'reputation_enabled' => true,
                // false: requests are still refused, but no IP is added to the blocklist.
                'ip_blocking_enabled' => true,
                // Save the request's headers, query string and host with each block.
                'store_extended_info' => false,
                'capture_headers' => [],
                'extended_info_max_bytes' => 0,
                'max_headers' => 50,
                'max_header_value_length' => 512,
                'redact_headers' => ['Authorization', 'Cookie', 'Set-Cookie'],
            ],
            'exemptions' => [
                'private_ips_exempted' => true,
                'localhost_exempted' => true,
                'auto_exempt_patterns' => [
                    '127.0.0.1',
                    '::1',
                    '192.168.*.*',
                    '10.*.*.*',
                    '172.16.*.*',
                ],
            ],
            'security' => [
                'log_blocked_requests' => true,
                'log_suspicious_requests' => true,
                'max_header_length' => 8192,
                'max_body_bytes' => 1048576,
                'max_user_agent_length' => 512,
            ],
            'logging' => [
                'level' => 'INFO',
                'format' => '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                'log_file' => null,
            ],
            'path_rules' => [],
        ];
    }

    private static function parseEnvValue(string $value, string $type)
    {
        if ($type === 'json') {
            $decoded = json_decode($value, true);
            return is_array($decoded) ? $decoded : [];
        }
        if ($type === 'bool') {
            return in_array(strtolower($value), ['true', '1', 'yes', 'on'], true);
        }

        if ($type === 'int') {
            return (int) $value;
        }

        if ($type === 'float') {
            return (float) $value;
        }

        if ($type === 'headers') {
            $trimmed = trim($value);
            if ($trimmed === '') {
                return [];
            }
            if ($trimmed[0] === '{' || $trimmed[0] === '[') {
                $decoded = json_decode($trimmed, true);
                if (is_array($decoded)) {
                    return $decoded;
                }
            }
            $parts = array_map('trim', explode(',', $value));
            return array_values(array_filter($parts, static function ($part): bool {
                return $part !== '';
            }));
        }

        if ($type === 'list') {
            $parts = array_map('trim', explode(',', $value));
            return array_values(array_filter($parts, static function ($part): bool {
                return $part !== '';
            }));
        }

        return $value;
    }

    private function deepMerge(array $base, array $update): array
    {
        foreach ($update as $key => $value) {
            if (isset($base[$key]) && is_array($base[$key]) && is_array($value)) {
                $base[$key] = $this->deepMerge($base[$key], $value);
            } else {
                $base[$key] = $value;
            }
        }

        return $base;
    }
}
