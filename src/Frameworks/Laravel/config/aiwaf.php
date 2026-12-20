<?php

// A comma-separated list from the environment; null when unset, so AIWAF's own default stays.
$list = static function (string $name): ?array {
    $value = env($name);
    if ($value === null || $value === '') {
        return null;
    }
    return array_values(array_filter(array_map('trim', explode(',', (string) $value)), 'strlen'));
};

return [
    // The AIWAF_* variables (and DO_NOT_TRACK) as the environment and .env give them now. config:cache keeps them, so
    // settings not listed below still apply once Laravel stops loading .env.
    'env' => (static function (): array {
        $values = [];
        // Some hosts disable getenv(); Laravel loads this file on every request.
        foreach ([function_exists('getenv') ? getenv() : [], $_ENV, $_SERVER] as $source) {
            foreach ((array) $source as $name => $value) {
                if (is_string($name) && (strncmp($name, 'AIWAF_', 6) === 0 || $name === 'DO_NOT_TRACK')
                    && is_string($value) && !isset($values[$name])) {
                    $values[$name] = $value;
                }
            }
        }
        return $values;
    })(),
    'profile' => env('AIWAF_PROFILE', 'balanced'),
    // The route policy `aiwaf:init` writes and checks and the middleware loads. Read here so that
    // `config:cache`, which stops Laravel loading .env, keeps it; unset means .aiwaf/paths.json.
    // A relative path is relative to the app's base path, for Artisan and HTTP alike.
    'manifest_path' => env('AIWAF_PATH_MANIFEST'),
    // Input schema sources `aiwaf:init` merges into the policy. Kept here for the same reason;
    // `init` fails, leaving the policy as it is, when one is set but can't be loaded.
    'input_sources' => [
        'openapi_path' => env('AIWAF_OPENAPI_PATH'),
        'recorded_path' => env('AIWAF_RECORDED_INPUTS_PATH'),
        'declared_path' => env('AIWAF_DECLARED_INPUTS_PATH'),
        // The live recorder: on, off, or the file to append observed inputs to (else recorded_path,
        // else the runtime folder). Read here too, so a cached config records where init reads.
        'record' => env('AIWAF_RECORD_INPUTS'),
    ],
    'storage' => [
        'backend' => env('AIWAF_STORAGE_BACKEND', 'file'),
        'file_path' => env('AIWAF_STORAGE_FILE_PATH', 'aiwaf_data.json'),
        'data_dir' => env('AIWAF_DATA_DIR', 'aiwaf_data'),
        'db_path' => env('AIWAF_STORAGE_DB_PATH', ''),
        'db_dsn' => env('AIWAF_STORAGE_DB_DSN', ''),
    ],
    'rate_limiting' => [
        'enabled' => env('AIWAF_RATE_LIMITING_ENABLED', true),
        // memory keeps counts per PHP process, so it never limits under PHP-FPM; use db, redis or apcu.
        'backend' => env('AIWAF_RATE_LIMIT_BACKEND', 'db'),
        'db_path' => env('AIWAF_RATE_LIMIT_DB_PATH', function_exists('app')
            && app() instanceof \Illuminate\Foundation\Application
            ? storage_path('aiwaf/rate_limit.sqlite') : 'aiwaf_data/rate_limit.sqlite'),
        'max_requests' => env('AIWAF_RATE_MAX_REQUESTS', 60),
        'window_seconds' => env('AIWAF_RATE_WINDOW_SECONDS', 60),
        'flood_threshold' => env('AIWAF_RATE_FLOOD_THRESHOLD', 40),
        // Limits `aiwaf:init` generates per route: tighten (only where stricter than the above),
        // replace (use them as they are) or off.
        'manifest_limits' => env('AIWAF_RATE_MANIFEST_LIMITS', 'tighten'),
    ],
    'logging_middleware' => [
        'enabled' => env('AIWAF_LOGGING_MIDDLEWARE_ENABLED', true),
        'log_dir' => env('AIWAF_LOGGING_MIDDLEWARE_DIR', 'aiwaf_logs'),
        'log_format' => env('AIWAF_LOGGING_MIDDLEWARE_FORMAT', 'combined'),
    ],
    'ip_keyword_block' => [
        'enabled' => env('AIWAF_IP_KEYWORD_BLOCK_ENABLED'),
        // Learn new probe keywords from the access log when training.
        'keyword_learning_enabled' => env('AIWAF_KEYWORD_LEARNING_ENABLED'),
        // Words the app's own paths use: never learned, and not blocked on known routes. Words in
        // the route manifest count already; list others here, e.g. ['hackathon', 'quarterly'].
        'allowed_path_keywords' => $list('AIWAF_ALLOWED_PATH_KEYWORDS'),
        // Words never learned or blocked anywhere.
        'exempt_keywords' => $list('AIWAF_EXEMPT_KEYWORDS'),
        // Most keywords one training run learns (10 unless set).
        'dynamic_top_n' => env('AIWAF_DYNAMIC_TOP_N'),
    ],
    'training' => [
        // Opt-in automatic retraining via Laravel's scheduler (`php artisan schedule:run`).
        'schedule_enabled' => env('AIWAF_TRAIN_SCHEDULE_ENABLED', false),
        'schedule_cron' => env('AIWAF_TRAIN_SCHEDULE_CRON', '0 3 * * *'),
    ],
    'exempt_paths' => (static function () use ($list): array {
        $raw = env('AIWAF_EXEMPT_PATHS');
        if ($raw === null) {
            return ['/favicon.ico', '/robots.txt', '/health', '/healthz', '/status', '/ping', '/metrics'];
        }
        return $list('AIWAF_EXEMPT_PATHS') ?? [];
    })(),
];
