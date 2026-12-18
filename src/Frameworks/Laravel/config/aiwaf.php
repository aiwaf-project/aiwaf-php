<?php

return [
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
        'db_path' => env('AIWAF_RATE_LIMIT_DB_PATH', storage_path('aiwaf/rate_limit.sqlite')),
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
    'exempt_paths' => ['/favicon.ico', '/robots.txt', '/health', '/healthz', '/status', '/ping', '/metrics'],
];
