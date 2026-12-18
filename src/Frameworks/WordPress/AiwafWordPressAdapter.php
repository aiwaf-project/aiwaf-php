<?php

namespace AIWAF\Frameworks\WordPress;

use AIWAF\AIWAF;

/**
 * WordPress integration helper hooking AIWAF request protection and post-response telemetry
 * into WordPress lifecycle hooks (init / shutdown) without requiring Composer globals.
 */
class AiwafWordPressAdapter
{
    private static bool $registered = false;

    /**
     * Register WordPress init and shutdown hooks when running inside WordPress.
     */
    public static function register(): void
    {
        if (self::$registered || !function_exists('add_action')) {
            return;
        }
        self::$registered = true;

        add_action('init', [self::class, 'onInit'], 0);
        add_action('shutdown', [self::class, 'onShutdown'], PHP_INT_MAX);
    }

    public static function onInit(): void
    {
        if (self::isCli()) {
            return;
        }
        $authenticated = function_exists('is_user_logged_in') && (bool) is_user_logged_in();
        $routeOptions = [];

        if (function_exists('apply_filters')) {
            $routeOptions = (array) apply_filters('aiwaf_route_options', []);
            if (apply_filters('aiwaf_is_exempt_request', false)) {
                $routeOptions['exempt'] = true;
            }
        }

        AIWAF::beginRequest();
        AIWAF::protect($authenticated, null, $routeOptions);
    }

    public static function onShutdown(): void
    {
        if (self::isCli()) {
            return;
        }
        $status = http_response_code();
        AIWAF::recordResponse(is_int($status) && $status > 0 ? $status : 200);
    }

    /** WP-CLI and other command-line runs fire init too, but they aren't HTTP requests. */
    private static function isCli(): bool
    {
        return PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg' || (defined('WP_CLI') && WP_CLI);
    }
}
