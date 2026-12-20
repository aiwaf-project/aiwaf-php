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

    public static function knownPath(string $path, string $base): bool
    {
        $root = realpath($base);
        $path = rawurldecode($path);
        if ($base === '' || !$root || $root === '/' || strpbrk($path, "\0\\") !== false
            || preg_match('~(?:^|/)\.[^/]*~', $path)) {
            return false;
        }
        $path = '/' . ltrim($path, '/');
        // Installed under a sub-path, or a site of a subdirectory network: the URL starts with that
        // site's path (/blog/wp-login.php, /site2/wp-admin/), the files don't.
        $candidates = [$path];
        foreach (self::sitePaths() as $prefix) {
            if (strpos($path, $prefix . '/') === 0) {
                $candidates[] = substr($path, strlen($prefix));
            }
        }
        foreach ($candidates as $candidate) {
            if (self::coreFileExists($root, trim($candidate, '/')) || self::contentFileExists($candidate)) {
                return true;
            }
        }
        return false;
    }

    public static function canEditCode(string $path, string $method): bool
    {
        if (!in_array($method, ['POST', 'PUT', 'PATCH'], true)
            || !function_exists('current_user_can') || !function_exists('wp_verify_nonce')) {
            return false;
        }
        $route = self::restRoute($path);
        if ($route === null || !preg_match('~^/wp/v2/(posts|pages)(?:/([1-9][0-9]*))?/?$~D', $route, $match)) {
            return false;
        }
        $nonce = $_SERVER['HTTP_X_WP_NONCE'] ?? '';
        if (!is_string($nonce) || $nonce === '' || !wp_verify_nonce($nonce, 'wp_rest')) {
            return false;
        }
        return isset($match[2]) ? current_user_can('edit_post', (int) $match[2])
            : current_user_can($match[1] === 'pages' ? 'edit_pages' : 'edit_posts');
    }

    /** URL paths this site is served under (site_url, network_site_url), without the trailing slash. */
    private static function sitePaths(): array
    {
        $paths = [];
        foreach (['site_url', 'network_site_url'] as $function) {
            if (function_exists($function)) {
                $urlPath = rtrim((string) parse_url((string) $function('/'), PHP_URL_PATH), '/');
                if ($urlPath !== '') {
                    $paths[] = $urlPath;
                }
            }
        }
        return array_values(array_unique($paths));
    }

    /** A WordPress entry point or core folder under the installation root. */
    private static function coreFileExists(string $root, string $relative): bool
    {
        if (strpos($relative, 'index.php/') === 0
            && !\AIWAF\Core\ProbePathPolicy::isProbe(substr($relative, 9), false)) {
            $relative = 'index.php';
        }
        if (!preg_match('~^(?:wp-admin(?:/.*)?|wp-includes/.*|wp-content/(?:plugins|themes)/.*|index\.php|xmlrpc\.php|wp-(?:login|cron|comments-post|signup|activate|trackback|links-opml|mail)\.php)$~D', $relative)
            || preg_match('~\.(?:bak|sql|old|orig|ini|log|zip)$~iD', $relative)) {
            return false;
        }
        return self::existsUnder($root, $relative);
    }

    /** A plugin or theme file in the content folder, wherever WP_CONTENT_DIR and content_url() put it. */
    private static function contentFileExists(string $path): bool
    {
        if (!defined('WP_CONTENT_DIR') || !function_exists('content_url')) {
            return false;
        }
        $prefix = rtrim((string) parse_url((string) content_url(), PHP_URL_PATH), '/');
        if ($prefix === '' || strpos($path, $prefix . '/') !== 0) {
            return false;
        }
        $relative = trim(substr($path, strlen($prefix)), '/');
        $root = realpath((string) constant('WP_CONTENT_DIR'));
        return $root !== false && $root !== '/' && preg_match('~^(?:plugins|themes)/.+~', $relative) === 1
            && !preg_match('~\.(?:bak|sql|old|orig|ini|log|zip)$~iD', $relative)
            && self::existsUnder($root, $relative);
    }

    private static function existsUnder(string $root, string $relative): bool
    {
        $file = realpath($root . '/' . $relative);
        return $file !== false && strpos($file, $root . DIRECTORY_SEPARATOR) === 0
            && (is_file($file) || is_dir($file));
    }

    /**
     * The REST route a request names: ?rest_route= (plain permalinks), else the path under the REST
     * prefix from rest_url(), which includes any sub-path or subdirectory site (/blog/wp-json).
     */
    private static function restRoute(string $path): ?string
    {
        if (isset($_GET['rest_route'])) {
            return is_string($_GET['rest_route']) ? '/' . ltrim($_GET['rest_route'], '/') : null;
        }
        $prefix = '/wp-json';
        if (function_exists('rest_url')) {
            $restPath = rtrim((string) parse_url((string) rest_url(), PHP_URL_PATH), '/');
            // Plain permalinks give .../index.php?rest_route=, handled above.
            if ($restPath !== '' && substr($restPath, -4) !== '.php') {
                $prefix = $restPath;
            }
        }
        return strpos($path, $prefix . '/') === 0 ? substr($path, strlen($prefix)) : null;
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
        AIWAF::recordResponseOnce(is_int($status) && $status > 0 ? $status : 200);
    }

    /** WP-CLI and other command-line runs fire init too, but they aren't HTTP requests. */
    private static function isCli(): bool
    {
        return PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg' || (defined('WP_CLI') && WP_CLI);
    }
}
