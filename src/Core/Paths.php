<?php
namespace AIWAF\Core;

/**
 * Where AIWAF keeps its runtime state: blocklist, learned keywords, trained model, feature log,
 * rate limit database and honeypot timing.
 *
 * AIWAF_RESOURCE_DIR wins. Installed with Composer, the default is <project>/aiwaf_data (appRoot()), outside
 * vendor/, which `composer install` replaces and deployments often make read-only. A checkout of
 * this repository keeps using its own resources/ folder.
 */
final class Paths
{
    public static function resourceDir(): string
    {
        $configured = \AIWAF\Core\Env::path('AIWAF_RESOURCE_DIR');
        if (is_string($configured) && trim($configured) !== '') {
            return rtrim(trim($configured), '/\\');
        }
        $package = dirname(__DIR__, 2);
        $vendor = dirname($package, 2);
        if (is_file($vendor . '/autoload.php') && is_dir($vendor . '/composer')) {
            return self::outsideWordPress(dirname($vendor)) . '/aiwaf_data';
        }
        $safeRoot = self::outsideWordPress($package);
        return $safeRoot === $package ? $package . '/resources' : $safeRoot . '/aiwaf_data';
    }

    /**
     * The application's root: the folder holding vendor/ when installed with Composer, otherwise
     * this package's folder.
     */
    public static function projectRoot(): string
    {
        $package = dirname(__DIR__, 2);
        $vendor = dirname($package, 2);
        if (is_file($vendor . '/autoload.php') && is_dir($vendor . '/composer')) {
            return dirname($vendor);
        }
        return $package;
    }

    /**
     * The folder relative file settings are resolved against: the Laravel base path, else the
     * folder holding vendor/. For a WordPress plugin or theme that bundles AIWAF, that folder is
     * served and replaced on every update, so a private folder under uploads/ is used instead.
     */
    public static function appRoot(): string
    {
        return self::outsideWordPress(\AIWAF\Config::laravelBasePath() ?? self::projectRoot());
    }

    /** @var array<string, string> */
    private static array $wordPressRoots = [];

    private static function outsideWordPress(string $root): string
    {
        $content = self::wordPressContentDir($root);
        if ($content === null) {
            return $root;
        }
        return self::$wordPressRoots[$content] ??= self::wordPressDataRoot($content);
    }

    /** The wp-content folder when $root is a plugin, theme or other folder WordPress serves. */
    private static function wordPressContentDir(string $root): ?string
    {
        $real = realpath($root) ?: $root;
        // <content>/plugins/<name>, found from the path alone: commands such as `aiwaf init` don't
        // load WordPress, and must pick the same folder as web requests. Bedrock keeps WordPress
        // in a subfolder (web/wp) beside its content folder (web/app).
        $parent = dirname($real);
        if (in_array(basename($parent), ['plugins', 'mu-plugins', 'themes'], true)) {
            $content = dirname($parent);
            $site = dirname($content);
            if (is_dir($content . '/plugins') && is_dir($content . '/themes')
                && (is_file($site . '/wp-load.php') || (glob($site . '/*/wp-load.php') ?: []) !== [])) {
                return $content;
            }
        }
        if (!defined('ABSPATH')) {
            return null;
        }
        $content = defined('WP_CONTENT_DIR') ? (string) constant('WP_CONTENT_DIR')
            : rtrim((string) constant('ABSPATH'), '/\\') . '/wp-content';
        $served = [(string) constant('ABSPATH'), $content, defined('WP_PLUGIN_DIR') ? (string) constant('WP_PLUGIN_DIR') : ''];
        foreach ($served as $dir) {
            $dir = rtrim($dir, '/\\');
            if ($dir === '') {
                continue;
            }
            foreach (array_unique([$dir, realpath($dir) ?: $dir]) as $candidate) {
                if ($real === $candidate || strpos($real . '/', $candidate . '/') === 0) {
                    return rtrim($content, '/\\');
                }
            }
        }
        return null;
    }

    /**
     * <content>/uploads/aiwaf-<random>: WordPress keeps uploads/ writable and across updates. It
     * is served, so the name can't be guessed, and Apache is told to refuse it. Every process
     * uses the first such folder, so two created at once still end up sharing one.
     */
    private static function wordPressDataRoot(string $content): string
    {
        $uploads = $content . '/uploads';
        $existing = glob($uploads . '/aiwaf-*', GLOB_ONLYDIR) ?: [];
        if ($existing === []) {
            $dir = $uploads . '/aiwaf-' . bin2hex(random_bytes(12));
            if (!@mkdir($dir, 0777, true) && !is_dir($dir)) {
                error_log('[AIWAF] Cannot create a data folder in ' . $uploads . '; set AIWAF_RESOURCE_DIR and AIWAF_DATA_DIR to a writable folder outside the web root.');
                return $uploads . '/aiwaf';
            }
            @file_put_contents($dir . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
            @file_put_contents($dir . '/index.php', "<?php\n// Silence is golden.\n");
            $existing = glob($uploads . '/aiwaf-*', GLOB_ONLYDIR) ?: [$dir];
        }
        sort($existing);
        return $existing[0];
    }

    public static function resource(string $name): string
    {
        return self::resourceDir() . '/' . $name;
    }

    /** Creates the folder for $file if needed; false when it can't be created. */
    public static function ensureParent(string $file): bool
    {
        $dir = dirname($file);
        return is_dir($dir) || @mkdir($dir, 0775, true) || is_dir($dir);
    }
}
