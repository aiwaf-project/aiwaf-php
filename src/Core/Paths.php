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
        return self::$wordPressRoots[$content . "\0" . $root] ??= self::wordPressDataRoot($content, $root);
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
     * is served, so the name can't be guessed, Apache and IIS are told to refuse it, and uploads/
     * gets an index.php so its listing doesn't give the name away. Each plugin or theme gets its
     * own folder, marked with an owner file; a folder without that mark is never used. Two
     * processes that create one at once both settle on the first marked folder.
     */
    private static function wordPressDataRoot(string $content, string $root): string
    {
        $uploads = $content . '/uploads';
        $owner = hash('sha256', self::ownerName($content, $root));
        $find = static function () use ($uploads, $owner): ?string {
            $mine = [];
            foreach (glob($uploads . '/aiwaf-*', GLOB_ONLYDIR) ?: [] as $dir) {
                if (@file_get_contents($dir . '/' . self::OWNER_FILE) === $owner) {
                    $mine[] = $dir;
                }
            }
            sort($mine);
            return $mine[0] ?? null;
        };
        $found = $find();
        if ($found !== null) {
            return $found;
        }
        $dir = $uploads . '/aiwaf-' . bin2hex(random_bytes(12));
        if (!@mkdir($dir, 0777, true) && !is_dir($dir)) {
            error_log('[AIWAF] Cannot create a data folder in ' . $uploads . '; set AIWAF_RESOURCE_DIR and AIWAF_DATA_DIR to a writable folder outside the web root.');
            return $uploads . '/aiwaf';
        }
        if (!is_file($uploads . '/index.php')) {
            @file_put_contents($uploads . '/index.php', "<?php\n// Silence is golden.\n");
        }
        @file_put_contents($dir . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
        @file_put_contents($dir . '/web.config', "<?xml version=\"1.0\"?>\n<configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>\n");
        @file_put_contents($dir . '/index.php', "<?php\n// Silence is golden.\n");
        // Last, so a half-made folder is never picked.
        @file_put_contents($dir . '/' . self::OWNER_FILE, $owner);
        return $find() ?? $dir;
    }

    private const OWNER_FILE = '.aiwaf-owner';

    /**
     * Which install a data folder belongs to, by its path inside the site, so the folder is still
     * found after the site moves to another folder or server: inside wp-content (plugins/shop),
     * else inside the WordPress folder (ABSPATH, or the folder holding wp-content), with "." for
     * Composer at the site root. A folder outside the site (a symlinked plugin, say) falls back to
     * its full path.
     */
    private static function ownerName(string $content, string $root): string
    {
        $bases = [[$content, '']];
        if (defined('ABSPATH')) {
            $bases[] = [(string) constant('ABSPATH'), 'site:'];
        }
        $bases[] = [dirname($content), 'site:'];
        $roots = array_unique([realpath($root) ?: $root, $root]);
        foreach ($bases as [$base, $label]) {
            foreach (array_unique([$base, realpath($base) ?: $base]) as $baseCandidate) {
                $prefix = rtrim(str_replace('\\', '/', $baseCandidate), '/') . '/';
                foreach ($roots as $candidate) {
                    $candidate = rtrim(str_replace('\\', '/', $candidate), '/');
                    if ($candidate . '/' === $prefix) {
                        return $label . '.';
                    }
                    if (strpos($candidate, $prefix) === 0) {
                        return $label . substr($candidate, strlen($prefix));
                    }
                }
            }
        }
        return realpath($root) ?: $root;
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
