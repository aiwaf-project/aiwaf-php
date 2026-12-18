<?php
namespace AIWAF\Core;

/**
 * Where AIWAF keeps its runtime state: blocklist, learned keywords, trained model, feature log,
 * rate limit database and honeypot timing.
 *
 * AIWAF_RESOURCE_DIR wins. Installed with Composer, the default is <project>/aiwaf_data, outside
 * vendor/, which `composer install` replaces and deployments often make read-only. A checkout of
 * this repository keeps using its own resources/ folder.
 */
final class Paths
{
    public static function resourceDir(): string
    {
        $configured = getenv('AIWAF_RESOURCE_DIR');
        if (is_string($configured) && trim($configured) !== '') {
            return rtrim(trim($configured), '/\\');
        }
        $package = dirname(__DIR__, 2);
        $vendor = dirname($package, 2);
        if (is_file($vendor . '/autoload.php') && is_dir($vendor . '/composer')) {
            return dirname($vendor) . '/aiwaf_data';
        }
        return $package . '/resources';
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
