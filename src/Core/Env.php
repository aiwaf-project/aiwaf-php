<?php
namespace AIWAF\Core;

/**
 * AIWAF's environment variables, looked up in order in:
 * - getenv(): the process environment;
 * - $_ENV and $_SERVER, where Dotenv libraries put .env values without calling putenv() (Symfony's
 *   since Symfony 5, and vlucas/phpdotenv's immutable loader);
 * - inside Laravel, the values config/aiwaf.php kept from the environment and .env (its `env`
 *   entry): after `php artisan config:cache` Laravel no longer loads .env.
 * A request can't set these: PHP stores request headers as HTTP_* names.
 */
final class Env
{
    /**
     * The process environment when this file was loaded (Composer loads it with the autoloader), so a
     * variable cleared later with putenv() stays cleared even though $_ENV and $_SERVER keep it.
     *
     * @var array<string, string>|null
     */
    private static ?array $startup = null;

    /** @internal Called once, when this file is loaded. */
    public static function rememberStartup(): void
    {
        // Some hosts disable getenv(); this runs with the autoloader, so it must not fail there.
        if (function_exists('getenv')) {
            self::$startup ??= getenv();
        }
    }

    /** @return string|false The variable's value, or false when it is set nowhere. */
    public static function get(string $name)
    {
        $value = self::process($name);
        if ($value !== false) {
            return $value;
        }
        $kept = \AIWAF\Config::laravelKeptEnvironment();
        return isset($kept[$name]) && is_string($kept[$name]) ? $kept[$name] : false;
    }

    /**
     * A file or folder setting: a relative value is relative to the app's root (Paths::appRoot()),
     * never to the current folder, which under PHP-FPM is usually public/ and would put AIWAF's
     * files where anyone can download them.
     *
     * @return string|false
     */
    public static function path(string $name)
    {
        $value = self::get($name);
        if ($value === false || trim($value) === '') {
            return $value;
        }
        return self::fromRoot(trim($value));
    }

    /** $path, or for a relative one, the same path under the app's root (see path()). */
    public static function fromRoot(string $path): string
    {
        if (PathManifest::isAbsolutePath($path)) {
            return $path;
        }
        return Paths::appRoot() . '/' . $path;
    }

    /**
     * The variable from getenv(), $_ENV or $_SERVER, without the Laravel fallback.
     *
     * @return string|false
     */
    public static function process(string $name)
    {
        $value = function_exists('getenv') ? getenv($name) : false;
        if ($value !== false) {
            return $value;
        }
        // Set when the process started and cleared since: $_ENV and $_SERVER still hold the old value.
        if (self::$startup !== null && array_key_exists($name, self::$startup)) {
            return false;
        }
        if (isset($_ENV[$name]) && is_string($_ENV[$name])) {
            return $_ENV[$name];
        }
        return isset($_SERVER[$name]) && is_string($_SERVER[$name]) ? $_SERVER[$name] : false;
    }
}

Env::rememberStartup();
