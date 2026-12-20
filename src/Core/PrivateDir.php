<?php
namespace AIWAF\Core;

/**
 * Folders in the system temp folder that only this process's user can change, for state AIWAF must
 * trust: compiled model copies, request history and the feature-log count.
 */
final class PrivateDir
{
    /** sys_get_temp_dir()/aiwaf-<name>-<user id>. */
    public static function path(string $name): string
    {
        $user = function_exists('posix_geteuid') ? (string) posix_geteuid() : (string) getmyuid();
        return rtrim(sys_get_temp_dir(), '/\\') . '/aiwaf-' . $name . '-' . $user;
    }

    /**
     * Creates $dir with mode 0700 if needed; true when it is safe to use (see isSafe). An existing folder
     * is never made private after the fact: others may already have put files in it.
     */
    public static function ensure(string $dir): bool
    {
        if (!is_dir($dir) && @mkdir($dir, 0700)) {
            @chmod($dir, 0700);
        }
        return is_dir($dir) && self::isSafe($dir);
    }

    /**
     * $dir is owned by this user and not writable by group or others, and the folder above is sticky or
     * not writable by group or others, so nobody else can rename it away and put another in its place.
     * Windows has no such modes (PHP reports folders as 0777), so there only existence is checked: its
     * temp folder is under the user's own profile.
     */
    public static function isSafe(string $dir): bool
    {
        if (self::windows()) {
            return is_dir($dir);
        }
        if (!self::ownedAndClosed($dir)) {
            return false;
        }
        $parent = dirname($dir);
        clearstatcache(true, $parent);
        $perms = @fileperms($parent);
        return $perms !== false && (($perms & 0022) === 0 || ($perms & 01000) !== 0);
    }

    /** $target is owned by this user and not writable by group or others. */
    public static function ownedAndClosed(string $target): bool
    {
        if (self::windows()) {
            return file_exists($target);
        }
        clearstatcache(true, $target);
        $perms = @fileperms($target);
        if ($perms === false || ($perms & 0022) !== 0) {
            return false;
        }
        return !function_exists('posix_geteuid') || @fileowner($target) === posix_geteuid();
    }

    /** True on Windows. A property so tests can check the Windows branch on other systems. */
    public static ?bool $windows = null;

    private static function windows(): bool
    {
        return self::$windows ?? (PHP_OS_FAMILY === 'Windows');
    }
}
