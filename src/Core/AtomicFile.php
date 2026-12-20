<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Safe changes to AIWAF's own data files when several PHP workers share them.
 */
final class AtomicFile
{
    /**
     * Runs $callback holding an exclusive lock on "$path.lock", so a read-modify-write of $path
     * isn't interleaved with another one and its change lost. Not re-entrant: don't nest two
     * locks on one path in a process.
     *
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public static function locked(string $path, callable $callback)
    {
        $dir = dirname($path);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        $lock = @fopen($path . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            if ($lock !== false) {
                fclose($lock);
            }
            throw new \RuntimeException('Unable to lock ' . $path);
        }
        try {
            return $callback();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /**
     * Replaces $path with $contents only once they are written in full to a new file beside it,
     * so readers never see a part-written file and a full disk leaves the old one in place.
     * Returns false, leaving $path as it was, when the write fails.
     */
    public static function write(string $path, string $contents): bool
    {
        $dir = dirname($path);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        // A random name: threaded runtimes run several requests in one process.
        $tmp = $path . '.tmp.' . bin2hex(random_bytes(6));
        $handle = @fopen($tmp, 'xb');
        $written = false;
        if ($handle !== false) {
            $written = @fwrite($handle, $contents) === strlen($contents) && @fflush($handle);
            if ($written && function_exists('fsync')) {
                @fsync($handle);
            }
            fclose($handle);
        }
        if (!$written || !@rename($tmp, $path)) {
            @unlink($tmp);
            return false;
        }
        return true;
    }
}
