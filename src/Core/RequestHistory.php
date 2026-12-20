<?php

namespace AIWAF\Core;

/**
 * Rolling per-IP request history window storing [timestamp, path, status, response_time] entries.
 *
 * Each IP has its own small file, so a request reads and writes only its own IP's entries, whatever the
 * number of IPs, and concurrent requests from one IP don't erase each other's entries (each update holds
 * a lock on the file). Files of IPs that stopped sending requests are removed once per window. By
 * default the files are in a folder in the system temp folder that only this user can change
 * (aiwaf-history-<user id>); setStoragePath() or AIWAF_REQUEST_HISTORY_FILE names another place, and
 * each IP's file is that path followed by "." and a hash of the IP.
 */
final class RequestHistory
{
    public const DEFAULT_WINDOW_SECONDS = 60.0;
    public const MAX_ENTRIES_PER_IP = 100;
    /** In memory, one record in this many also drops IPs whose entries have all expired. */
    private const SWEEP_EVERY = 200;

    /** @var array<string, array<int, array{0:float, 1:string, 2:int, 3:float}>> */
    private static array $memory = [];

    /** @var string|null */
    private static ?string $storagePath = null;

    public static function setStoragePath(?string $path): void
    {
        self::$storagePath = ($path !== null && $path !== '') ? $path : null;
    }

    /**
     * Where the IP files go: each IP's file is this path, ".", and a hash of the IP. Null means in memory
     * (the memory backend, or a folder that isn't safe to use).
     */
    public static function resolveStoragePath(?RuntimeConfig $config = null): ?string
    {
        if (self::$storagePath !== null) {
            return self::$storagePath;
        }

        $env = \AIWAF\Core\Env::path('AIWAF_REQUEST_HISTORY_FILE');
        if (is_string($env) && trim($env) !== '') {
            return trim($env);
        }

        if ($config !== null) {
            $backend = strtolower((string) $config->get('storage.backend', 'file'));
            if ($backend === 'memory') {
                return null;
            }
            $dataDir = (string) $config->get('storage.data_dir', StorageSchema::DEFAULT_DATA_DIR);
            // Other users can't plant or swap history here (the old shared file in /tmp let them).
            $dir = PrivateDir::path('history');
            if (!PrivateDir::ensure($dir)) {
                return null;
            }
            return $dir . DIRECTORY_SEPARATOR . substr(md5($dataDir . '|' . $backend), 0, 12);
        }

        return null;
    }

    public static function reset(): void
    {
        self::$memory = [];
        $path = self::resolveStoragePath();
        if ($path !== null) {
            foreach (self::ipFiles($path) as $file) {
                @unlink($file);
            }
            @unlink($path . '.swept');
        }
    }

    public static function record(
        string $ip,
        string $path,
        int $statusCode,
        float $responseTime,
        ?float $now = null,
        float $windowSeconds = self::DEFAULT_WINDOW_SECONDS,
        ?RuntimeConfig $config = null
    ): void {
        if ($ip === '') {
            return;
        }

        $ts = $now ?? microtime(true);
        $update = static function (array $history) use ($ts, $windowSeconds, $path, $statusCode, $responseTime): array {
            $history = Anomaly::trimHistory($history, $ts, $windowSeconds);
            $history[] = [$ts, $path, $statusCode, max(0.0, $responseTime)];
            if (count($history) > self::MAX_ENTRIES_PER_IP) {
                $history = array_slice($history, -self::MAX_ENTRIES_PER_IP);
            }
            return $history;
        };

        $base = self::resolveStoragePath($config);
        if ($base === null) {
            self::$memory[$ip] = $update(self::$memory[$ip] ?? []);
            if (mt_rand(1, self::SWEEP_EVERY) === 1) {
                foreach (self::$memory as $key => $entries) {
                    if (Anomaly::trimHistory($entries, $ts, $windowSeconds) === []) {
                        unset(self::$memory[$key]);
                    }
                }
            }
            return;
        }

        $file = self::ipFile($base, $ip);
        $dir = dirname($file);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $handle = @fopen($file, 'c+');
        if ($handle === false) {
            return;
        }
        try {
            if (!flock($handle, LOCK_EX)) {
                return;
            }
            $old = (string) stream_get_contents($handle);
            $new = (string) json_encode($update(self::decode($old)));
            ftruncate($handle, 0);
            rewind($handle);
            if (fwrite($handle, $new) !== strlen($new) || !fflush($handle)) {
                // A full disk or quota: put the previous entries back (truncating freed their space)
                // rather than leave the IP with no history.
                ftruncate($handle, 0);
                rewind($handle);
                fwrite($handle, $old);
                fflush($handle);
            }
            flock($handle, LOCK_UN);
        } finally {
            fclose($handle);
        }

        // At most once per window (the marker's time says when it last ran), so the cost of looking at
        // every IP's file is spread over a window's requests, however many IPs there are.
        $marker = $base . '.swept';
        $swept = @filemtime($marker);
        if ($swept === false || $swept < $ts - max($windowSeconds, 1.0)) {
            @touch($marker);
            self::sweep($base, $ts, $windowSeconds);
        }
    }

    /**
     * @return array<int, array{0:float, 1:string, 2:int, 3:float}>
     */
    public static function get(
        string $ip,
        ?float $now = null,
        float $windowSeconds = self::DEFAULT_WINDOW_SECONDS,
        ?RuntimeConfig $config = null
    ): array {
        if ($ip === '') {
            return [];
        }

        $ts = $now ?? microtime(true);
        $base = self::resolveStoragePath($config);
        if ($base === null) {
            $history = self::$memory[$ip] ?? [];
        } else {
            $history = [];
            $handle = @fopen(self::ipFile($base, $ip), 'r');
            if ($handle !== false) {
                if (flock($handle, LOCK_SH)) {
                    $history = self::decode(stream_get_contents($handle));
                    flock($handle, LOCK_UN);
                }
                fclose($handle);
            }
        }
        return Anomaly::trimHistory($history, $ts, $windowSeconds);
    }

    /**
     * Earlier versions kept every IP in one file, sys_get_temp_dir()/aiwaf_request_history_<hash>.json.
     * It is no longer read; delete it if this user owns it, as it lists every client seen.
     */
    private static function removeOldSharedFile(string $base): void
    {
        $hash = basename($base);
        if (preg_match('/^[0-9a-f]{12}$/', $hash) !== 1) {
            return;
        }
        $old = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'aiwaf_request_history_' . $hash . '.json';
        if (is_file($old) && (!function_exists('posix_geteuid') || @fileowner($old) === posix_geteuid())) {
            @unlink($old);
        }
    }

    private static function ipFile(string $base, string $ip): string
    {
        return $base . '.' . sha1($ip);
    }

    /** @return array<int, string> */
    private static function ipFiles(string $base): array
    {
        return array_values(array_filter(glob($base . '.*') ?: [],
            static fn(string $file): bool => preg_match('/\.[0-9a-f]{40}$/', $file) === 1));
    }

    /** Removes the files of IPs with no entries left in the window (nothing written to them since). */
    private static function sweep(string $base, float $now, float $windowSeconds): void
    {
        self::removeOldSharedFile($base);
        $cutoff = $now - max($windowSeconds, 1.0);
        foreach (self::ipFiles($base) as $file) {
            $mtime = @filemtime($file);
            if ($mtime === false || $mtime >= $cutoff) {
                continue;
            }
            // Under the lock, and only if no request wrote to it meanwhile, so no new entry is lost.
            $handle = @fopen($file, 'r');
            if ($handle === false) {
                continue;
            }
            if (flock($handle, LOCK_EX | LOCK_NB)) {
                clearstatcache(true, $file);
                $mtime = @filemtime($file);
                if ($mtime !== false && $mtime < $cutoff) {
                    @unlink($file);
                }
                flock($handle, LOCK_UN);
            }
            fclose($handle);
        }
    }

    /**
     * @param string|false $raw
     * @return array<int, array{0:float, 1:string, 2:int, 3:float}>
     */
    private static function decode($raw): array
    {
        if (!is_string($raw) || $raw === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? array_values(array_filter($decoded, 'is_array')) : [];
    }
}
