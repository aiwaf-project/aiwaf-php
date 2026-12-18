<?php

namespace AIWAF\Core;

/**
 * Rolling per-IP request history window storing [timestamp, path, status, response_time] entries.
 */
final class RequestHistory
{
    public const DEFAULT_WINDOW_SECONDS = 60.0;
    public const MAX_ENTRIES_PER_IP = 100;

    /** @var array<string, array<int, array{0:float, 1:string, 2:int, 3:float}>> */
    private static array $memory = [];

    /** @var string|null */
    private static ?string $storagePath = null;

    public static function setStoragePath(?string $path): void
    {
        self::$storagePath = ($path !== null && $path !== '') ? $path : null;
    }

    public static function resolveStoragePath(?RuntimeConfig $config = null): ?string
    {
        if (self::$storagePath !== null) {
            return self::$storagePath;
        }

        $env = getenv('AIWAF_REQUEST_HISTORY_FILE');
        if (is_string($env) && trim($env) !== '') {
            return trim($env);
        }

        if ($config !== null) {
            $backend = strtolower((string) $config->get('storage.backend', 'file'));
            if ($backend === 'memory') {
                return null;
            }
            $dataDir = (string) $config->get('storage.data_dir', StorageSchema::DEFAULT_DATA_DIR);
            return rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR
                . 'aiwaf_request_history_' . substr(md5($dataDir . '|' . $backend), 0, 12) . '.json';
        }

        return null;
    }

    public static function reset(): void
    {
        self::$memory = [];
        $path = self::resolveStoragePath();
        if ($path !== null && file_exists($path)) {
            @unlink($path);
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
        $storageFile = self::resolveStoragePath($config);
        $store = $storageFile !== null ? self::readFileStore($storageFile) : self::$memory;

        $history = isset($store[$ip]) && is_array($store[$ip]) ? $store[$ip] : [];
        $history = Anomaly::trimHistory($history, $ts, $windowSeconds);
        $history[] = [$ts, $path, $statusCode, max(0.0, $responseTime)];
        if (count($history) > self::MAX_ENTRIES_PER_IP) {
            $history = array_slice($history, -self::MAX_ENTRIES_PER_IP);
        }
        $store[$ip] = $history;

        if ($storageFile !== null) {
            self::writeFileStore($storageFile, $store);
        } else {
            self::$memory = $store;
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
        $storageFile = self::resolveStoragePath($config);
        $store = $storageFile !== null ? self::readFileStore($storageFile) : self::$memory;
        $history = isset($store[$ip]) && is_array($store[$ip]) ? $store[$ip] : [];
        return Anomaly::trimHistory($history, $ts, $windowSeconds);
    }

    /**
     * @return array<string, array<int, array{0:float, 1:string, 2:int, 3:float}>>
     */
    private static function readFileStore(string $file): array
    {
        if (!file_exists($file)) {
            return [];
        }
        $raw = @file_get_contents($file);
        if (!is_string($raw) || $raw === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string, array<int, array{0:float, 1:string, 2:int, 3:float}>> $store
     */
    private static function writeFileStore(string $file, array $store): void
    {
        $dir = dirname($file);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        $tmp = $file . '.tmp.' . getmypid();
        @file_put_contents($tmp, json_encode($store), LOCK_EX);
        @rename($tmp, $file);
    }
}
