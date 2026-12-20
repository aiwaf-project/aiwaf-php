<?php

declare(strict_types=1);

namespace AIWAF\Core;

final class GeoIP
{
    private static array $cache = [];
    /**
     * Best-effort country-code lookup using MaxMind DB reader if available.
     */
    public static function lookupCountry(string $ip, ?string $dbPath = null, int $cacheSeconds = 3600, string $cachePrefix = 'aiwaf:geo:'): ?string
    {
        $resolvedDbPath = self::resolveDbPath($dbPath);
        if ($resolvedDbPath === null) {
            return null;
        }
        $key = $cachePrefix . $resolvedDbPath . ':' . $ip;
        if ($cacheSeconds > 0 && isset(self::$cache[$key]) && self::$cache[$key][0] > time()) {
            return self::$cache[$key][1];
        }

        try {
            if (class_exists('MaxMind\\Db\\Reader')) {
                $readerClass = 'MaxMind\\Db\\Reader';
                $reader = new $readerClass($resolvedDbPath);
                $raw = $reader->get($ip);
                $reader->close();
            } else {
                $reader = new MmdbReader($resolvedDbPath);
                $raw = $reader->get($ip);
            }

            if (!is_array($raw)) {
                return null;
            }

            $code = self::extractCountryCode($raw);
            $country = $code !== '' ? strtoupper($code) : null;
            if ($cacheSeconds > 0) {
                if (count(self::$cache) >= 4096) {
                    array_shift(self::$cache);
                }
                self::$cache[$key] = [time() + $cacheSeconds, $country];
            }
            return $country;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Resolve an explicit database path or default to bundled geolock DB.
     */
    private static function resolveDbPath(?string $dbPath): ?string
    {
        if (is_string($dbPath) && $dbPath !== '') {
            return file_exists($dbPath) ? $dbPath : null;
        }

        $defaultPath = dirname(__DIR__) . '/geolock/ipinfo_lite.mmdb';
        if (file_exists($defaultPath)) {
            return $defaultPath;
        }

        return null;
    }

    /**
     * @param array<string, mixed> $raw
     */
    private static function extractCountryCode(array $raw): string
    {
        foreach (['country_code', 'country_code2', 'country_code3'] as $key) {
            if (isset($raw[$key]) && is_string($raw[$key]) && $raw[$key] !== '') {
                return $raw[$key];
            }
        }

        if (isset($raw['country']) && is_array($raw['country'])) {
            $country = $raw['country'];
            if (isset($country['iso_code']) && is_string($country['iso_code'])) {
                return $country['iso_code'];
            }
        }

        if (isset($raw['country']) && is_string($raw['country'])) {
            return $raw['country'];
        }

        return '';
    }
}
