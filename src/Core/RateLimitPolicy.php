<?php
namespace AIWAF\Core;

final class RateLimitPolicy
{
    public const ALLOW = 'allow';
    public const THROTTLE = 'throttle';
    public const FLOOD_BLOCK = 'flood_block';

    public static function normalizeRateKeyMode(string $mode): string
    {
        $normalized = strtolower(trim($mode));
        if ($normalized === 'ip' || $normalized === 'ip_only') {
            return 'ip';
        }
        return 'ip_path';
    }

    public static function key(string $ip, string $path, string $mode): string
    {
        return self::normalizeRateKeyMode($mode) === 'ip'
            ? $ip : $ip . ':' . ($path !== '' ? $path : 'unknown');
    }

    public static function buildKey(string $prefix, string $ip, string $path, string $keyMode = 'ip_path', string $appKey = ''): string
    {
        $mode = self::normalizeRateKeyMode($keyMode);
        $ipValue = $ip !== '' ? $ip : 'unknown';
        $pathValue = $path !== '' ? $path : 'unknown';
        $appPart = $appKey !== '' ? $appKey . ':' : '';
        if ($mode === 'ip') {
            return $prefix . ':' . $appPart . $ipValue;
        }
        return $prefix . ':' . $appPart . $ipValue . ':' . $pathValue;
    }

    public static function action(int $count, int $maxRequests, int $floodThreshold): string
    {
        if ($count > $floodThreshold) return self::FLOOD_BLOCK;
        if ($count > $maxRequests) return self::THROTTLE;
        return self::ALLOW;
    }

    /**
     * Evaluate sliding-window rate limit matching Python's evaluate_rate_limit.
     *
     * @param array<int, float|int> $timestamps
     * @return array{action:string, count:int, timestamps:array<int, float>}
     */
    public static function evaluate(
        array $timestamps,
        float $now,
        float $windowSeconds,
        int $maxRequests,
        int $floodThreshold
    ): array {
        $window = max($windowSeconds, 1.0);
        $trimmed = [];
        foreach ($timestamps as $t) {
            $ts = (float) $t;
            if (($now - $ts) < $window) {
                $trimmed[] = $ts;
            }
        }
        $trimmed[] = $now;
        $count = count($trimmed);
        return [
            'action' => self::action($count, $maxRequests, $floodThreshold),
            'count' => $count,
            'timestamps' => $trimmed,
        ];
    }
}
