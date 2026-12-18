<?php
namespace AIWAF;

use AIWAF\Adapters\RateLimitAdapterInterface;
use AIWAF\RateLimit\DriverInterface;
use AIWAF\RateLimit\InMemoryDriver;

class RateLimiter
{
    private static ?DriverInterface $driver = null;
    private const DEFAULT_WINDOW = 60;

    public static function init(DriverInterface $driver): void
    {
        self::$driver = $driver;
    }

    public static function initAdapter(RateLimitAdapterInterface $adapter): void
    {
        self::$driver = $adapter->createDriver();
    }

    public static function hasDriver(): bool
    {
        return self::$driver !== null;
    }

    public static function check(string $ip, ?int $maxRequests = null, ?int $windowSeconds = null): bool
    {
        $max = $maxRequests !== null ? max(1, $maxRequests) : Config::$rateLimitPerMinute;
        return self::count($ip, $windowSeconds) > $max;
    }

    public static function count(string $key, ?int $windowSeconds = null): int
    {
        if (self::$driver === null) {
            self::$driver = new InMemoryDriver();
        }

        $window = $windowSeconds !== null ? max(1, $windowSeconds) : self::DEFAULT_WINDOW;
        return self::$driver->increment($key, $window);
    }
}
