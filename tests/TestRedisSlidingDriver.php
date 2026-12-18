<?php

use AIWAF\RateLimit\RedisSlidingDriver;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestRedisSlidingDriver extends TestCase
{
    public function testSendsBoundedAtomicWindowToRedis(): void
    {
        $redis = new class {
            public array $arguments = [];
            public function eval($script, $arguments, $numKeys): int
            {
                $this->arguments = [$script, $arguments, $numKeys];
                return 3;
            }
        };
        $driver = new RedisSlidingDriver($redis, static function (): float { return 120.0; });
        $this->assertSame(3, $driver->increment('203.0.113.1:/api', 60));
        [$script, $args, $numKeys] = $redis->arguments;
        $this->assertStringContainsString('ZREMRANGEBYSCORE', $script);
        $this->assertSame(1, $numKeys);
        $this->assertSame('60', $args[1]);
        $this->assertSame('120', $args[2]);
        $this->assertSame('61', $args[4]);
    }

    public function testLiveRedisWindowWhenConfigured(): void
    {
        $host = getenv('AIWAF_TEST_REDIS_HOST');
        if (!class_exists('Redis') || !is_string($host) || $host === '') {
            $this->markTestSkipped('Set AIWAF_TEST_REDIS_HOST with ext-redis to run this integration test.');
        }
        $redis = new Redis();
        $redis->connect($host, (int) (getenv('AIWAF_TEST_REDIS_PORT') ?: 6379), 1.5);
        $key = 'test:' . bin2hex(random_bytes(8));
        $now = 59.0;
        $driver = new RedisSlidingDriver($redis, static function () use (&$now): float { return $now; });
        $this->assertSame(1, $driver->increment($key, 60));
        $now = 60.0;
        $this->assertSame(2, $driver->increment($key, 60));
        $now = 120.0;
        $this->assertSame(1, $driver->increment($key, 60));
    }
}
