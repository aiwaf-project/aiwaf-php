<?php

use AIWAF\RateLimit\InMemoryDriver;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestSlidingWindow extends TestCase
{
    public function testOldHitsExpireAcrossFixedBucketBoundary(): void
    {
        $now = 59.0;
        $driver = new InMemoryDriver(static function () use (&$now): float { return $now; });
        $this->assertSame(1, $driver->increment('ip:/path', 60));
        $now = 60.0;
        $this->assertSame(2, $driver->increment('ip:/path', 60));
        $now = 119.0;
        $this->assertSame(2, $driver->increment('ip:/path', 60));
        $now = 120.0;
        $this->assertSame(2, $driver->increment('ip:/path', 60));
    }
}
