<?php

use AIWAF\RateLimit\SqliteSlidingDriver;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestSqliteSlidingDriver extends TestCase
{
    public function testCountsWithinSlidingWindowAndAcrossInstances(): void
    {
        if (!extension_loaded('pdo_sqlite')) $this->markTestSkipped('pdo_sqlite is unavailable');
        $path = tempnam(sys_get_temp_dir(), 'aiwaf_rate_');
        try {
            $now = 59.0;
            $clock = static function () use (&$now): float { return $now; };
            $a = new SqliteSlidingDriver(new PDO('sqlite:' . $path), $clock);
            $b = new SqliteSlidingDriver(new PDO('sqlite:' . $path), $clock);
            $this->assertSame(1, $a->increment('ip:/a', 60));
            $now = 60.0;
            $this->assertSame(2, $b->increment('ip:/a', 60));
            $this->assertSame(1, $b->increment('ip:/b', 60));
            $now = 120.0;
            $this->assertSame(1, $a->increment('ip:/a', 60));
        } finally {
            @unlink($path);
        }
    }
}
