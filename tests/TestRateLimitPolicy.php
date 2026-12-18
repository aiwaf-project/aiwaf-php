<?php

use AIWAF\Core\RateLimitPolicy;
use AIWAF\Core\BlockResponses;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestRateLimitPolicy extends TestCase
{
    public function testKeysFollowPythonDefaultAndIpOverride(): void
    {
        $this->assertSame('203.0.113.1:/a', RateLimitPolicy::key('203.0.113.1', '/a', 'ip_path'));
        $this->assertSame('203.0.113.1:/b', RateLimitPolicy::key('203.0.113.1', '/b', 'ip_path'));
        $this->assertSame('203.0.113.1', RateLimitPolicy::key('203.0.113.1', '/a', 'ip'));
    }

    public function testFloodTakesPriorityOverSoftLimit(): void
    {
        $this->assertSame('allow', RateLimitPolicy::action(20, 20, 40));
        $this->assertSame('throttle', RateLimitPolicy::action(21, 20, 40));
        $this->assertSame('flood_block', RateLimitPolicy::action(41, 20, 40));
    }

    public function testBackendFailureResponseIsGeneric(): void
    {
        $this->assertSame([['error' => 'temporarily_unavailable'], 503], BlockResponses::unavailableResponse());
    }
}
