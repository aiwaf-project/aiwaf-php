<?php

namespace AIWAF\Tests\Core;

use PHPUnit\Framework\TestCase;
use AIWAF\Core\MiddlewarePlan;

class MiddlewarePlanTest extends TestCase
{
    public function testAutoSelectionExcludesLoggingIfAccessLogIsSet()
    {
        $ordered = ['logging', 'geo_block', 'uuid_tamper', 'rate_limit'];
        $result = MiddlewarePlan::planEnabledMiddlewares(
            $ordered,
            ['auto'],
            [],
            '/var/log/aiwaf.log',
            true,
            [],
            [],
            true
        );
        $this->assertNotContains('logging', $result);
        $this->assertContains('geo_block', $result);
        $this->assertContains('uuid_tamper', $result);
    }

    public function testAutoSelectionExcludesGeoIfDisabled()
    {
        $ordered = ['geo_block', 'rate_limit'];
        $result = MiddlewarePlan::planEnabledMiddlewares(
            $ordered,
            ['auto'],
            [],
            null,
            false,
            [],
            []
        );
        $this->assertNotContains('geo_block', $result);
        $this->assertContains('rate_limit', $result);
    }
    
    public function testDisabledOverridesAuto()
    {
        $ordered = ['rate_limit', 'ai_anomaly'];
        $result = MiddlewarePlan::planEnabledMiddlewares(
            $ordered,
            ['auto'],
            ['ai_anomaly'],
            null,
            false,
            [],
            []
        );
        $this->assertContains('rate_limit', $result);
        $this->assertNotContains('ai_anomaly', $result);
    }
}
