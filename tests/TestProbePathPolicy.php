<?php

use AIWAF\Core\ProbePathPolicy;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestProbePathPolicy extends TestCase
{
    public function testUnknownProbeRoutesAreBlocked(): void
    {
        $this->assertTrue(ProbePathPolicy::isProbe('/.env', false));
        $this->assertTrue(ProbePathPolicy::isProbe('/%2eenv', false));
        $this->assertTrue(ProbePathPolicy::isProbe('/shell.php', false));
        $this->assertFalse(ProbePathPolicy::isProbe('/index.php', true));
        $this->assertFalse(ProbePathPolicy::isProbe('/blog/post', false));
    }
}
