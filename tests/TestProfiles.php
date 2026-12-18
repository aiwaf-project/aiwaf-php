<?php

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\IPBlocker;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestProfiles extends TestCase
{
    private array $environment = [];
    private array $server;

    protected function setUp(): void
    {
        $this->server = $_SERVER;
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
        foreach ($this->environment as $name => $value) {
            if ($value === false) putenv($name);
            else putenv($name . '=' . $value);
        }
    }

    public function testStrictProfileHalvesRateDefaultsButRespectsExplicitLimit(): void
    {
        $this->env('AIWAF_PROFILE', 'strict');
        $config = Config::toRuntimeConfig();
        $this->assertSame(10, $config->get('rate_limiting.max_requests'));
        $this->assertSame(20, $config->get('rate_limiting.flood_threshold'));
        $this->env('AIWAF_RATE_MAX_REQUESTS', '7');
        $this->assertSame(7, Config::toRuntimeConfig()->get('rate_limiting.max_requests'));
    }

    public function testMonitorAllowsOversizedRequestWithoutResponse(): void
    {
        $this->env('AIWAF_PROFILE', 'monitor');
        $this->env('AIWAF_MAX_BODY_BYTES', '1');
        $this->env('AIWAF_HEADER_VALIDATION_ENABLED', 'false');
        $this->env('AIWAF_IP_KEYWORD_BLOCK_ENABLED', 'false');
        $this->env('AIWAF_RATE_LIMITING_ENABLED', 'false');
        $this->env('AIWAF_HONEYPOT_ENABLED', 'false');
        $this->env('AIWAF_UUID_TAMPER_ENABLED', 'false');
        $this->env('AIWAF_AI_ANOMALY_ENABLED', 'false');
        $_SERVER['REMOTE_ADDR'] = '203.0.113.77';
        $_SERVER['REQUEST_URI'] = '/profile-check';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['CONTENT_LENGTH'] = '2';
        ob_start();
        try {
            AIWAF::protect();
            $this->assertSame('', ob_get_contents());
        } finally {
            ob_end_clean();
        }
    }

    public function testMonitorProbeDoesNotMutateBlocklist(): void
    {
        $this->env('AIWAF_PROFILE', 'monitor');
        $this->env('AIWAF_HEADER_VALIDATION_ENABLED', 'false');
        $this->env('AIWAF_RATE_LIMITING_ENABLED', 'false');
        $this->env('AIWAF_HONEYPOT_ENABLED', 'false');
        $this->env('AIWAF_UUID_TAMPER_ENABLED', 'false');
        $this->env('AIWAF_AI_ANOMALY_ENABLED', 'false');
        $ip = '203.0.113.' . random_int(100, 200);
        $before = IPBlocker::getBlockedInfo($ip);
        $_SERVER['REMOTE_ADDR'] = $ip;
        $_SERVER['REQUEST_URI'] = '/.env';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        unset($_SERVER['CONTENT_LENGTH']);
        AIWAF::protect();
        $this->assertSame($before, IPBlocker::getBlockedInfo($ip));
    }

    public function testDisabledRateLimitDoesNotInitializeUnavailableBackend(): void
    {
        $this->env('AIWAF_PROFILE', 'monitor');
        $this->env('AIWAF_RATE_LIMIT_BACKEND', 'unknown');
        $this->env('AIWAF_RATE_LIMITING_ENABLED', 'false');
        $this->env('AIWAF_HEADER_VALIDATION_ENABLED', 'false');
        $this->env('AIWAF_IP_KEYWORD_BLOCK_ENABLED', 'false');
        $this->env('AIWAF_HONEYPOT_ENABLED', 'false');
        $this->env('AIWAF_UUID_TAMPER_ENABLED', 'false');
        $this->env('AIWAF_AI_ANOMALY_ENABLED', 'false');
        $_SERVER['REMOTE_ADDR'] = '203.0.113.88';
        $_SERVER['REQUEST_URI'] = '/disabled-rate';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        unset($_SERVER['CONTENT_LENGTH']);
        AIWAF::protect();
        $this->assertTrue(true);
    }

    private function env(string $name, string $value): void
    {
        if (!array_key_exists($name, $this->environment)) $this->environment[$name] = getenv($name);
        putenv($name . '=' . $value);
    }
}
