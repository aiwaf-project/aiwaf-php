<?php

declare(strict_types=1);

use AIWAF\Core\BlacklistManager;
use AIWAF\Core\GeoPolicy;
use AIWAF\Core\PolicyCsvStorage;
use AIWAF\Core\RateLimitPolicy;
use AIWAF\Core\Reputation;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestReputationAndBlocklistParity extends TestCase
{
    public function testReputationWeightsAndProgressiveDurations(): void
    {
        $d1 = Reputation::evaluate([], 'header suspicious', 1000.0);
        $this->assertSame(15, $d1['score']);
        $this->assertSame(1, $d1['offenses']);
        $this->assertFalse($d1['should_block']);
        $this->assertNull($d1['duration']);

        $d2 = Reputation::evaluate(['score' => 30, 'offenses' => 1, 'reasons' => ['xss']], 'sqli', 1000.0);
        $this->assertSame(70, $d2['score']);
        $this->assertSame(2, $d2['offenses']);
        $this->assertTrue($d2['should_block']);
        $this->assertSame(Reputation::SECOND_BLOCK_SECONDS, $d2['duration']);
        $this->assertStringContainsString('score=70; offenses=2', Reputation::formatBlockReason($d2));

        $d3 = Reputation::evaluate(['score' => 60, 'offenses' => 2, 'reasons' => ['sqli']], 'xss', 1000.0);
        $this->assertSame(90, $d3['score']);
        $this->assertSame(Reputation::REPEATED_BLOCK_SECONDS, $d3['duration']);
    }

    public function testBlacklistManagerReputationAndPermanentEscalation(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'aiwaf_bl_');
        @unlink($path);
        try {
            BlacklistManager::block('203.0.113.10', $path, 'sqli', null, ['path' => '/login', 'method' => 'POST'], true, 3);
            $e1 = BlacklistManager::getEntry('203.0.113.10', $path);
            $this->assertSame(40, $e1['score']);
            $this->assertSame(1, $e1['offenses']);
            $this->assertFalse($e1['permanent']);
            $this->assertSame('/login', $e1['extended_request_info']['path'] ?? null);

            BlacklistManager::block('203.0.113.10', $path, 'xss', null, null, true, 3);
            BlacklistManager::block('203.0.113.10', $path, 'keyword', null, null, true, 3);
            $e3 = BlacklistManager::getEntry('203.0.113.10', $path);
            $this->assertSame(3, $e3['offenses']);
            $this->assertTrue($e3['permanent']);
        } finally {
            @unlink($path);
            @unlink($path . '.lock');
        }
    }

    public function testPolicyCsvStorageLifecycle(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_pcsv_' . bin2hex(random_bytes(5));
        $now = 1000.0;
        $storage = new PolicyCsvStorage($dir, static function () use (&$now): float {
            return $now;
        });

        try {
            $storage->blockIp('198.51.100.5', 'sqli', ['path' => '/items'], 60);
            $block = $storage->getBlock('198.51.100.5');
            $this->assertNotNull($block);
            $this->assertSame(40, $block['score']);
            $this->assertSame(['path' => '/items'], $block['extended_request_info']);

            $now = 1061.0;
            $this->assertNull($storage->getBlock('198.51.100.5'));

            $storage->updateExemption('add_ip', '203.0.113.1');
            $this->assertContains('203.0.113.1', $storage->readAllowlist());
            $this->assertTrue($storage->updateExemption('remove_ip', '203.0.113.1'));
            $this->assertNotContains('203.0.113.1', $storage->readAllowlist());

            $storage->updateCountry('kp');
            $this->assertSame(['KP'], $storage->readGeoBlockedCountries());
            $storage->updateCountry('KP', true);
            $this->assertSame([], $storage->readGeoBlockedCountries());
        } finally {
            foreach (array_merge(glob($dir . '/*') ?: [], glob($dir . '/.aiwaf-*') ?: []) as $f) {
                @unlink($f);
            }
            @rmdir($dir);
        }
    }

    public function testGeoPolicyAndRateLimitEvaluate(): void
    {
        $allowRes = GeoPolicy::evaluate('fr', ['US', 'CA'], [], []);
        $this->assertTrue($allowRes['should_block']);
        $this->assertSame('Geo blocked: FR', $allowRes['reason']);

        $dynRes = GeoPolicy::evaluate('ru', [], [], ['RU']);
        $this->assertTrue($dynRes['should_block']);

        $key = RateLimitPolicy::buildKey('aiwaf:rate', '1.2.3.4', '/api', 'ip_path', 'app1');
        $this->assertSame('aiwaf:rate:app1:1.2.3.4:/api', $key);

        $eval = RateLimitPolicy::evaluate([95.0, 96.0, 99.0], 100.0, 10.0, 3, 5);
        $this->assertSame(RateLimitPolicy::THROTTLE, $eval['action']);
        $this->assertSame(4, $eval['count']);
    }
}
