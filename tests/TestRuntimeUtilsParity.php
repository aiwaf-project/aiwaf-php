<?php

declare(strict_types=1);

use AIWAF\Core\RuntimeUtils;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestRuntimeUtilsParity extends TestCase
{
    public function testGetRequestPathStripsQueryString(): void
    {
        $path = RuntimeUtils::getRequestPath(['REQUEST_URI' => '/api/orders?id=10&sort=asc']);
        $this->assertSame('/api/orders', $path);
    }

    public function testGetIpFromHeadersFallsBackToForwardedWhenRemoteAddrIsProxyLike(): void
    {
        $ip = RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '127.0.0.1',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.9, 10.0.0.3',
        ]);

        $this->assertSame('203.0.113.9', $ip);
    }

    public function testGetIpFromHeadersReturnsSafeDefaultWhenNoIpPresent(): void
    {
        $ip = RuntimeUtils::getIpFromHeaders([]);
        $this->assertSame('0.0.0.0', $ip);
    }

    public function testIsProxyLikeIpForIpv6LocalAndLinkLocal(): void
    {
        $this->assertTrue(RuntimeUtils::isProxyLikeIp('::1'));
        $this->assertTrue(RuntimeUtils::isProxyLikeIp('fe80::1'));
    }

    public function testIsPrivateIpDoesNotTreatDocumentationRangesAsPrivate(): void
    {
        $this->assertFalse(RuntimeUtils::isPrivateIp('203.0.113.10'));
        $this->assertFalse(RuntimeUtils::isPrivateIp('198.51.100.42'));
        $this->assertTrue(RuntimeUtils::isPrivateIp('10.0.0.1'));
    }

    public function testUntrustedPeerCannotChooseForwardedAddress(): void
    {
        $this->assertSame('203.0.113.9', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '203.0.113.9',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.1',
            'HTTP_CF_CONNECTING_IP' => '198.51.100.2',
        ]));
    }

    public function testStopsAtRightmostUntrustedHop(): void
    {
        $this->assertSame('198.51.100.2', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '10.0.0.5',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.1, 198.51.100.2, 10.0.0.4',
        ]));
        $this->assertSame('10.0.0.4', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '10.0.0.5',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.1, invalid, 10.0.0.4',
        ]));
    }

    public function testExplicitEmptyTrustDisablesForwarding(): void
    {
        $this->assertSame('127.0.0.1', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '127.0.0.1',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.10',
        ], ''));
    }

    public function testCloudflarePresetIsOptInAndCanBeCombinedWithDefaults(): void
    {
        $cloudflare = ['REMOTE_ADDR' => '104.16.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5'];
        $this->assertSame('104.16.0.1', RuntimeUtils::getIpFromHeaders($cloudflare));
        $this->assertSame('203.0.113.5', RuntimeUtils::getIpFromHeaders($cloudflare, 'Cloudflare'));
        $this->assertSame('203.0.113.5', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '2606:4700::1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ], ['cloudflare']));
        $this->assertSame('10.0.0.1', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ], 'cloudflare'));
        $this->assertSame('203.0.113.5', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5, 104.16.0.1',
        ], 'default,cloudflare'));
    }

    public function testMissingPeerCanRepresentALocalSocket(): void
    {
        $this->assertSame('203.0.113.5', RuntimeUtils::getIpFromHeaders([
            'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ]));
        $this->assertSame('testclient', RuntimeUtils::getIpFromHeaders([
            'REMOTE_ADDR' => 'testclient', 'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ]));
    }
}
