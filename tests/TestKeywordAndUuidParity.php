<?php

declare(strict_types=1);

use AIWAF\Core\FormTiming;
use AIWAF\Core\HoneypotCache;
use AIWAF\Core\KeywordPolicy;
use AIWAF\Core\UuidTamper;
use AIWAF\Frameworks\Symfony\AiwafSubscriber;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;

require_once __DIR__ . '/../vendor/autoload.php';

class TestKeywordAndUuidParity extends TestCase
{
    public function testKeywordPolicyRouteAwareAndVeryStrongGating(): void
    {
        // Known path with safe keyword does not block without very strong signals
        $knownRes = KeywordPolicy::evaluate([
            'path' => '/users/shell-script',
            'query_keys' => [],
            'path_exists' => true,
            'keyword_learning_enabled' => true,
            'static_keywords' => ['shell'],
            'dynamic_keywords' => [],
            'legitimate_keywords' => ['users'],
            'exempt_keywords' => [],
            'safe_prefixes' => [],
            'malicious_keywords' => ['shell'],
            'is_malicious_context' => static fn (string $s): bool => false,
        ]);
        $this->assertNull($knownRes['block_reason']);
        $this->assertSame([], $knownRes['learned_keywords']);

        // Unknown probe path blocks
        $probeRes = KeywordPolicy::evaluate([
            'path' => '/wp-login.php',
            'query_keys' => [],
            'path_exists' => false,
            'keyword_learning_enabled' => false,
            'static_keywords' => [],
            'dynamic_keywords' => [],
            'legitimate_keywords' => [],
            'exempt_keywords' => [],
            'safe_prefixes' => [],
            'malicious_keywords' => [],
            'is_malicious_context' => static fn (string $s): bool => false,
        ]);
        $this->assertSame('Keyword block: Inherently suspicious: probe path', $probeRes['block_reason']);

        // Unknown path with malicious context learns keyword and blocks
        $learnRes = KeywordPolicy::evaluate([
            'path' => '/custom-backdoor/dump',
            'query_keys' => [],
            'path_exists' => false,
            'keyword_learning_enabled' => true,
            'static_keywords' => [],
            'dynamic_keywords' => [],
            'legitimate_keywords' => [],
            'exempt_keywords' => [],
            'safe_prefixes' => [],
            'malicious_keywords' => [],
            'is_malicious_context' => static fn (string $s): bool => $s === 'backdoor',
        ]);
        $this->assertSame(['backdoor'], $learnRes['learned_keywords']);
        $this->assertStringContainsString('backdoor', (string) $learnRes['block_reason']);
    }

    public function testUuidTamperValidationAndScoring(): void
    {
        UuidTamper::clearUuidScoreState();
        $this->assertTrue(UuidTamper::isValidUuid('123e4567-e89b-12d3-a456-426614174000'));
        $this->assertFalse(UuidTamper::isValidUuid('not-a-uuid'));
        $this->assertFalse(UuidTamper::isMalformedUuid(''));
        $this->assertFalse(UuidTamper::isMalformedUuid(null));
        $this->assertTrue(UuidTamper::isMalformedUuid('not-a-uuid'));

        $s1 = UuidTamper::recordUuidSignal('198.51.100.1', 'not_found', 100.0);
        $this->assertSame(1, $s1['score']);
        $this->assertFalse($s1['blocked']);

        $s2 = UuidTamper::recordUuidSignal('198.51.100.1', 'malformed', 101.0);
        $this->assertSame(6, $s2['score']);
        $this->assertTrue($s2['blocked']);

        $s3 = UuidTamper::recordUuidSignal('198.51.100.1', 'success', 102.0);
        $this->assertSame(4, $s3['score']);
        $this->assertFalse($s3['blocked']);
        UuidTamper::clearUuidScoreState();
    }

    public function testHoneypotCacheAndFormTiming(): void
    {
        $store = [];
        $cache = new HoneypotCache(
            static function (string $k) use (&$store) { return $store[$k] ?? null; },
            static function (string $k, $v, int $ttl) use (&$store): bool { $store[$k] = $v; return true; },
            static function (string $k) use (&$store): void { unset($store[$k]); }
        );
        $now = 500.0;
        $timing = new FormTiming('/unused', static function () use (&$now): float { return $now; }, $cache);
        $this->assertSame('allow', $timing->evaluate('203.0.113.5', 'GET', '/submit', 1.0, 240.0));
        $now = 500.3;
        $this->assertSame('block', $timing->evaluate('203.0.113.5', 'POST', '/submit', 1.0, 240.0));
        $now = 502.0;
        $this->assertSame('allow', $timing->evaluate('203.0.113.5', 'POST', '/submit', 1.0, 240.0));
    }

    public function testSymfonySubscriberAuthContextDetection(): void
    {
        $securityWithUser = new class {
            public function getUser() { return (object) ['id' => 1]; }
        };
        $sub = new AiwafSubscriber($securityWithUser);
        $req = Request::create('/form', 'POST');
        $this->assertTrue($sub->isAuthenticatedRequest($req));

        $anonSub = new AiwafSubscriber();
        $this->assertFalse($anonSub->isAuthenticatedRequest($req));

        $attrReq = Request::create('/form', 'POST');
        $attrReq->attributes->set('_user', (object) ['id' => 2]);
        $this->assertTrue($anonSub->isAuthenticatedRequest($attrReq));
    }
}
