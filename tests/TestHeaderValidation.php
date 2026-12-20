<?php

declare(strict_types=1);

use AIWAF\Core\HeaderValidation;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Header validation of HTTP_* names.
 */
final class TestHeaderValidation extends TestCase
{
    public function testHeaderValidationNormalizesHttpHeaderNames(): void
    {
        $server = [
            'REQUEST_METHOD' => 'GET',
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
            'HTTP_ACCEPT' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'HTTP_ACCEPT_LANGUAGE' => 'en-US,en;q=0.9',
            'HTTP_ACCEPT_ENCODING' => 'gzip, deflate, br',
            'HTTP_CONNECTION' => 'keep-alive',
        ];
        self::assertNull(HeaderValidation::validate($server, ['User-Agent', 'Accept'], 3, 'GET'));
        $issue = HeaderValidation::validate($server, ['User-Agent', 'X-Required-Token'], 3, 'GET');
        self::assertSame('Missing required headers: x-required-token', $issue);
    }

    public function testACrawlerIsTrustedOnlyFromItsOwnAddresses(): void
    {
        $googlebot = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
        // Private, reserved and missing addresses are never looked up.
        self::assertFalse(HeaderValidation::isVerifiedCrawler($googlebot, '10.0.0.8'));
        self::assertFalse(HeaderValidation::isVerifiedCrawler($googlebot, '127.0.0.1'));
        self::assertFalse(HeaderValidation::isVerifiedCrawler($googlebot, ''));
        // A user agent that names no crawler that can be checked isn't trusted.
        self::assertFalse(HeaderValidation::isVerifiedCrawler('python-requests/2.31', '66.249.66.1'));

        $server = [
            'REQUEST_METHOD' => 'GET',
            'HTTP_USER_AGENT' => $googlebot,
            'HTTP_ACCEPT' => 'text/html',
            'HTTP_ACCEPT_ENCODING' => 'gzip',
        ];
        $options = ['trust_legitimate_bots' => false, 'verify_crawlers' => true, 'client_ip' => '10.0.0.8'];
        self::assertStringStartsWith('Suspicious user agent', (string) HeaderValidation::validate($server, ['User-Agent'], 3, 'GET', $options));

        // One of Google's crawler addresses, when DNS can be reached here.
        $host = @gethostbyaddr('66.249.66.1');
        if (!is_string($host) || substr($host, -strlen('.googlebot.com')) !== '.googlebot.com') {
            self::markTestSkipped('DNS is not reachable here');
        }
        self::assertTrue(HeaderValidation::isVerifiedCrawler($googlebot, '66.249.66.1'));
        self::assertNull(HeaderValidation::validate($server, ['User-Agent'], 3, 'GET', ['client_ip' => '66.249.66.1'] + $options));
    }

    public function testOnlySearchCrawlersNeedDnsAndLinkPreviewsStillPass(): void
    {
        $server = [
            'REQUEST_METHOD' => 'GET',
            'HTTP_ACCEPT' => 'text/html',
            'HTTP_ACCEPT_ENCODING' => 'gzip',
        ];
        // As AIWAF passes them by default. 10.0.0.8 is never looked up, so nothing here uses DNS.
        $defaults = ['trust_legitimate_bots' => false, 'verify_crawlers' => true, 'client_ip' => '10.0.0.8'];
        $googlebot = ['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'] + $server;
        self::assertSame(HeaderValidation::UNVERIFIED_CRAWLER_REASON, HeaderValidation::validate($googlebot, ['User-Agent'], 3, 'GET', $defaults));
        // Link previews and uptime monitors publish no DNS check and are trusted on their user agent.
        foreach (['facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)', 'Twitterbot/1.0',
                  'Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)'] as $agent) {
            self::assertNull(HeaderValidation::validate(['HTTP_USER_AGENT' => $agent] + $server, ['User-Agent'], 3, 'GET', $defaults), $agent);
        }
        // trust_legitimate_bots, or verify_crawlers off, trusts a claimed crawler on its user agent.
        self::assertNull(HeaderValidation::validate($googlebot, ['User-Agent'], 3, 'GET', ['trust_legitimate_bots' => true] + $defaults));
        self::assertNull(HeaderValidation::validate($googlebot, ['User-Agent'], 3, 'GET', ['verify_crawlers' => false] + $defaults));
        self::assertNull(HeaderValidation::claimedCrawlerDomains('facebookexternalhit/1.1'));
    }
}
