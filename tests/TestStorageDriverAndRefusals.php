<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\BlockResponses;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\StorageDriver;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/** A host application's storage, kept in arrays: what a WordPress plugin would keep in $wpdb tables. */
final class ArrayStorageDriver implements StorageDriver
{
    public array $blocks = [];
    public array $keywords = [];
    public array $allowlist = [];
    public array $countries = [];

    public function getBlock(string $ip): ?array { return $this->blocks[$ip] ?? null; }
    public function putBlock(array $entry): void { $this->blocks[$entry['ip']] = $entry; }
    public function deleteBlock(string $ip): void { unset($this->blocks[$ip]); }
    public function allBlocks(): array { return array_values($this->blocks); }
    public function keywordCounts(): array { return $this->keywords; }
    public function addKeyword(string $keyword, int $count): void { $this->keywords[$keyword] = ($this->keywords[$keyword] ?? 0) + $count; }
    public function removeKeyword(string $keyword): void { unset($this->keywords[$keyword]); }
    public function clearKeywords(): void { $this->keywords = []; }
    public function allowlist(): array { return array_keys($this->allowlist); }
    public function addAllowlist(string $value): void { $this->allowlist[$value] = true; }
    public function removeAllowlist(string $value): void { unset($this->allowlist[$value]); }
    public function geoCountries(): array { return array_keys($this->countries); }
    public function addGeoCountry(string $code): void { $this->countries[$code] = true; }
    public function removeGeoCountry(string $code): void { unset($this->countries[$code]); }
}

final class RefusedForTest extends RuntimeException
{
    public function __construct(public int $status)
    {
        parent::__construct('refused');
    }
}

final class TestStorageDriverAndRefusals extends TestCase
{
    private array $server;
    private ?ArrayStorageDriver $driver = null;

    protected function setUp(): void
    {
        $this->server = $_SERVER;
        $this->driver = new ArrayStorageDriver();
        StorageBackend::useDriver($this->driver);
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
        StorageBackend::useDriver(null);
        StorageBackend::setActiveConfig(null);
        AIWAF::clearRefusalListeners();
        BlockResponses::setInterceptor(null);
        Config::useSettings([]);
        AIWAF::resetRequestState();
    }

    public function testTheHostsStorageKeepsEverythingAndAiwafKeepsTheRules(): void
    {
        $store = StorageBackend::resolve();
        self::assertSame('driver', $store->getBackendName());

        $store->blockIp('203.0.113.5', 'scanner');
        self::assertTrue($store->isBlocked('203.0.113.5'));
        self::assertSame('scanner', $this->driver->blocks['203.0.113.5']['reason']);
        // A repeat offence is counted by AIWAF from the entry the driver handed back.
        $store->blockIp('203.0.113.5', 'scanner');
        self::assertSame(2, $this->driver->blocks['203.0.113.5']['offenses']);
        self::assertSame(['203.0.113.5'], $store->allBlockedIps());

        // An expired entry is removed through the driver.
        $this->driver->putBlock(['ip' => '203.0.113.6', 'reason' => 'old', 'timestamp' => 1.0, 'expires_at' => 2.0]);
        self::assertFalse($store->isBlocked('203.0.113.6'));
        self::assertArrayNotHasKey('203.0.113.6', $this->driver->blocks);
        $this->driver->putBlock(['ip' => '203.0.113.7', 'reason' => 'old', 'timestamp' => 1.0, 'expires_at' => 2.0]);
        self::assertSame(['203.0.113.5'], $store->allBlockedIps());
        self::assertArrayNotHasKey('203.0.113.7', $this->driver->blocks);
        $store->unblockIp('203.0.113.5');
        self::assertSame([], $this->driver->blocks);

        $store->addKeyword(' shell ', 2);
        $store->addKeyword('shell');
        $store->addKeyword('');
        self::assertSame(['shell' => 3], $store->readKeywordCounts());
        $store->removeKeyword('shell');
        $store->addKeyword('probe');
        $store->resetKeywords();
        self::assertSame([], $this->driver->keywords);

        self::assertTrue($store->updateExemption('add', '198.51.100.0/24'));
        self::assertTrue($store->updateExemption('add_ip', '198.51.100.0/24'));
        self::assertSame(['198.51.100.0/24'], $store->readAllowlist());
        self::assertFalse($store->updateExemption('rename', '198.51.100.0/24'));
        self::assertTrue($store->updateExemption('remove', '198.51.100.0/24'));
        self::assertSame([], $store->readAllowlist());

        $store->updateCountry(' de ');
        self::assertSame(['DE'], $store->readGeoBlockedCountries());
        $store->updateCountry('de', true);
        self::assertSame([], $this->driver->countries);

        // Without the driver, storage.backend applies again and the host's storage is left alone.
        StorageBackend::useDriver(null);
        self::assertNotSame('driver', StorageBackend::resolve()->getBackendName());
    }

    public function testEachRefusalIsReportedAndLandsInTheHostsStorage(): void
    {
        $events = [];
        AIWAF::onRefusal(static function (array $event) use (&$events): void {
            $events[] = $event;
        });
        // A failing listener is logged and skipped; the refusal still happens.
        AIWAF::onRefusal(static function (): void {
            throw new RuntimeException('listener broke');
        });
        BlockResponses::setInterceptor(static function (array $payload, int $status): void {
            throw new RefusedForTest($status);
        });
        Config::useSettings($this->onlyHeaderChecks('balanced'));

        // A browser user agent without an Accept header: refused and blocklisted.
        self::assertSame(403, $this->send('203.0.113.40', false));
        self::assertCount(1, $events);
        self::assertSame('203.0.113.40', $events[0]['ip']);
        self::assertSame(403, $events[0]['status']);
        self::assertStringContainsString('Missing required headers', $events[0]['reason']);
        self::assertSame('/account', $events[0]['path']);
        self::assertSame('GET', $events[0]['method']);
        self::assertTrue($events[0]['blocklisted']);
        self::assertFalse($events[0]['monitor']);
        self::assertIsFloat($events[0]['time']);
        self::assertArrayHasKey('203.0.113.40', $this->driver->blocks);

        // Its next request, with good headers, is refused from the blocklist kept by the driver.
        self::assertSame(403, $this->send('203.0.113.40', true));
        self::assertCount(2, $events);
        self::assertFalse($events[1]['blocklisted']);
        // Another address with good headers passes, and nothing is reported.
        self::assertNull($this->send('203.0.113.41', true));
        self::assertCount(2, $events);

        // In monitor mode the request goes through, the event says so, and nothing is blocklisted.
        Config::useSettings($this->onlyHeaderChecks('monitor'));
        self::assertNull($this->send('203.0.113.42', false));
        self::assertCount(3, $events);
        self::assertTrue($events[2]['monitor']);
        self::assertFalse($events[2]['blocklisted']);
        self::assertArrayNotHasKey('203.0.113.42', $this->driver->blocks);
    }

    public function testSqlMonitorReportsOnceWithoutBlockingEvenOnBalancedSites(): void
    {
        $events = [];
        AIWAF::onRefusal(static function (array $event) use (&$events): void {
            $events[] = $event;
        });
        $_SERVER['QUERY_STRING'] = 'id=1%27%20OR%201=1--';
        $settings = $this->onlyHeaderChecks('balanced');
        $settings['ip_keyword_block'] = ['enabled' => true, 'sql_injection_mode' => 'monitor'];
        Config::useSettings($settings);
        self::assertNull($this->send('203.0.113.43', true));
        self::assertCount(1, $events);
        self::assertSame('sql_injection', $events[0]['rule']);
        self::assertSame(403, $events[0]['status']);
        self::assertTrue($events[0]['monitor']);
        self::assertFalse($events[0]['blocklisted']);
        self::assertArrayNotHasKey('203.0.113.43', $this->driver->blocks);
    }

    private function onlyHeaderChecks(string $profile): array
    {
        return [
            'profile' => $profile,
            'header_validation' => ['enabled' => true, 'verify_crawlers' => false],
            'rate_limiting' => ['enabled' => false],
            'honeypot' => ['enabled' => false],
            'uuid_tamper' => ['enabled' => false],
            'ai_anomaly' => ['enabled' => false],
            'geo_block' => ['enabled' => false],
        ];
    }

    /** The status AIWAF refused the request with, or null when it let it through. */
    private function send(string $ip, bool $accept): ?int
    {
        AIWAF::resetRequestState();
        $_SERVER['REMOTE_ADDR'] = $ip;
        $_SERVER['REQUEST_URI'] = '/account';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130 Safari/537.36';
        $_SERVER['HTTP_ACCEPT_LANGUAGE'] = 'en-US,en;q=0.9';
        $_SERVER['HTTP_ACCEPT_ENCODING'] = 'gzip, deflate, br';
        $_SERVER['HTTP_CONNECTION'] = 'keep-alive';
        if ($accept) {
            $_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml';
        } else {
            unset($_SERVER['HTTP_ACCEPT']);
        }
        unset($_SERVER['CONTENT_LENGTH']);
        try {
            AIWAF::protect();
            return null;
        } catch (RefusedForTest $refused) {
            return $refused->status;
        }
    }
}
