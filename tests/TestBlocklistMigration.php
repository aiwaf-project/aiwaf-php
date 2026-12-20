<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\BlocklistMigration;
use AIWAF\Core\PolicyBundle;
use AIWAF\Core\PolicyCsvStorage;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\StorageOps;
use AIWAF\Core\TelemetryHook;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Moving and importing blocklists and exemptions between storage backends.
 */
final class TestBlocklistMigration extends TestCase
{
    private string $tmpDir;

    /** @var array<string, mixed> */
    private array $serverBackup;

    /** @var array<string, mixed> */
    private array $getBackup;

    /** @var array<string, mixed> */
    private array $postBackup;

    private const ENV = [
        'AIWAF_RESOURCE_DIR', 'AIWAF_RECORD_INPUTS', 'AIWAF_RECORDED_INPUTS_PATH', 'AIWAF_STORAGE_BACKEND',
        'AIWAF_DATA_DIR', 'AIWAF_PROFILE', 'AIWAF_MODEL_PATH', 'AIWAF_LOGGING_MIDDLEWARE_ENABLED',
        'AIWAF_HEADER_VALIDATION_ENABLED', 'AIWAF_RATE_LIMITING_ENABLED', 'AIWAF_HONEYPOT_ENABLED',
        'AIWAF_UUID_TAMPER_ENABLED', 'AIWAF_AI_ANOMALY_ENABLED', 'AIWAF_IP_KEYWORD_BLOCK_ENABLED',
        'AIWAF_HONEYPOT_FIELD_NAME', 'AIWAF_TELEMETRY_ENABLED', 'AIWAF_TELEMETRY_ENDPOINT',
    ];

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
        $this->serverBackup = $_SERVER;
        $this->getBackup = $_GET;
        $this->postBackup = $_POST;
        StorageBackend::setOverride(null);
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        AIWAF::resetRequestState();
    }

    protected function tearDown(): void
    {
        foreach (self::ENV as $name) {
            putenv($name);
        }
        StorageBackend::setOverride(null);
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        AIWAF::resetRequestState();
        TelemetryHook::reset();
        $_SERVER = $this->serverBackup;
        $_GET = $this->getBackup;
        $_POST = $this->postBackup;
        exec('rm -rf ' . escapeshellarg($this->tmpDir));
    }

    public function testCsvMigrationKeepsLegacyBlocksPermanent(): void
    {
        $dir = $this->tmpDir . '/csv';
        mkdir($dir);
        StorageOps::ensureCsvFiles($dir, PolicyCsvStorage::CSV_HEADERS);
        StorageOps::appendCsvRow($dir, 'blocklist.csv', ['198.51.100.5', 'legacy rule', '', StorageOps::nowIso()], PolicyCsvStorage::CSV_HEADERS);

        BlocklistMigration::migrateCsvDirectory($dir);

        $entry = (new PolicyCsvStorage($dir))->getBlock('198.51.100.5');
        $this->assertNotNull($entry);
        $this->assertTrue($entry['permanent']);
        $this->assertNull($entry['expires_at']);
    }

    public function testCsvBackendMigrateStorageKeepsBlocksPermanent(): void
    {
        $dir = $this->tmpDir . '/csv_store';
        mkdir($dir);
        StorageOps::ensureCsvFiles($dir, PolicyCsvStorage::CSV_HEADERS);
        StorageOps::appendCsvRow($dir, 'blocklist.csv', ['198.51.100.6', 'legacy rule', '', StorageOps::nowIso()], PolicyCsvStorage::CSV_HEADERS);
        $store = StorageBackend::resolve(new RuntimeConfig(['storage' => ['backend' => 'csv', 'data_dir' => $dir]]));

        BlocklistMigration::migrateStorage($store);

        $entry = (new PolicyCsvStorage($dir))->getBlock('198.51.100.6');
        $this->assertTrue($entry['permanent']);
    }

    public function testImportKeepsPermanenceRemainingTimeAndSkipsExpired(): void
    {
        $dir = $this->tmpDir . '/import';
        $now = time();
        $bundle = [
            'blocklist' => [
                ['ip' => '198.51.100.20', 'reason' => 'permanent', 'blocked_at' => $now - 9000, 'duration' => null, 'permanent' => true],
                ['ip' => '198.51.100.21', 'reason' => 'timed', 'blocked_at' => $now - 3000, 'duration' => 3600, 'permanent' => false],
                ['ip' => '198.51.100.22', 'reason' => 'expired', 'expires_at' => $now - 10],
            ],
            'path_exemptions' => ['/health' => 'probe'],
        ];
        $cfg = new RuntimeConfig(['storage' => ['backend' => 'csv', 'data_dir' => $dir]]);

        $counts = PolicyBundle::import($bundle, $cfg);
        PolicyBundle::import($bundle, $cfg);

        $this->assertSame(2, $counts['blocklist']);
        $csv = new PolicyCsvStorage($dir);
        $this->assertTrue($csv->getBlock('198.51.100.20')['permanent']);
        $timed = $csv->getBlock('198.51.100.21');
        $this->assertFalse($timed['permanent']);
        $this->assertEqualsWithDelta($now + 600, (float) $timed['expires_at'], 5.0, 'Only the time left is imported.');
        $this->assertNull($csv->getBlock('198.51.100.22'));

        $rows = array_filter(file($dir . '/path_exemptions.csv') ?: [], static fn($l) => strpos($l, '/health') === 0);
        $this->assertCount(1, $rows, 'Importing twice must not duplicate path exemptions.');
    }

    public function testUpdatingOneExemptionKeepsTheOthersDates(): void
    {
        $dir = $this->tmpDir . '/exempt';
        $storage = new PolicyCsvStorage($dir);
        file_put_contents($dir . '/path_exemptions.csv', "path,reason,added_date\n/old,legacy,2025-01-02T03:04:05Z\n");

        $storage->updatePathExemption('/health', 'probe');
        $rows = array_map('str_getcsv', file($dir . '/path_exemptions.csv', FILE_IGNORE_NEW_LINES) ?: []);
        $byPath = array_column($rows, 2, 0);

        $this->assertSame('2025-01-02T03:04:05Z', $byPath['/old']);
        $this->assertNotSame('2025-01-02T03:04:05Z', $byPath['/health']);
        $this->assertNotSame('', $byPath['/health']);
    }
}
