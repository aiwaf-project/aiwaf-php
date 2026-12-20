<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\InputRecorder;
use AIWAF\Core\InputSources;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\TelemetryHook;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Recording request inputs, and reading recorded files in init.
 */
final class TestInputRecorder extends TestCase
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

    public function testSingleLinePythonRecordedFileLoads(): void
    {
        $file = $this->tmpDir . '/observed.jsonl';
        file_put_contents($file, json_encode(['route' => '/search', 'method' => 'GET', 'key' => 'q']) . "\n");

        $loaded = InputSources::loadRecordedInputs($file);

        $this->assertSame('text', $loaded['/search']['inputs']['q'] ?? null);
    }

    public function testRecorderDefaultsToTheRuntimeFolderAndInitReadsIt(): void
    {
        putenv('AIWAF_RESOURCE_DIR=' . $this->tmpDir);
        putenv('AIWAF_RECORD_INPUTS=1');

        $dest = InputRecorder::record('/orders', 'GET', ['page' => '2']);

        $this->assertSame($this->tmpDir . '/observed_inputs.jsonl', $dest);
        $sources = InputSources::sourcesFromEnvironment();
        $this->assertSame('int', $sources['recorded']['/orders']['inputs']['page'] ?? null);

        putenv('AIWAF_RECORD_INPUTS=' . $this->tmpDir . '/custom.jsonl');
        InputRecorder::record('/custom', 'GET', ['x' => 'y']);
        $this->assertArrayHasKey('/custom', InputSources::sourcesFromEnvironment()['recorded'] ?? []);
    }

    public function testRecorderCapsFieldsPerRequest(): void
    {
        $file = $this->tmpDir . '/cap.jsonl';
        $many = [];
        for ($i = 0; $i < 500; $i++) {
            $many['f' . $i] = 'v';
        }

        InputRecorder::record('/flood', 'GET', $many, [], $file);

        $record = json_decode((string) file_get_contents($file), true);
        $this->assertCount(InputRecorder::MAX_FIELDS, $record['query']);
    }

    public function testFlaggedRequestsAreNotRecordedInMonitorMode(): void
    {
        $file = $this->tmpDir . '/observed.jsonl';
        putenv('AIWAF_RECORD_INPUTS=' . $file);
        putenv('AIWAF_PROFILE=monitor');
        putenv('AIWAF_STORAGE_BACKEND=memory');
        foreach (['LOGGING_MIDDLEWARE', 'HEADER_VALIDATION', 'RATE_LIMITING', 'HONEYPOT', 'UUID_TAMPER', 'AI_ANOMALY'] as $m) {
            putenv("AIWAF_{$m}_ENABLED=false");
        }
        $_SERVER['REMOTE_ADDR'] = '198.51.100.30';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_POST = [];

        $_SERVER['REQUEST_URI'] = '/search?q=1%27%20OR%20%271%27%3D%271&debug_cmd=x';
        $_SERVER['QUERY_STRING'] = 'q=1%27%20OR%20%271%27%3D%271&debug_cmd=x';
        $_GET = ['q' => "1' OR '1'='1", 'debug_cmd' => 'x'];
        AIWAF::beginRequest();
        AIWAF::protect();
        AIWAF::recordResponse(200, 0.01);
        $this->assertFileDoesNotExist($file, 'A request monitor mode let through must not be learned.');

        $_SERVER['REQUEST_URI'] = '/search?q=shoes';
        $_SERVER['QUERY_STRING'] = 'q=shoes';
        $_GET = ['q' => 'shoes'];
        AIWAF::beginRequest();
        AIWAF::protect();
        AIWAF::recordResponse(200, 0.01);
        $this->assertStringContainsString('"q"', (string) file_get_contents($file));
    }
}
