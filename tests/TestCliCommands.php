<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\LogAnalyzer;
use AIWAF\Core\PathManifest;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\TelemetryHook;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The aiwaf command line: inspect-model, geo summary, audit and init.
 */
final class TestCliCommands extends TestCase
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

    /**
     * @param array<int, string> $args
     * @return array{0:int, 1:string}
     */
    private function cli(array $args, bool $withStderr = true): array
    {
        $cmd = 'AIWAF_STORAGE_BACKEND=memory ' . escapeshellarg(PHP_BINARY) . ' '
            . escapeshellarg((string) realpath(__DIR__ . '/../bin/aiwaf')) . ' '
            . implode(' ', array_map('escapeshellarg', $args)) . ($withStderr ? ' 2>&1' : ' 2>/dev/null');
        exec($cmd, $out, $code);
        return [$code, implode("\n", $out)];
    }

    public function testInspectModelUsesTheRuntimeFolder(): void
    {
        putenv('AIWAF_RESOURCE_DIR=' . $this->tmpDir);
        file_put_contents($this->tmpDir . '/forest_model.json', json_encode(['trees' => [[]], 'sampleSize' => 8]));

        $info = LogAnalyzer::inspectModel();

        $this->assertSame($this->tmpDir . '/forest_model.json', $info['path']);
        $this->assertTrue($info['valid']);
    }

    public function testGeoSummaryReadsTheIpColumnFromTheCsvHeader(): void
    {
        $dir = $this->tmpDir . '/logs';
        mkdir($dir);
        file_put_contents($dir . '/access.csv', "method,path,status,ip\nGET,/a,200,8.8.8.8\nGET,/b,200,8.8.4.4\n");

        $geo = LogAnalyzer::summarizeGeoTraffic($dir);

        $this->assertSame(2, $geo['unique_ips']);
        $this->assertSame(2, $geo['countries']['US'] ?? null);
        $this->assertSame(0, $geo['unknown_requests']);
    }

    public function testAuditReportsBadManifestAndBaseline(): void
    {
        $app = $this->tmpDir . '/app';
        mkdir($app);
        file_put_contents($app . '/index.php', "<?php\necho 'hi';\n");
        file_put_contents($this->tmpDir . '/bad.json', 'not json');

        [$code, $out] = $this->cli(['audit', $app, '--manifest', $this->tmpDir . '/missing.json']);
        $this->assertSame(2, $code, $out);
        $this->assertStringContainsString('Manifest not found', $out);

        [$code, $out] = $this->cli(['audit', $app, '--baseline=' . $this->tmpDir . '/bad.json']);
        $this->assertSame(2, $code, $out);
        $this->assertStringContainsString('Invalid baseline JSON', $out);

        [$code, $out] = $this->cli(['audit', $app, '--manifest']);
        $this->assertSame(2, $code, $out);
    }

    public function testAuditJsonStaysParseableWhenUpdatingAManifest(): void
    {
        $app = $this->tmpDir . '/app';
        mkdir($app);
        file_put_contents($app . '/index.php', "<?php\necho 'hi';\n");
        $manifest = $this->tmpDir . '/paths.json';
        file_put_contents($manifest, json_encode(['framework' => 'php', 'routes' => []]));

        [$code, $stdout] = $this->cli(['audit', $app, '--format=json', '--manifest', $manifest], false);

        $this->assertSame(0, $code);
        $this->assertIsArray(json_decode($stdout, true), $stdout);
    }

    public function testInitFailureIsReportedWithItsStage(): void
    {
        $app = $this->tmpDir . '/app';
        mkdir($app . '/routes', 0777, true);
        file_put_contents($app . '/routes/web.php', "<?php\nRoute::get('/hello', fn() => 'hi');\n");
        $captured = $this->tmpDir . '/telemetry_post.json';
        $router = $this->tmpDir . '/collector.php';
        file_put_contents($router, '<?php file_put_contents(' . var_export($captured, true) . ', file_get_contents("php://input"));');
        $port = 18000 + random_int(0, 999);
        $server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", $router], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        usleep(400000);
        try {
            $cmd = 'AIWAF_TELEMETRY_ENABLED=1 AIWAF_TELEMETRY_ENDPOINT=' . escapeshellarg("http://127.0.0.1:$port/") . ' '
                . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg((string) realpath(__DIR__ . '/../bin/aiwaf'))
                . ' init --no-audit --source ' . escapeshellarg($app) . ' --output /dev/null/nope/paths.json 2>&1';
            exec($cmd, $out, $code);
        } finally {
            proc_terminate($server);
            proc_close($server);
        }

        $this->assertSame(2, $code, implode("\n", $out));
        $this->assertStringContainsString('aiwaf init failed', implode("\n", $out));
        $event = json_decode((string) @file_get_contents($captured), true);
        $this->assertSame('init_run', $event['event'] ?? null);
        $this->assertSame('failed', $event['status'] ?? null);
        $this->assertSame(TelemetryHook::STAGE_WRITE, $event['stage'] ?? null);
    }

    public function testRelativeManifestPathIsFoundFromAnotherFolder(): void
    {
        $cwd = getcwd();
        chdir($this->tmpDir);
        try {
            $resolved = PathManifest::resolvePath('composer.json');
        } finally {
            chdir((string) $cwd);
        }
        $this->assertSame(\AIWAF\Core\Paths::projectRoot() . '/composer.json', $resolved);
        $this->assertSame('/nope/paths.json', PathManifest::resolvePath('/nope/paths.json'));
    }
}
