<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\PolicyCsvStorage;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\TelemetryHook;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Request-time behavior: stored path exemptions, a model that doesn't fit, and telemetry while blocking.
 */
final class TestRuntimeChecks extends TestCase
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
     * Runs $code in a child PHP process (protect() exits when it blocks) and returns its output.
     */
    private function child(string $code, string $env = '', bool $request = true): string
    {
        $script = $this->tmpDir . '/child_' . bin2hex(random_bytes(3)) . '.php';
        $prelude = $request
            ? "\$_SERVER['REMOTE_ADDR'] = '198.51.100.61'; \$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0'; \$_SERVER['HTTP_ACCEPT'] = 'text/html';\n"
            : '';
        $autoload = var_export(dirname(__DIR__) . '/vendor/autoload.php', true);
        $body = $request ? $prelude . $code : $code;
        // Namespaced child code must open with its namespace, so the autoloader goes inside it.
        if (strpos($code, 'namespace ') === 0) {
            $body = preg_replace('/namespace \{ /', "namespace { require $autoload; ", $code, 1);
            file_put_contents($script, "<?php\n" . $body);
        } else {
            file_put_contents($script, "<?php\nrequire $autoload;\n" . $body);
        }
        exec('AIWAF_STORAGE_BACKEND=memory AIWAF_DISABLE_AI=1 AIWAF_RATE_LIMITING_ENABLED=false AIWAF_LOGGING_MIDDLEWARE_ENABLED=false '
            . $env . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1', $out);
        return implode("\n", $out);
    }

    public function testStoredPathExemptionsApplyToRequests(): void
    {
        $dataDir = $this->tmpDir . '/data';
        mkdir($dataDir);
        $script = "\$_SERVER['REQUEST_METHOD'] = 'GET'; \$_SERVER['REQUEST_URI'] = '/legacy/admin.php';\n"
            . "\\AIWAF\\AIWAF::protect();\necho 'ALLOWED';\n";
        $env = 'AIWAF_DATA_DIR=' . escapeshellarg($dataDir) . ' AIWAF_HEADER_VALIDATION_ENABLED=false AIWAF_HONEYPOT_ENABLED=false';

        $this->assertStringNotContainsString('ALLOWED', $this->child($script, $env), 'Control: a .php probe path is blocked.');

        (new PolicyCsvStorage($dataDir))->updatePathExemption('/legacy/admin.php', 'old admin');
        $this->assertStringContainsString('ALLOWED', $this->child($script, $env));
    }

    public function testAModelThatDoesNotFitTheRequestSkipsTheAnomalyCheck(): void
    {
        // A valid 2.0 model trained on 3 features; the runtime vector has 6.
        $forest = new \AIWAF\IsolationForest(5, 4);
        $forest->fit([[1, 2, 3], [2, 3, 4], [9, 9, 9], [1, 1, 1]]);
        $forest->saveModel($this->tmpDir . '/forest_model.json');
        $featureLog = $this->tmpDir . '/features.csv';
        file_put_contents($featureLog, str_repeat("1,0,0.1,0,1,0\n", 10000));
        $script = "\$_SERVER['REQUEST_METHOD'] = 'GET'; \$_SERVER['REQUEST_URI'] = '/';\n"
            . "\\AIWAF\\AIWAF::protect();\necho 'ALLOWED';\n";
        $env = 'AIWAF_DISABLE_AI=0 AIWAF_RESOURCE_DIR=' . escapeshellarg($this->tmpDir)
            . ' AIWAF_FEATURE_LOG=' . escapeshellarg($featureLog)
            // The passed line count is remembered in the temp folder; keep it in this test's folder.
            . ' TMPDIR=' . escapeshellarg($this->tmpDir)
            . ' AIWAF_HEADER_VALIDATION_ENABLED=false AIWAF_HONEYPOT_ENABLED=false';

        $out = $this->child($script, $env);
        $this->assertStringContainsString('ALLOWED', $out);
        $this->assertStringContainsString('anomaly check skipped: Wrong feature count', $out);
        $this->assertStringNotContainsString('Fatal error', $out);
    }

    public function testRuntimeTelemetryNeverCallsTheNetworkWhileBlocking(): void
    {
        $consent = $this->tmpDir . '/telemetry.json';
        TelemetryHook::setConsentFile($consent);
        TelemetryHook::setSpoolFile($this->tmpDir . '/counts.json');
        TelemetryHook::saveConsent(true, $consent);
        // A port that refuses connections: a network call here would at least slow the loop down.
        putenv('AIWAF_TELEMETRY_ENDPOINT=http://127.0.0.1:9/collect');

        $started = microtime(true);
        for ($i = 0; $i < 150; $i++) {
            TelemetryHook::countRuntimeRule('rate_limit', 'php');
        }
        TelemetryHook::countRuntimeRule('Honeypot triggered', 'laravel');

        $this->assertLessThan(2.0, microtime(true) - $started);
        $this->assertLessThanOrEqual(TelemetryHook::BUFFER_LIMIT, count(TelemetryHook::getBufferedEvents()));
        $this->assertSame(['php|rate_limit|block' => 150, 'laravel|honeypot|block' => 1], json_decode((string) file_get_contents($this->tmpDir . '/counts.json'), true));

        $sent = [];
        TelemetryHook::setTransport(static function (array $payload) use (&$sent): void {
            $sent[] = $payload;
        });
        TelemetryHook::flushRuntimeCounts();

        $this->assertCount(1, $sent);
        $this->assertSame('runtime_rules', $sent[0]['event']);
        $this->assertSame(151, array_sum(array_column($sent[0]['rules'], 'count')));
        $this->assertSame([], TelemetryHook::flushRuntimeCounts(), 'A flush clears the counts.');
    }
}
