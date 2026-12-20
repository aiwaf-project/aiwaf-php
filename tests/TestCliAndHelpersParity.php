<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Attributes\AiwafExcept;
use AIWAF\Attributes\AiwafExempt;
use AIWAF\Attributes\AiwafRequire;
use AIWAF\Core\AccessLogger;
use AIWAF\Core\BlocklistMigration;
use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputRecorder;
use AIWAF\Core\InputSchema;
use AIWAF\Core\InputSources;
use AIWAF\Core\LogAnalyzer;
use AIWAF\Core\MethodInference;
use AIWAF\Core\PolicyBundle;
use AIWAF\Core\PolicyCsvStorage;
use AIWAF\Core\RequestDeclarations;
use AIWAF\Core\RouteAttributeResolver;
use AIWAF\Core\RouteShell;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\StorageOps;
use AIWAF\Core\StorageSchema;
use AIWAF\Core\Telemetry;
use AIWAF\Core\TelemetryHook;
use AIWAF\Frameworks\Laravel\AiwafServiceProvider;
use AIWAF\Frameworks\Symfony\Twig\AiwafTwigExtension;
use AIWAF\Frameworks\WordPress\AiwafWordPressAdapter;
use AIWAF\HoneypotChecker;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestCliAndHelpersParity extends TestCase
{
    private string $tmpDir;
    /** @var array<string, mixed> */
    private array $serverBackup;
    /** @var array<string, mixed> */
    private array $getBackup;
    /** @var array<string, mixed> */
    private array $postBackup;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_cli_parity_' . bin2hex(random_bytes(4));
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
        StorageBackend::setOverride(null);
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        TelemetryHook::reset();
        AIWAF::resetRequestState();

        putenv('AIWAF_RECORD_INPUTS');
        putenv('AIWAF_RECORDED_INPUTS_PATH');
        putenv('AIWAF_TELEMETRY_ENABLED');
        putenv('AIWAF_TELEMETRY_ENDPOINT');
        putenv('AIWAF_STORAGE_BACKEND');
        putenv('AIWAF_DATA_DIR');
        putenv('AIWAF_LOGGING_MIDDLEWARE_ENABLED');
        putenv('AIWAF_LOGGING_MIDDLEWARE_DIR');
        putenv('AIWAF_HEADER_VALIDATION_ENABLED');
        putenv('AIWAF_RATE_LIMITING_ENABLED');
        putenv('AIWAF_HONEYPOT_ENABLED');
        putenv('AIWAF_IP_KEYWORD_BLOCK_ENABLED');
        putenv('AIWAF_UUID_TAMPER_ENABLED');
        putenv('AIWAF_AI_ANOMALY_ENABLED');

        $_SERVER = $this->serverBackup;
        $_GET = $this->getBackup;
        $_POST = $this->postBackup;

        $this->rmDir($this->tmpDir);
    }

    public function testInputRecorderWritesAndLoadsWithInputSources(): void
    {
        $obsPath = $this->tmpDir . '/observed_inputs.jsonl';
        putenv('AIWAF_RECORD_INPUTS=' . $obsPath);
        putenv('AIWAF_STORAGE_BACKEND=memory');
        putenv('AIWAF_LOGGING_MIDDLEWARE_ENABLED=false');
        putenv('AIWAF_HEADER_VALIDATION_ENABLED=false');
        putenv('AIWAF_RATE_LIMITING_ENABLED=false');
        putenv('AIWAF_HONEYPOT_ENABLED=false');
        putenv('AIWAF_IP_KEYWORD_BLOCK_ENABLED=false');
        putenv('AIWAF_UUID_TAMPER_ENABLED=false');
        putenv('AIWAF_AI_ANOMALY_ENABLED=false');

        $_SERVER['REMOTE_ADDR'] = '198.51.100.40';
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['REQUEST_URI'] = '/checkout?step=2';
        $_GET = ['step' => '2'];
        $_POST = ['amount' => '19.99', 'password' => 's3cr3t', '_token' => 'ignoreme'];

        AIWAF::protect();
        AIWAF::recordResponse(200, 0.01, '198.51.100.40', '/checkout');

        $this->assertFileExists($obsPath);
        $raw = (string) file_get_contents($obsPath);
        $this->assertStringNotContainsString('s3cr3t', $raw);
        $this->assertStringNotContainsString('_token', $raw);

        // Append a Python-style {route, method, key} line to verify cross-format support
        file_put_contents($obsPath, json_encode(['route' => '/search', 'method' => 'GET', 'key' => 'q']) . "\n", FILE_APPEND);
        file_put_contents($obsPath, json_encode(['route' => '/search', 'method' => 'GET', 'key' => '*']) . "\n", FILE_APPEND);

        $loaded = InputSources::loadRecordedInputs($obsPath);
        $this->assertSame('int', $loaded['/checkout']['inputs']['step'] ?? null);
        $this->assertSame('float', $loaded['/checkout']['inputs']['amount'] ?? null);
        $this->assertSame('text', $loaded['/checkout']['inputs']['password'] ?? null);
        $this->assertSame('text', $loaded['/search']['inputs']['q'] ?? null);
        $this->assertFalse($loaded['/search']['inputs_complete'] ?? true);
    }

    public function testBlocklistMigrationAndPolicyBundle(): void
    {
        $csvDir = $this->tmpDir . '/csv_mig';
        mkdir($csvDir, 0777, true);
        StorageOps::ensureCsvFiles($csvDir, PolicyCsvStorage::CSV_HEADERS);
        StorageOps::appendCsvRow($csvDir, 'blocklist.csv', ['198.51.100.5', 'legacy sql rule', '', StorageOps::nowIso()], PolicyCsvStorage::CSV_HEADERS);

        $legacyBefore = BlocklistMigration::listLegacyCsvEntries($csvDir);
        $this->assertCount(1, $legacyBefore);

        $res = BlocklistMigration::migrateCsvDirectory($csvDir);
        $this->assertSame(1, $res['total']);
        $this->assertSame(1, $res['legacy']);
        $this->assertSame(1, $res['migrated']);
        $this->assertCount(0, BlocklistMigration::listLegacyCsvEntries($csvDir));

        // Test export/import roundtrip across isolated memory stores
        $cfgA = new RuntimeConfig(['storage' => ['backend' => 'memory', 'namespace' => 'export_src', 'data_dir' => $csvDir]]);
        $storeA = StorageBackend::resolve($cfgA);
        $storeA->updateExemption('add', '203.0.113.10');
        $storeA->blockIp('198.51.100.9', 'bad bot');
        $storeA->addKeyword('phpunit-probe', 2);
        $storeA->updateCountry('KP', false);
        $bundle = PolicyBundle::export($cfgA);

        $cfgB = new RuntimeConfig(['storage' => ['backend' => 'memory', 'namespace' => 'import_dst', 'data_dir' => $this->tmpDir . '/csv_dst']]);
        $counts = PolicyBundle::import($bundle, $cfgB);
        $this->assertSame(1, $counts['allowlist']);
        $this->assertSame(1, $counts['blocklist']);
        $this->assertSame(1, $counts['keywords']);
        $this->assertSame(1, $counts['geo_blocked_countries']);

        $storeB = StorageBackend::resolve($cfgB);
        $this->assertTrue($storeB->isBlocked('198.51.100.9'));
        $this->assertContains('203.0.113.10', $storeB->readAllowlist());
        $this->assertContains('KP', $storeB->readGeoBlockedCountries());
    }

    public function testLogAnalyzerAndExtendedCliCommands(): void
    {
        $dataDir = $this->tmpDir . '/cli_data';
        $logDir = $this->tmpDir . '/cli_logs';
        $bundleFile = $this->tmpDir . '/bundle.json';
        $manifestFile = $this->tmpDir . '/paths.json';
        $appDir = $this->tmpDir . '/mini_app';
        mkdir($dataDir, 0777, true);
        mkdir($logDir, 0777, true);
        mkdir($appDir . '/routes', 0777, true);

        file_put_contents($appDir . '/routes/web.php', "<?php\nRoute::get('/hello', fn() => 'hi');\n");

        // Write synthetic access logs for logs & geo-summary
        $cfg = new RuntimeConfig(['logging_middleware' => ['enabled' => true, 'log_dir' => $logDir, 'log_format' => 'json']]);
        AccessLogger::record($cfg, ['ip' => '8.8.8.8', 'method' => 'GET', 'path' => '/hello', 'status' => 200, 'response_time' => 0.02]);
        AccessLogger::record($cfg, ['ip' => '1.1.1.1', 'method' => 'POST', 'path' => '/hello', 'status' => 404, 'response_time' => 0.04]);

        $summary = LogAnalyzer::summarizeLogs($logDir);
        $this->assertSame(2, $summary['total_requests']);
        $this->assertSame(1, $summary['error_requests']);

        $geo = LogAnalyzer::summarizeGeoTraffic($logDir);
        $this->assertSame(1, $geo['countries']['US'] ?? null);
        $this->assertSame(1, $geo['countries']['AU'] ?? null);

        $bin = realpath(__DIR__ . '/../bin/aiwaf');
        $this->assertNotFalse($bin);

        $runCli = function (array $args) use ($bin, $dataDir): array {
            $envPrefix = 'AIWAF_STORAGE_BACKEND=csv AIWAF_DATA_DIR=' . escapeshellarg($dataDir) . ' ';
            $cmd = $envPrefix . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg((string) $bin) . ' '
                . implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1';
            exec($cmd, $out, $code);
            return [$code, implode("\n", $out)];
        };

        [$c1] = $runCli(['add', 'allowlist', '203.0.113.50']);
        $this->assertSame(0, $c1);
        [$c2] = $runCli(['add', 'blocklist', '198.51.100.50', '--reason=scanner']);
        $this->assertSame(0, $c2);
        [$c3] = $runCli(['add', 'keyword', 'shell.php']);
        $this->assertSame(0, $c3);
        [$c4] = $runCli(['exempt-path', 'add', '/health', '--reason=probe']);
        $this->assertSame(0, $c4);

        [$c5, $blockedJson] = $runCli(['blocked']);
        $this->assertSame(0, $c5);
        $this->assertStringContainsString('198.51.100.50', $blockedJson);

        [$c6, $statsJson] = $runCli(['stats']);
        $this->assertSame(0, $c6);
        $stats = json_decode($statsJson, true);
        $this->assertSame('csv', $stats['storage_backend'] ?? null);
        $this->assertSame(1, $stats['blocked_ips_count'] ?? null);

        [$c7] = $runCli(['export', '--output', $bundleFile]);
        $this->assertSame(0, $c7);
        $this->assertFileExists($bundleFile);

        [$c8] = $runCli(['clear']);
        $this->assertSame(0, $c8);
        [$c9, $afterClear] = $runCli(['blocked']);
        $this->assertSame(0, $c9);
        $this->assertSame([], json_decode($afterClear, true));

        [$c10] = $runCli(['import', $bundleFile]);
        $this->assertSame(0, $c10);
        [$c11, $afterImport] = $runCli(['blocked']);
        $this->assertSame(0, $c11);
        $this->assertStringContainsString('198.51.100.50', $afterImport);

        [$c12, $logsOut] = $runCli(['logs', '--log', $logDir]);
        $this->assertSame(0, $c12);
        $this->assertSame(2, json_decode($logsOut, true)['total_requests'] ?? null);

        [$c13, $geoOut] = $runCli(['geo-summary', '--log', $logDir]);
        $this->assertSame(0, $c13);
        $this->assertSame(1, json_decode($geoOut, true)['countries']['US'] ?? null);

        [$c14, $initOut] = $runCli(['init', '--source', $appDir, '--output', $manifestFile]);
        $this->assertSame(0, $c14);
        $this->assertStringContainsString('Native setup (laravel', $initOut);

        [$c15, $migOut] = $runCli(['blocklist', 'migrate']);
        $this->assertSame(0, $c15);
        $this->assertStringContainsString('migrated', $migOut);
    }

    public function testWordPressAdapterSmoke(): void
    {
        $this->assertTrue(class_exists(AiwafWordPressAdapter::class));
        $this->assertTrue(method_exists(AiwafWordPressAdapter::class, 'register'));
        $this->assertTrue(method_exists(AiwafWordPressAdapter::class, 'onInit'));
        $this->assertTrue(method_exists(AiwafWordPressAdapter::class, 'onShutdown'));
        // Calling register() outside WordPress without add_action is a safe no-op
        AiwafWordPressAdapter::register();
    }

    public function testInteractiveRouteShellAndHoneypotViewHelpers(): void
    {
        $csvDir = $this->tmpDir . '/shell_csv';
        mkdir($csvDir, 0777, true);
        $csv = new PolicyCsvStorage($csvDir);

        $stdin = fopen('php://memory', 'r+');
        $stdout = fopen('php://memory', 'r+');
        fwrite($stdin, "ls\ncd api\npwd\nexempt orders partner webhook\nunexempt orders\nup\nexit\n");
        rewind($stdin);

        $exit = RouteShell::run(['/api/orders', '/api/health', '/users'], $csv, $stdin, $stdout);
        rewind($stdout);
        $out = (string) stream_get_contents($stdout);
        fclose($stdin);
        fclose($stdout);

        $this->assertSame(0, $exit);
        $this->assertStringContainsString('1. api/', $out);
        $this->assertStringContainsString('/api', $out);
        $this->assertStringContainsString('Added exemption: /api/orders', $out);
        $this->assertStringContainsString('Removed exemption: /api/orders', $out);

        // Honeypot HTML field rendering + Blade directive + Twig helper
        $html = HoneypotChecker::renderField();
        $this->assertStringContainsString('name="aiwaf_honeytrap"', $html);
        $this->assertStringContainsString('aria-hidden="true"', $html);
        $this->assertSame($html, AiwafTwigExtension::renderHoneypot());

        // Blade compiler directive hook check
        $bladeMock = new class {
            public array $directives = [];
            public function directive(string $name, callable $handler): void
            {
                $this->directives[$name] = $handler;
            }
        };
        $appMock = new class($bladeMock) {
            private object $blade;
            public function __construct(object $blade) { $this->blade = $blade; }
            public function bound(string $id): bool { return $id === 'blade.compiler'; }
            public function make(string $id): object { return $this->blade; }
            public function runningInConsole(): bool { return false; }
        };
        (new AiwafServiceProvider($appMock))->boot();
        $this->assertArrayHasKey('aiwafHoneypot', $bladeMock->directives);
        $compiled = ($bladeMock->directives['aiwafHoneypot'])('');
        $this->assertStringContainsString('HoneypotChecker::renderField', $compiled);
    }

    public function testMethodInferenceRequestDeclarationsRequireAttrAndTelemetryHook(): void
    {
        $srcDir = $this->tmpDir . '/decl_app';
        mkdir($srcDir, 0777, true);
        file_put_contents($srcDir . '/UploadController.php', <<<'PHP'
<?php
class UploadController
{
    public function upload($request)
    {
        $payload = json_decode(file_get_contents('php://input'), true);
        $file = $_FILES['doc'] ?? null;
        return $payload['title'] ?? '';
    }
}
PHP);

        $this->assertSame(['POST'], MethodInference::hintedMethodsFromPath('/orders/create'));
        $this->assertSame([], MethodInference::hintedMethodsFromPath('/catalog/items'));

        $report = InjectionAnalysis::analyzePath($srcDir);
        $this->assertNotEmpty($report['inputs']);
        $firstInput = $report['inputs'][0];
        $this->assertSame(['POST'], $firstInput['inferred_methods']);
        $decls = $firstInput['request_declarations'];
        $this->assertSame('POST', $decls[0]['method'] ?? null);
        $this->assertContains('application/json', $decls[0]['media_types'] ?? []);
        $this->assertContains('multipart/form-data', $decls[0]['media_types'] ?? []);

        $enriched = InputSchema::enrichRoutesWithAst(
            ['/upload' => ['view' => 'UploadController::upload', 'methods' => ['POST']]],
            $report
        );
        $this->assertSame(['POST'], $enriched['/upload']['inferred_methods']);
        $this->assertNotEmpty($enriched['/upload']['request_declarations']);

        // #[AiwafRequire] precedence over #[AiwafExempt] / #[AiwafExcept]
        $ctrl = new class {
            #[AiwafExempt('normally open')]
            #[AiwafExcept(['header_validation'])]
            #[AiwafRequire(['header_validation'])]
            public function strictProtected(): void {}
        };
        $meta = RouteAttributeResolver::resolveController([$ctrl, 'strictProtected']);
        $this->assertSame(['header_validation'], $meta['require']);

        $childScript = $this->tmpDir . '/require_child.php';
        $autoload = var_export(dirname(__DIR__) . '/vendor/autoload.php', true);
        file_put_contents($childScript, "<?php\nrequire {$autoload};\n"
            . "\$_SERVER['REMOTE_ADDR'] = '203.0.113.55';\n"
            . "\$_SERVER['REQUEST_METHOD'] = 'GET';\n"
            . "\$_SERVER['REQUEST_URI'] = '/forced';\n"
            . "unset(\$_SERVER['HTTP_ACCEPT'], \$_SERVER['HTTP_ACCEPT_LANGUAGE'], \$_SERVER['HTTP_ACCEPT_ENCODING']);\n"
            . "\$_SERVER['HTTP_USER_AGENT'] = '';\n"
            . "\\AIWAF\\AIWAF::protect(false, null, ['exempt' => true, 'except' => ['header_validation'], 'require' => ['header_validation']]);\n"
            . "echo 'ALLOWED';\n");
        exec(
            'AIWAF_STORAGE_BACKEND=memory AIWAF_DISABLE_AI=1 AIWAF_RATE_LIMITING_ENABLED=false AIWAF_HONEYPOT_ENABLED=false AIWAF_LOGGING_MIDDLEWARE_ENABLED=false '
            . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($childScript),
            $childOut
        );
        $this->assertStringNotContainsString('ALLOWED', implode("\n", $childOut), '#[AiwafRequire] must enforce header_validation despite exemptions');

        // TelemetryHook opt-in privacy-reduced reporting
        TelemetryHook::reset();
        $consentFile = $this->tmpDir . '/telemetry.json';
        TelemetryHook::setConsentFile($consentFile);
        $this->assertFalse(TelemetryHook::hasConsent());
        TelemetryHook::countRuntimeRule('rate_limit', 'php');
        $this->assertCount(0, TelemetryHook::getBufferedEvents(), 'Disabled telemetry must emit nothing');

        $sent = [];
        TelemetryHook::saveConsent(true, $consentFile);
        TelemetryHook::setTransport(static function (array $payload) use (&$sent): void {
            $sent[] = $payload;
        });
        $this->assertTrue(TelemetryHook::hasConsent());
        Telemetry::countRuntimeRule('Rate limit exceeded', 'laravel');
        $initRun = TelemetryHook::beginInitRun('init');
        $initRun->framework = 'laravel';
        $initRun->manifest = ['routes' => ['/a' => ['inputs_complete' => false, 'inputs_incomplete' => [['code' => 'raw_body']]]]];
        $initRun->finish(true);

        $this->assertCount(2, $sent);
        $this->assertSame('rate_limit', $sent[0]['rule'] ?? null);
        $this->assertSame('laravel', $sent[0]['framework'] ?? null);
        $this->assertSame('init_run', $sent[1]['event'] ?? null);
        $this->assertSame(1, $sent[1]['routes'] ?? null);
        $this->assertSame(1, $sent[1]['incomplete_routes'] ?? null);
        $this->assertSame(['raw_body' => 1], $sent[1]['incomplete_reasons'] ?? null);
    }

    private function rmDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            if (is_dir($path)) {
                $this->rmDir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }

    public function testAccessLogFieldsCannotForgeLinesOrFormulas(): void
    {
        $logDir = sys_get_temp_dir() . '/aiwaf_access_' . bin2hex(random_bytes(4));
        $entry = ['ip' => '203.0.113.9', 'method' => 'GET', 'path' => '/a b" 200 0 "x" "y', 'user_agent' => '=HYPERLINK("http://example.test")', 'referer' => '-'];
        try {
            $cfg = new \AIWAF\Core\RuntimeConfig(['logging_middleware' => ['enabled' => true, 'log_dir' => $logDir, 'log_format' => 'combined']]);
            $line = (string) file_get_contents((string) \AIWAF\Core\AccessLogger::record($cfg, $entry));
            $this->assertStringContainsString('"GET /a%20b%22%20200%200%20%22x%22%20%22y HTTP/1.1" 200', $line);

            $cfg = new \AIWAF\Core\RuntimeConfig(['logging_middleware' => ['enabled' => true, 'log_dir' => $logDir, 'log_format' => 'csv']]);
            $handle = fopen((string) \AIWAF\Core\AccessLogger::record($cfg, $entry), 'r');
            fgetcsv($handle, 0, ',', '"', '\\');
            $row = fgetcsv($handle, 0, ',', '"', '\\');
            fclose($handle);
            $this->assertStringStartsWith("'=HYPERLINK(", $row[7], 'shown as text, not run as a formula');
            $this->assertSame('-', $row[8], 'the placeholder is left as it is');
        } finally {
            exec('rm -rf ' . escapeshellarg($logDir));
        }
    }
}
