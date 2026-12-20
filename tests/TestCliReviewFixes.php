<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\BlocklistMigration;
use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\MethodInference;
use AIWAF\Core\RouteRisks;
use AIWAF\Core\TelemetryHook;
use AIWAF\HoneypotChecker;
use AIWAF\Core\PathManifest;
use AIWAF\Core\RouteAttributeResolver;
use AIWAF\Core\InputRecorder;
use AIWAF\Core\InputSources;
use AIWAF\Core\LogAnalyzer;
use AIWAF\Core\PolicyBundle;
use AIWAF\Core\PolicyCsvStorage;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\StorageOps;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Regression tests for the review of the CLI, blocklist migration, policy bundle and input recorder work.
 */
class TestCliReviewFixes extends TestCase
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
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_review_' . bin2hex(random_bytes(4));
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

    public function testHandlerWithoutInputReadsGetsNoInputSchema(): void
    {
        $src = $this->tmpDir . '/noinputs';
        mkdir($src);
        file_put_contents($src . '/PageController.php', <<<'PHP'
<?php
class PageController
{
    public function show($request)
    {
        return $this->service->render($request);
    }
}
PHP);
        $report = InjectionAnalysis::analyzePath($src);
        $routes = InputSchema::enrichRoutesWithAst(['/page' => ['view' => 'PageController::show', 'methods' => ['GET']]], $report);

        $this->assertArrayNotHasKey('inputs', $routes['/page'], 'No inputs were read, so no schema may say "accepts none".');
        $risks = new RouteRisks(['routes' => $routes]);
        $this->assertFalse($risks->hasInputs);
    }

    public function testPathHintsAreNotWrittenToEnforcedMethods(): void
    {
        $routes = InputSchema::enrichRoutesWithAst(['/blog/post/hello' => ['view' => '', 'methods' => []]], ['inputs' => []]);

        $this->assertSame([], $routes['/blog/post/hello']['methods']);
        $this->assertSame(['POST'], $routes['/blog/post/hello']['inferred_methods'] ?? null);
    }

    public function testMethodInferenceForBranchingHandlersAndNonRequestCalls(): void
    {
        $parse = static function (string $body): array {
            $parser = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion();
            $fn = $parser->parse("<?php function h(\\Illuminate\\Http\\Request \$request) { $body }")[0];
            return MethodInference::inferFromAst($fn->params, $fn->stmts);
        };

        $this->assertSame(['GET', 'POST'], $parse("if (\$request->isMethod('POST')) { save(); } return view('edit');"));
        $this->assertSame(['GET', 'POST'], $parse("if (\$_SERVER['REQUEST_METHOD'] === 'POST') { save(); }"));
        $this->assertSame([], $parse("\$client->post('https://example.test'); \$disk->file('x');"));
        $this->assertSame(['POST'], $parse("\$a = \$_POST['x']; \$b = \$_GET['page'];"));
        $this->assertSame(['POST'], $parse("\$b = \$_GET['page']; \$a = \$_POST['x'];"), 'The result must not depend on statement order.');
        $this->assertSame(['POST'], $parse("\$request->post('name');"));
        $this->assertSame(['GET'], $parse("\$b = \$_GET['page'];"));
    }

    public function testRequireOnAnExemptRouteRunsOnlyTheNamedChecks(): void
    {
        $out = $this->child(
            "\$_SERVER['REQUEST_METHOD'] = 'GET'; \$_SERVER['REQUEST_URI'] = '/orders/create/';\n"
            . "\\AIWAF\\AIWAF::protect(false, ['POST'], ['exempt' => true, 'require' => ['rate_limit']]);\n"
            . "echo 'ALLOWED';\n",
            'AIWAF_HONEYPOT_ENABLED=false AIWAF_HEADER_VALIDATION_ENABLED=false'
        );
        $this->assertStringContainsString('ALLOWED', $out, 'Method validation is not named, so it must stay off on an exempt route.');

        $out = $this->child(
            "\$_SERVER['REQUEST_METHOD'] = 'GET'; \$_SERVER['REQUEST_URI'] = '/orders/create/';\n"
            . "\\AIWAF\\AIWAF::protect(false, ['POST'], []);\n"
            . "echo 'ALLOWED';\n",
            'AIWAF_HONEYPOT_ENABLED=false AIWAF_HEADER_VALIDATION_ENABLED=false'
        );
        $this->assertStringNotContainsString('ALLOWED', $out, 'Control: without the exemption the GET is rejected.');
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

    public function testHoneypotFieldNameComesFromConfigurationAndIsChecked(): void
    {
        putenv('AIWAF_HONEYPOT_FIELD_NAME=website');
        $html = HoneypotChecker::renderField(['name' => 'ignored', 'class' => 'x']);
        $this->assertStringContainsString('name="website"', $html);
        $this->assertStringNotContainsString('ignored', $html);
        putenv('AIWAF_HONEYPOT_FIELD_NAME');

        $script = "\$_SERVER['REQUEST_METHOD'] = 'POST'; \$_SERVER['REQUEST_URI'] = '/contact';\n"
            . "\$_POST = ['message' => 'hi', 'website' => 'spam'];\n"
            . "\\AIWAF\\AIWAF::protect();\necho 'ALLOWED';\n";
        $env = 'AIWAF_HEADER_VALIDATION_ENABLED=false AIWAF_HONEYPOT_MIN_FORM_TIME=0 AIWAF_IP_KEYWORD_BLOCK_ENABLED=false';

        $this->assertStringContainsString('ALLOWED', $this->child($script, $env), 'Control: with the default name, "website" is an ordinary field.');
        $this->assertStringNotContainsString('ALLOWED', $this->child($script, $env . ' AIWAF_HONEYPOT_FIELD_NAME=website'));
    }

    public function testHoneypotStaysHiddenWithoutInlineStyles(): void
    {
        $html = HoneypotChecker::renderField();

        $this->assertMatchesRegularExpression('/^<div hidden aria-hidden="true"><input [^>]*name="aiwaf_honeytrap"[^>]*><\/div>$/', $html);
    }

    public function testTwigExtensionImplementsTwigsInterfaceWhenTwigIsInstalled(): void
    {
        $out = $this->child(
            "namespace Twig\\Extension { interface ExtensionInterface {} abstract class AbstractExtension implements ExtensionInterface {} }\n"
            . "namespace Twig { class TwigFunction { public function __construct(public string \$name, public \$callable, public array \$options = []) {} } }\n"
            . "namespace { \$ext = new \\AIWAF\\Frameworks\\Symfony\\Twig\\AiwafTwigExtension();\n"
            . "echo \$ext instanceof \\Twig\\Extension\\ExtensionInterface ? 'IMPLEMENTS ' : 'PLAIN ';\n"
            . "echo \$ext->getFunctions()[0]->name; }\n",
            '',
            false
        );
        $this->assertStringContainsString('IMPLEMENTS aiwaf_honeypot', $out);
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

    public function testWordPressAdapterLeavesWpCliAlone(): void
    {
        $out = $this->child(
            "function add_action(\$h, \$cb, \$p = 10) { \$GLOBALS['hooks'][\$h][] = \$cb; }\n"
            . "function is_user_logged_in() { return false; }\n"
            . "function apply_filters(\$n, \$v) { return \$v; }\n"
            . "\\AIWAF\\Frameworks\\WordPress\\AiwafWordPressAdapter::register();\n"
            . "foreach (\$GLOBALS['hooks']['init'] as \$cb) { \$cb(); }\n"
            . "foreach (\$GLOBALS['hooks']['shutdown'] as \$cb) { \$cb(); }\n"
            . "echo 'COMMAND CONTINUES';\n",
            'AIWAF_RATE_LIMITING_ENABLED=true',
            false
        );
        $this->assertStringContainsString('COMMAND CONTINUES', $out);
        $this->assertStringNotContainsString('Blocking IP', $out);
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

    public function testOneLineDocblockTagsDoNotIncludeTheCommentEnd(): void
    {
        $resolve = static fn (string $method): array
            => RouteAttributeResolver::resolveController(OneLineDocblockController::class . '::' . $method);

        $this->assertSame(['rate_limit'], $resolve('show')['require']);
        $this->assertSame(['rate_limit', 'honeypot'], $resolve('list')['only']);
        $this->assertSame(['uuid_tamper'], $resolve('edit')['except']);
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
}

final class OneLineDocblockController
{
    /** @aiwaf-require rate_limit */
    public function show(): void {}

    /**
     * @aiwaf-only rate_limit, honeypot */
    public function list(): void {}

    /** @aiwaf-except uuid-tamper */
    public function edit(): void {}
}
