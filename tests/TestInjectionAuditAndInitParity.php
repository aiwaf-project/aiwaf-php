<?php

declare(strict_types=1);

use AIWAF\Core\Anomaly;
use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\InputSources;
use AIWAF\Core\PathManifest;
use AIWAF\Core\Telemetry;
use AIWAF\IsolationForest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestInjectionAuditAndInitParity extends TestCase
{
    public function testStaticInjectionAnalysisAndSarifAndSchemaExtraction(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_audit_' . bin2hex(random_bytes(5));
        mkdir($dir . '/routes', 0777, true);
        mkdir($dir . '/app', 0777, true);

        file_put_contents($dir . '/routes/web.php', "<?php\nRoute::get('/search', [SearchController::class, 'search']);\n");
        file_put_contents($dir . '/app/SearchController.php', <<<'PHP'
<?php
class SearchController {
    public function search($request) {
        $q = $_GET['q'];
        $id = (int) $_GET['id'];
        $pdo = new PDO('sqlite::memory:');
        $pdo->query("SELECT * FROM items WHERE q = '$q'");
        $pdo->query("SELECT * FROM items WHERE id = $id");
        echo htmlspecialchars($q);
        exec($_POST['cmd']);
    }
}
PHP);

        try {
            $report = InjectionAnalysis::analyzePath($dir, false);
            $sinks = array_column($report['findings'], 'sink');
            $this->assertContains('sql', $sinks);
            $this->assertContains('command', $sinks);
            // Safe cast (int) and htmlspecialchars(xss) should NOT be flagged
            $this->assertNotContains('xss', $sinks);
            $this->assertCount(2, $report['findings']);

            $sarif = json_decode(InjectionAnalysis::toSarif($report), true);
            $this->assertSame('2.1.0', $sarif['version']);
            $this->assertCount(2, $sarif['runs'][0]['results']);

            $baselineApplied = InjectionAnalysis::applyBaseline($report, $report);
            $this->assertCount(0, $baselineApplied['findings']);

            $routes = InputSchema::discoverRoutes($dir, 'laravel');
            $this->assertArrayHasKey('/search', $routes);
            $manifest = PathManifest::buildManifest('laravel', $routes);
            $counts = PathManifest::applyAuditReport($manifest, $report);
            $this->assertSame(1, $counts['routes']);
            $this->assertSame(2, $counts['linked']);
            $this->assertSame('int', $manifest['routes']['/search']['inputs']['id']);
            $this->assertSame('text', $manifest['routes']['/search']['inputs']['q']);
            $this->assertNotEmpty($manifest['routes']['/search']['injection_risks']);
        } finally {
            $this->rrmdir($dir);
        }
    }

    public function testOpenApiAndRecordedInputsParsing(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_src_' . bin2hex(random_bytes(5));
        mkdir($dir, 0777, true);
        $openApiFile = $dir . '/openapi.json';
        file_put_contents($openApiFile, json_encode([
            'paths' => [
                '/orders' => [
                    'post' => [
                        'parameters' => [['name' => 'page', 'in' => 'query', 'schema' => ['type' => 'integer']]],
                        'requestBody' => ['content' => ['application/json' => ['schema' => [
                            'type' => 'object',
                            'properties' => ['token' => ['type' => 'string', 'format' => 'uuid']],
                        ]]]],
                    ],
                ],
            ],
        ]));
        $recFile = $dir . '/recorded.jsonl';
        file_put_contents($recFile, json_encode(['path' => '/orders', 'method' => 'GET', 'query' => ['limit' => 10]]) . "\n");

        try {
            $oa = InputSources::loadOpenApi($openApiFile);
            $this->assertSame('int', $oa['/orders']['inputs']['page']);
            $this->assertSame('uuid', $oa['/orders']['inputs']['token']);

            $rec = InputSources::loadRecordedInputs($recFile);
            $this->assertSame('int', $rec['/orders']['inputs']['limit']);
        } finally {
            $this->rrmdir($dir);
        }
    }

    public function testAuditTracesUploadedFileNamesAsRequestInput(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_file_audit_' . bin2hex(random_bytes(5));
        mkdir($dir, 0777, true);
        file_put_contents($dir . '/UploadController.php', <<<'PHP'
<?php
class UploadController {
    public function store() {
        exec($_FILES['upload']['name']);
    }
}
PHP);
        try {
            $report = InjectionAnalysis::analyzePath($dir, false);
            $this->assertContains('command', array_column($report['findings'], 'sink'));
            $this->assertStringContainsString('$_FILES', (string) ($report['findings'][0]['source'] ?? ''));
        } finally {
            $this->rrmdir($dir);
        }
    }

    public function testServerSetUploadKeysAreNotRequestInput(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_file_safe_' . bin2hex(random_bytes(5));
        mkdir($dir, 0777, true);
        file_put_contents($dir . '/UploadController.php', <<<'PHP'
<?php
class UploadController {
    public function store() {
        copy($_FILES['upload']['tmp_name'], '/srv/uploads/a.bin');
        $data = file_get_contents($_FILES['upload']['tmp_name']);
        $f = fopen($_FILES['batch']['tmp_name'][0], 'rb');
        if ($_FILES['upload']['error'] === 0) {
            mysqli_query($db, 'INSERT INTO uploads (size) VALUES (' . $_FILES['upload']['size'] . ')');
        }
    }
}
PHP);
        try {
            $report = InjectionAnalysis::analyzePath($dir, false);
            $this->assertSame([], $report['findings']);
        } finally {
            $this->rrmdir($dir);
        }
    }

    public function testAnomalyBehaviorAndModelArtifactMetadata(): void
    {
        $history = [
            [100.0, '/.env', 404, 0.1],
            [101.0, '/wp-admin', 404, 0.1],
            [102.0, '/shell.php', 404, 0.1],
            [103.0, '/config.php', 404, 0.1],
            [104.0, '/backup.sql', 404, 0.1],
        ];
        $stats = Anomaly::analyzeRecentBehavior($history, ['.env', 'shell']);
        $this->assertNotNull($stats);
        $this->assertSame(5, $stats['scanning_404s']);
        $this->assertTrue($stats['should_block']);

        $vec = Anomaly::buildFeatureVector('/.env', 404, 0.2, 105.0, $history, ['.env']);
        $this->assertCount(6, $vec);
        $this->assertSame(1.0, $vec[1]);

        $modelFile = tempnam(sys_get_temp_dir(), 'aiwaf_model_');
        try {
            $forest = new IsolationForest(10, 8);
            $forest->fit([[5, 0, 0.1, 0, 1, 0], [6, 0, 0.1, 0, 1, 0], [50, 3, 0.2, 2, 10, 5]]);
            $forest->saveModel($modelFile);
            $raw = json_decode((string) file_get_contents($modelFile), true);
            $this->assertSame('2.0', $raw['schema_version']);
            $this->assertArrayHasKey('trees', $raw);

            $loaded = new IsolationForest();
            $loaded->loadModel($modelFile);
            $scores = $loaded->scoreSamples([[5, 0, 0.1, 0, 1, 0]]);
            $this->assertCount(1, $scores);
        } finally {
            @unlink($modelFile);
            @unlink($modelFile . '.lock');
        }
    }

    public function testCliAuditInitDiagnoseAndTelemetry(): void
    {
        $diag = Telemetry::diagnose();
        $this->assertArrayHasKey('profile', $diag);
        $this->assertArrayHasKey('php_extensions', $diag);

        $dir = sys_get_temp_dir() . '/aiwaf_cli_' . bin2hex(random_bytes(5));
        mkdir($dir . '/routes', 0777, true);
        mkdir($dir . '/app', 0777, true);
        file_put_contents($dir . '/artisan', '');
        file_put_contents($dir . '/routes/web.php', "<?php\nRoute::get('/items', [ItemController::class, 'index']);\n");
        file_put_contents($dir . '/app/ItemController.php', "<?php\nclass ItemController { public function index() { \$x = \$_GET['q']; echo \$x; } }\n");

        try {
            $manifestOut = $dir . '/.aiwaf/paths.json';
            $initRes = $this->runCli(['init', '--source=' . $dir, '--output=' . $manifestOut]);
            $this->assertSame(0, $initRes['code'], $initRes['stderr']);
            $this->assertFileExists($manifestOut);

            $auditRes = $this->runCli(['audit', $dir, '--format=json', '--fail-on-findings']);
            $this->assertSame(1, $auditRes['code']);
            $auditData = json_decode($auditRes['stdout'], true);
            $this->assertSame('xss', $auditData['findings'][0]['sink']);

            $diagRes = $this->runCli(['diagnose']);
            $this->assertSame(0, $diagRes['code']);
            $this->assertArrayHasKey('profile', json_decode($diagRes['stdout'], true));
        } finally {
            $this->rrmdir($dir);
        }
    }

    private function runCli(array $args): array
    {
        $bin = dirname(__DIR__) . '/bin/aiwaf';
        $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($bin) . ' ' . implode(' ', array_map('escapeshellarg', $args));
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, dirname(__DIR__));
        $this->assertIsResource($proc);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        return ['code' => is_int($code) ? $code : 1, 'stdout' => (string) $stdout, 'stderr' => (string) $stderr];
    }

    private function rrmdir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $p = $dir . DIRECTORY_SEPARATOR . $item;
            is_dir($p) ? $this->rrmdir($p) : @unlink($p);
        }
        @rmdir($dir);
    }
}
