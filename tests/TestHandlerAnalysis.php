<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\MethodInference;
use AIWAF\Core\RouteRisks;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\TelemetryHook;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * What init learns from a route handler's code: its inputs and methods.
 */
final class TestHandlerAnalysis extends TestCase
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
}
