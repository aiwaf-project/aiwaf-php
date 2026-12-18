<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Adapters\WebSocket\GenericWebSocketAdapter;
use AIWAF\Adapters\WebSocket\RatchetComponentWrapper;
use AIWAF\Adapters\WebSocket\SwooleWebSocketAdapter;
use AIWAF\Attributes\AiwafExcept;
use AIWAF\Attributes\AiwafExempt;
use AIWAF\Attributes\AiwafOnly;
use AIWAF\Attributes\AiwafRateLimit;
use AIWAF\Core\AccessLogger;
use AIWAF\Core\Anomaly;
use AIWAF\Core\GeoIP;
use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\RouteAttributeResolver;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\UuidTamper;
use AIWAF\Core\WebSocketGuard;
use AIWAF\DynamicKeywordManager;
use AIWAF\Frameworks\Laravel\AiwafMiddleware;
use AIWAF\Frameworks\Laravel\AiwafServiceProvider;
use AIWAF\Frameworks\Symfony\AiwafBundle;
use AIWAF\Frameworks\Symfony\AiwafSubscriber;
use AIWAF\IPBlocker;
use AIWAF\Logger;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

require_once __DIR__ . '/../vendor/autoload.php';

#[AiwafExempt('health monitoring controller')]
final class TestExemptController
{
    public function ping(): string
    {
        return 'pong';
    }
}

final class TestAttributedController
{
    #[AiwafRateLimit(maxRequests: 5, windowSeconds: 30, floodThreshold: 12)]
    #[AiwafOnly(['rate_limit', 'header_validation'])]
    public function search(): void
    {
    }

    #[AiwafExcept(['honeypot'])]
    public function webhook(): void
    {
    }

    /**
     * @aiwaf-exempt legacy docblock
     * @aiwaf-rate-limit max=3 window=10 flood=6
     */
    public function docblockAction(): void
    {
    }
}

class TestRuntimeIntegrationParity extends TestCase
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
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_runtime_parity_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
        $this->serverBackup = $_SERVER;
        $this->getBackup = $_GET;
        $this->postBackup = $_POST;

        StorageBackend::setOverride(null);
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        RequestHistory::setStoragePath(null);
        RequestHistory::reset();
        AIWAF::resetRequestState();
        UuidTamper::clearUuidScoreState();
    }

    protected function tearDown(): void
    {
        StorageBackend::setOverride(null);
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        RequestHistory::setStoragePath(null);
        RequestHistory::reset();
        AIWAF::resetRequestState();
        UuidTamper::clearUuidScoreState();

        putenv('AIWAF_STORAGE_BACKEND');
        putenv('AIWAF_STORAGE_FILE_PATH');
        putenv('AIWAF_STORAGE_DB_PATH');
        putenv('AIWAF_DATA_DIR');
        putenv('AIWAF_LOGGING_MIDDLEWARE_ENABLED');
        putenv('AIWAF_LOGGING_MIDDLEWARE_DIR');
        putenv('AIWAF_LOGGING_MIDDLEWARE_FORMAT');
        putenv('AIWAF_UUID_TAMPER_ENABLED');
        putenv('AIWAF_UUID_SCORE_BLOCK_THRESHOLD');
        putenv('AIWAF_FEATURE_LOG');
        putenv('AIWAF_HEADER_VALIDATION_ENABLED');
        putenv('AIWAF_RATE_LIMITING_ENABLED');
        putenv('AIWAF_HONEYPOT_ENABLED');
        putenv('AIWAF_IP_KEYWORD_BLOCK_ENABLED');
        putenv('AIWAF_AI_ANOMALY_ENABLED');

        $_SERVER = $this->serverBackup;
        $_GET = $this->getBackup;
        $_POST = $this->postBackup;

        $this->rmDir($this->tmpDir);
    }

    public function testStorageBackendsMemoryFileCsvAndDb(): void
    {
        $backends = ['memory', 'file', 'csv', 'db'];

        foreach ($backends as $backend) {
            $subDir = $this->tmpDir . '/' . $backend;
            mkdir($subDir, 0777, true);

            $config = new RuntimeConfig([
                'storage' => [
                    'backend' => $backend,
                    'namespace' => 'test_' . $backend,
                    'file_path' => $subDir . '/aiwaf_data.json',
                    'data_dir' => $subDir,
                    'db_path' => $subDir . '/aiwaf.sqlite',
                ],
            ]);
            StorageBackend::setActiveConfig($config);

            $ip = '198.51.100.' . (string) (10 + array_search($backend, $backends, true));
            $this->assertFalse(IPBlocker::isBlocked($ip), "Backend $backend initial");

            IPBlocker::blockIp($ip, 'test_' . $backend, 600);
            $this->assertTrue(IPBlocker::isBlocked($ip), "Backend $backend after block");
            $this->assertContains($ip, IPBlocker::getBlockedIps());
            $info = IPBlocker::getBlockedInfo($ip);
            $this->assertSame('test_' . $backend, $info['reason'] ?? null);

            IPBlocker::unblockIp($ip);
            $this->assertFalse(IPBlocker::isBlocked($ip), "Backend $backend after unblock");

            DynamicKeywordManager::addKeywords(['wp-login-' . $backend, 'phpmyadmin-' . $backend]);
            $this->assertSame(1, DynamicKeywordManager::detect('/wp-login-' . $backend));
            $this->assertContains('phpmyadmin-' . $backend, DynamicKeywordManager::getKeywords());
            DynamicKeywordManager::removeKeywords(['wp-login-' . $backend]);
            $this->assertSame(0, DynamicKeywordManager::detect('/wp-login-' . $backend));

            $store = StorageBackend::resolve($config);
            $this->assertTrue($store->updateExemption('add', '203.0.113.5'));
            $this->assertContains('203.0.113.5', $store->readAllowlist());
            $this->assertTrue($store->updateExemption('remove', '203.0.113.5'));
            $this->assertNotContains('203.0.113.5', $store->readAllowlist());

            $store->updateCountry('ru', false);
            $this->assertContains('RU', $store->readGeoBlockedCountries());
            $store->updateCountry('ru', true);
            $this->assertNotContains('RU', $store->readGeoBlockedCountries());
        }
    }

    public function testRollingHistoryAccessLoggerPostResponseUuidAndSixFeatureLogger(): void
    {
        $logDir = $this->tmpDir . '/access_logs';
        $featureCsv = $this->tmpDir . '/features.csv';
        $histFile = $this->tmpDir . '/history.json';

        RequestHistory::setStoragePath($histFile);
        Logger::setLogFile($featureCsv);

        putenv('AIWAF_STORAGE_BACKEND=memory');
        putenv('AIWAF_LOGGING_MIDDLEWARE_ENABLED=true');
        putenv('AIWAF_LOGGING_MIDDLEWARE_DIR=' . $logDir);
        putenv('AIWAF_LOGGING_MIDDLEWARE_FORMAT=json');
        putenv('AIWAF_HEADER_VALIDATION_ENABLED=false');
        putenv('AIWAF_RATE_LIMITING_ENABLED=false');
        putenv('AIWAF_HONEYPOT_ENABLED=false');
        putenv('AIWAF_IP_KEYWORD_BLOCK_ENABLED=false');
        putenv('AIWAF_AI_ANOMALY_ENABLED=false');
        putenv('AIWAF_UUID_TAMPER_ENABLED=true');
        putenv('AIWAF_UUID_SCORE_BLOCK_THRESHOLD=2');

        $_SERVER['REMOTE_ADDR'] = '198.51.100.77';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/items?uuid=550e8400-e29b-41d4-a716-446655440000';
        $_GET = ['uuid' => '550e8400-e29b-41d4-a716-446655440000'];

        // 1) Verify 404 increments then 200 decays suspicion for IP .76
        $_SERVER['REMOTE_ADDR'] = '198.51.100.76';
        AIWAF::protect();
        AIWAF::recordResponse(404, 0.010, '198.51.100.76', '/items/missing');
        $this->assertFalse(IPBlocker::isBlocked('198.51.100.76'));
        AIWAF::protect();
        AIWAF::recordResponse(200, 0.025, '198.51.100.76', '/items');
        $this->assertFalse(IPBlocker::isBlocked('198.51.100.76'));

        // 2) Repeated 404s on IP .77 reach threshold 2 and block
        $_SERVER['REMOTE_ADDR'] = '198.51.100.77';
        for ($i = 0; $i < 2; $i++) {
            AIWAF::protect();
            AIWAF::recordResponse(404, 0.015, '198.51.100.77', '/items/' . $i);
        }

        $this->assertTrue(IPBlocker::isBlocked('198.51.100.77'), 'Repeated post-response 404 UUID hits should trigger IP block');

        $history = RequestHistory::get('198.51.100.77', microtime(true), 60.0);
        $this->assertCount(2, $history);

        $_SERVER['REQUEST_URI'] = '/.env';
        Logger::logRequest(404, 0.03);
        $rows = Logger::readAll();
        $this->assertCount(1, $rows);
        $this->assertCount(6, $rows[0], 'Logger::logRequest should emit 6 Anomaly feature columns');

        $logPath = $logDir . '/aiwaf_access.log';
        $this->assertFileExists($logPath);
        $lines = file($logPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $this->assertIsArray($lines);
        $this->assertGreaterThanOrEqual(3, count($lines));
        $decoded1 = json_decode((string) $lines[1], true);
        $this->assertSame(200, $decoded1['status'] ?? null);
        $this->assertSame('198.51.100.76', $decoded1['ip'] ?? null);
        $decoded2 = json_decode((string) $lines[2], true);
        $this->assertSame(404, $decoded2['status'] ?? null);
        $this->assertSame('198.51.100.77', $decoded2['ip'] ?? null);

        // Also check combined + csv formats
        $cfgCsv = new RuntimeConfig(['logging_middleware' => ['enabled' => true, 'log_dir' => $logDir, 'log_format' => 'csv']]);
        AccessLogger::record($cfgCsv, ['ip' => '203.0.113.1', 'method' => 'POST', 'path' => '/pay', 'status' => 201, 'response_time' => 0.1]);
        $this->assertFileExists($logDir . '/aiwaf_access.csv');
    }

    public function testCrossFileAstAnalysisAndFormRequestSchemaEnrichment(): void
    {
        $appDir = $this->tmpDir . '/laravel_app';
        mkdir($appDir . '/app/Http/Requests', 0777, true);
        mkdir($appDir . '/app/Http/Controllers', 0777, true);
        mkdir($appDir . '/app/Support', 0777, true);
        mkdir($appDir . '/routes', 0777, true);

        file_put_contents($appDir . '/app/Support/DbHelpers.php', <<<'PHP'
<?php
namespace App\Support;

function run_raw_sql($pdo, $sql) {
    return $pdo->query($sql);
}

function read_user_filter() {
    return $_GET['filter'];
}
PHP);

        file_put_contents($appDir . '/app/Http/Requests/StoreOrderRequest.php', <<<'PHP'
<?php
namespace App\Http\Requests;

class StoreOrderRequest
{
    public function rules(): array
    {
        return [
            'qty' => 'required|integer|min:1',
            'customer.email' => 'required|email',
            'note' => ['nullable', 'string'],
        ];
    }
}
PHP);

        file_put_contents($appDir . '/app/Http/Controllers/BaseController.php', <<<'PHP'
<?php
namespace App\Http\Controllers;

class BaseController
{
    protected function executeDangerousShell($cmd)
    {
        return shell_exec($cmd);
    }
}
PHP);

        file_put_contents($appDir . '/app/Http/Controllers/OrderController.php', <<<'PHP'
<?php
namespace App\Http\Controllers;

use App\Http\Requests\StoreOrderRequest;
use function App\Support\run_raw_sql;
use function App\Support\read_user_filter;

class OrderController extends BaseController
{
    public function store(StoreOrderRequest $request, $pdo)
    {
        // Safe integer from FormRequest should NOT trigger SQL finding
        $qty = $request->input('qty');
        $pdo->query("SELECT * FROM orders WHERE qty = " . $qty);

        // Unsafe string note routed to inherited method across files MUST trigger command finding
        $note = $request->input('note');
        $this->executeDangerousShell($note);

        // Taint returned by helper function routed to another helper sink across files
        $filter = read_user_filter();
        return run_raw_sql($pdo, $filter);
    }
}
PHP);

        file_put_contents($appDir . '/routes/api.php', <<<'PHP'
<?php
Route::post('/orders', [App\Http\Controllers\OrderController::class, 'store']);
PHP);

        $report = InjectionAnalysis::analyzePath($appDir);
        $storeFindings = array_values(array_filter($report['findings'], static function (array $f): bool {
            return ($f['function'] ?? '') === 'OrderController::store';
        }));
        $storeSinks = array_column($storeFindings, 'sink');
        $this->assertContains('command', $storeSinks, 'Inherited executeDangerousShell sink should trigger command finding');
        $this->assertContains('sql', $storeSinks, 'Cross-file helper return taint -> run_raw_sql should trigger sql finding');
        $this->assertCount(2, $storeFindings, 'Typed FormRequest int qty must not false-positive in OrderController::store');

        $routes = InputSchema::discoverRoutes($appDir, 'laravel');
        $enriched = InputSchema::enrichRoutesWithAst($routes, $report);
        $this->assertSame('int', $enriched['/api/orders']['inputs']['qty'] ?? null);
        $this->assertSame('text', $enriched['/api/orders']['inputs']['note'] ?? null);
        $this->assertContains('email', $enriched['/api/orders']['inputs_nested']['customer'] ?? []);
    }

    public function testAttributesSymfonyLifecycleAndServiceProvider(): void
    {
        $exemptMeta = RouteAttributeResolver::resolveController(TestExemptController::class . '::ping');
        $this->assertTrue($exemptMeta['exempt']);

        $searchMeta = RouteAttributeResolver::resolveController([new TestAttributedController(), 'search']);
        $this->assertFalse($searchMeta['exempt']);
        $this->assertSame(5, $searchMeta['rate_limit']['max_requests'] ?? null);
        $this->assertSame(['rate_limit', 'header_validation'], $searchMeta['only']);

        $docMeta = RouteAttributeResolver::resolveController(TestAttributedController::class . '::docblockAction');
        $this->assertTrue($docMeta['exempt']);
        $this->assertSame(3, $docMeta['rate_limit']['max_requests'] ?? null);

        // Test SymfonySubscriber full request -> response cycle with logging middleware
        $logDir = $this->tmpDir . '/sym_logs';
        putenv('AIWAF_STORAGE_BACKEND=memory');
        putenv('AIWAF_LOGGING_MIDDLEWARE_ENABLED=true');
        putenv('AIWAF_LOGGING_MIDDLEWARE_DIR=' . $logDir);
        putenv('AIWAF_LOGGING_MIDDLEWARE_FORMAT=combined');

        $subscriber = new AiwafSubscriber();
        $events = AiwafSubscriber::getSubscribedEvents();
        $this->assertArrayHasKey('kernel.request', $events);
        $this->assertArrayHasKey('kernel.response', $events);

        $kernel = $this->createMock(HttpKernelInterface::class);
        $req = SymfonyRequest::create('/health-controller', 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.88']);
        // Even with suspicious User-Agent, TestExemptController::ping skips blocking!
        $req->headers->set('User-Agent', '');
        $req->attributes->set('_controller', TestExemptController::class . '::ping');

        $subscriber->onKernelRequest(new RequestEvent($kernel, $req, HttpKernelInterface::MAIN_REQUEST));
        $resp = new SymfonyResponse('pong', 200);
        $subscriber->onKernelResponse(new ResponseEvent($kernel, $req, HttpKernelInterface::MAIN_REQUEST, $resp));

        $this->assertFileExists($logDir . '/aiwaf_access.log');
        $logContents = (string) file_get_contents($logDir . '/aiwaf_access.log');
        $this->assertStringContainsString('/health-controller', $logContents);
        $this->assertStringContainsString('200', $logContents);

        // Test ServiceProvider & Bundle Console commands
        $provider = new AiwafServiceProvider(null);
        $this->assertCount(4, $provider->getArtisanCommandClasses());

        $bundle = new AiwafBundle();
        $console = new Application();
        $bundle->registerCommands($console);
        $this->assertTrue($console->has('aiwaf:audit'));
        $this->assertTrue($console->has('aiwaf:diagnose'));

        $diagTester = new CommandTester($console->find('aiwaf:diagnose'));
        $exitCode = $diagTester->execute(['--json' => true]);
        $this->assertSame(0, $exitCode);
        $diagJson = json_decode($diagTester->getDisplay(), true);
        $this->assertTrue($diagJson['valid'] ?? false);
    }

    public function testPurePhpMmdbReader(): void
    {
        $this->assertSame('US', GeoIP::lookupCountry('8.8.8.8'));
        $this->assertSame('AU', GeoIP::lookupCountry('1.1.1.1'));
        $this->assertSame('US', GeoIP::lookupCountry('2001:4860:4860::8888'));
        $this->assertNull(GeoIP::lookupCountry('127.0.0.1'));
        $this->assertNull(GeoIP::lookupCountry('8.8.8.8', $this->tmpDir . '/missing.mmdb'));
    }

    public function testWebSocketServerAdaptersRatchetAndSwoole(): void
    {
        $guard = new WebSocketGuard('block', 128, 'balanced', ['https://app.example.com'], 1);

        // 1. Ratchet wrapper
        $events = [];
        $inner = new class($events) {
            private array $events;
            public function __construct(array &$events) { $this->events = &$events; }
            public function onOpen($c): void { $this->events[] = 'open:' . $c->resourceId; }
            public function onMessage($c, $m): void { $this->events[] = 'msg:' . $m; }
            public function onClose($c): void { $this->events[] = 'close:' . $c->resourceId; }
        };
        $ratchet = new RatchetComponentWrapper($inner, $guard);

        $conn = new class {
            public int $resourceId = 42;
            public string $remoteAddress = '198.51.100.55';
            public int $closedCode = 0;
            public object $httpRequest;
            public function __construct() {
                $this->httpRequest = new class {
                    public function getUri(): object { return new class { public function getPath(): string { return '/ws'; } }; }
                    public function getHeaderLine(string $h): string { return strtolower($h) === 'origin' ? 'https://app.example.com' : ''; }
                };
            }
            public function close(int $code = 1000): void { $this->closedCode = $code; }
        };

        $ratchet->onOpen($conn);
        $this->assertSame(0, $conn->closedCode);
        $ratchet->onMessage($conn, 'hello world');
        $ratchet->onMessage($conn, "SELECT * FROM users UNION SELECT password FROM admin");
        $this->assertSame(1008, $conn->closedCode, 'Malicious WebSocket SQL payload should close Ratchet connection');
        $this->assertSame(['open:42', 'msg:hello world'], $events);

        // 2. Swoole adapter
        $swoole = new SwooleWebSocketAdapter(new WebSocketGuard('block', 64, 'balanced', ['https://app.example.com'], 2));
        $server = new class {
            public array $handlers = [];
            public array $disconnected = [];
            public function on(string $event, callable $cb): void { $this->handlers[$event] = $cb; }
            public function disconnect(int $fd, int $code, string $reason): void { $this->disconnected[] = [$fd, $code, $reason]; }
        };

        $allowedMessages = [];
        $swoole->bindServer($server, static function ($srv, $frame) use (&$allowedMessages): void {
            $allowedMessages[] = $frame->data;
        });

        $badReq = (object) [
            'fd' => 7,
            'server' => ['remote_addr' => '198.51.100.90', 'request_uri' => '/ws'],
            'header' => ['origin' => 'https://evil.example'],
        ];
        ($server->handlers['open'])($server, $badReq);
        $this->assertCount(1, $server->disconnected);
        $this->assertSame(1008, $server->disconnected[0][1]);

        $goodReq = (object) [
            'fd' => 8,
            'server' => ['remote_addr' => '198.51.100.91', 'request_uri' => '/ws'],
            'header' => ['origin' => 'https://app.example.com'],
        ];
        ($server->handlers['open'])($server, $goodReq);
        ($server->handlers['message'])($server, (object) ['fd' => 8, 'data' => 'ping']);
        ($server->handlers['message'])($server, (object) ['fd' => 8, 'data' => str_repeat('A', 200)]);
        ($server->handlers['close'])($server, 8);

        $this->assertSame(['ping'], $allowedMessages);
        $this->assertCount(2, $server->disconnected);

        // 3. Generic adapter smoke check
        $generic = new GenericWebSocketAdapter(new WebSocketGuard('block'));
        $this->assertTrue($generic->open('g1', '198.51.100.92')['allowed']);
        $this->assertTrue($generic->message('g1', 'status')['allowed']);
        $generic->close('g1');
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
}
