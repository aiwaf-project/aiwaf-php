<?php

declare(strict_types=1);

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\PathManifest;
use AIWAF\Core\RouteRisks;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Over real HTTP, through Laravel's router: AIWAF applies the policy of the exact route Laravel
 * matched (its template, method, domain and action), not a template it picks from the path
 * itself. Overlapping templates told apart by parameter constraints, optional parameters and a
 * parameter that spans segments each get their own route's schema.
 */
class TestLaravelMatchedRouteHttp extends TestCase
{
    private const ROUTES = <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\OrderController;
Route::get('/orders/{id}', [OrderController::class, 'show'])->where('id', '[0-9]+');
Route::get('/orders/{slug}', [OrderController::class, 'bySlug']);
Route::put('/orders/{id}', [OrderController::class, 'update'])->where('id', '[0-9]+');
Route::get('/archive/{year?}', [OrderController::class, 'archive'])->where('year', '[0-9]{4}');
Route::get('/files/{path}', [OrderController::class, 'file'])->where('path', '.*');
PHP;

    private const CONTROLLER = <<<'PHP'
<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;
class OrderController {
    public function show(Request $request, int $id) { return $request->query('expand'); }
    public function bySlug(Request $request, string $slug) { return $request->query('lang'); }
    public function update(Request $request, int $id) { return $request->input('qty'); }
    public function archive(Request $request, ?string $year = null) { return $request->query('page'); }
    public function file(Request $request, string $path) { return $request->query('disp') . file_get_contents('/srv/files/' . $path); }
}
PHP;

    private static string $dir;
    /** @var resource|null */
    private static $server = null;
    private static int $port;
    private static string $log;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/aiwaf_matched_' . bin2hex(random_bytes(4));
        mkdir(self::$dir . '/routes', 0777, true);
        mkdir(self::$dir . '/app/Http/Controllers', 0777, true);
        touch(self::$dir . '/artisan');
        file_put_contents(self::$dir . '/routes/web.php', self::ROUTES);
        file_put_contents(self::$dir . '/app/Http/Controllers/OrderController.php', self::CONTROLLER);

        // The manifest `vendor/bin/aiwaf init` writes for this app.
        $routes = InputSchema::discoverRoutes(self::$dir, 'laravel');
        $report = InjectionAnalysis::analyzePath(self::$dir, false);
        $manifest = PathManifest::buildManifest('laravel', InputSchema::enrichRoutesWithAst($routes, $report));
        PathManifest::applyAuditReport($manifest, $report, []);
        // A tight generated limit on the numeric route only; /orders/{slug} keeps a loose one.
        $manifest['routes']['/orders/{id}']['protections']['rate_limit'] = ['requests' => 6, 'window_seconds' => 60];
        $manifest['routes']['/orders/{slug}']['protections']['rate_limit'] = ['requests' => 100, 'window_seconds' => 60];
        PathManifest::writeManifest($manifest, self::$dir . '/paths.json');

        // A port the system says is free, rather than a random one something may already use.
        $probe = stream_socket_server('tcp://127.0.0.1:0', $code, $error);
        if ($probe === false) {
            self::fail('No free port: ' . $error);
        }
        self::$port = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
        fclose($probe);
        self::$log = self::$dir . '/server.log';
        $environment = array_merge(getenv(), [
            'AIWAF_PATH_MANIFEST' => self::$dir . '/paths.json',
            'AIWAF_ROUTE_SCHEMA_MODE' => 'enforce',
            'AIWAF_STRICT_INPUTS' => 'true',
            'AIWAF_STORAGE_BACKEND' => 'memory',
            'AIWAF_DISABLE_AI' => '1',
            'AIWAF_AI_ANOMALY_ENABLED' => 'false',
            'AIWAF_RATE_LIMITING_ENABLED' => 'true',
            'AIWAF_RATE_LIMIT_BACKEND' => 'db',
            'AIWAF_RATE_LIMIT_DB_PATH' => self::$dir . '/rate.sqlite',
            'AIWAF_RATE_MAX_REQUESTS' => '1000',
            'AIWAF_RATE_FLOOD_THRESHOLD' => '5000',
            'AIWAF_LOGGING_MIDDLEWARE_ENABLED' => 'false',
            'AIWAF_HEADER_VALIDATION_ENABLED' => 'false',
            'AIWAF_IP_KEYWORD_BLOCK_ENABLED' => 'false',
            'AIWAF_HONEYPOT_ENABLED' => 'false',
            'AIWAF_UUID_TAMPER_ENABLED' => 'false',
            'AIWAF_GEO_BLOCK_ENABLED' => 'false',
            'AIWAF_SQL_INJECTION_MODE' => 'off',
        ]);
        $router = __DIR__ . '/fixtures/laravel-http/router.php';
        self::$server = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . self::$port, $router],
            [0 => ['pipe', 'r'], 1 => ['file', self::$log, 'a'], 2 => ['file', self::$log, 'a']],
            $pipes, dirname(__DIR__), $environment);
        if (!is_resource(self::$server)) {
            self::fail('Could not start the PHP HTTP server');
        }
        fclose($pipes[0]);
        for ($i = 0; $i < 100; $i++) {
            // php -S exits at once if the port was taken in the meantime: don't probe another server.
            if (!proc_get_status(self::$server)['running']) {
                self::fail('The PHP HTTP server exited: ' . file_get_contents(self::$log));
            }
            $connection = @stream_socket_client('tcp://127.0.0.1:' . self::$port, $code, $error, 0.1);
            if (is_resource($connection)) {
                fclose($connection);
                return;
            }
            usleep(20000);
        }
        self::fail('The PHP HTTP server did not start: ' . file_get_contents(self::$log));
    }

    public static function tearDownAfterClass(): void
    {
        if (is_resource(self::$server)) {
            proc_terminate(self::$server);
            proc_close(self::$server);
        }
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator(self::$dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir(self::$dir);
    }

    /** @return array{0: int, 1: string} status and body */
    private function request(string $method, string $target, string $form = ''): array
    {
        $context = stream_context_create(['http' => [
            'method' => $method,
            'ignore_errors' => true,
            'header' => "User-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\n"
                . ($form !== '' ? "Content-Type: application/x-www-form-urlencoded\r\n" : ''),
            'content' => $form,
            'timeout' => 10,
        ]]);
        $body = (string) @file_get_contents('http://127.0.0.1:' . self::$port . $target, false, $context);
        $status = isset($http_response_header[0]) && preg_match('/\s(\d{3})\s?/', $http_response_header[0], $m) === 1 ? (int) $m[1] : 0;
        return [$status, $body];
    }

    private function assertServed(string $action, string $method, string $target, string $form = ''): void
    {
        [$status, $body] = $this->request($method, $target, $form);
        $this->assertSame(200, $status, "$method $target $form: $body " . file_get_contents(self::$log));
        $this->assertStringEndsWith('OrderController@' . $action, $body, "$method $target");
    }

    private function assertBlocked(string $method, string $target, string $form = ''): void
    {
        [$status, $body] = $this->request($method, $target, $form);
        $this->assertSame(403, $status, "$method $target $form: $body");
    }

    public function testTheManifestNamesEachTemplateAsLaravelDoes(): void
    {
        $routes = PathManifest::loadManifest(self::$dir . '/paths.json')['routes'];
        foreach (['/orders/{id}', '/orders/{slug}', '/archive/{year?}', '/files/{path}'] as $template) {
            $this->assertArrayHasKey($template, $routes);
        }
    }

    public function testConstrainedTemplatesThatOverlapUseTheRouteLaravelMatched(): void
    {
        // /orders/42 fits both templates; Laravel picks {id} by its numeric constraint.
        $this->assertServed('show', 'GET', '/orders/42?expand=1');
        $this->assertBlocked('GET', '/orders/42?lang=en');
        $this->assertServed('bySlug', 'GET', '/orders/blue?lang=en');
        $this->assertBlocked('GET', '/orders/blue?expand=1');
    }

    public function testAFormMethodOverrideIsCheckedAsTheMethodLaravelRoutedBy(): void
    {
        $this->assertServed('update', 'POST', '/orders/42', '_method=PUT&qty=2');
        $this->assertBlocked('POST', '/orders/42', '_method=PUT&expand=1');
    }

    public function testTheGeneratedRateLimitOfTheMatchedRouteApplies(): void
    {
        // /orders/77 fits both templates; only {id}'s limit of 6 a minute applies to it.
        for ($i = 0; $i < 6; $i++) {
            $this->assertServed('show', 'GET', '/orders/77');
        }
        $this->assertSame(429, $this->request('GET', '/orders/77')[0]);
        for ($i = 0; $i < 8; $i++) {
            $this->assertServed('bySlug', 'GET', '/orders/green');
        }
    }

    public function testOptionalParametersMatchWithAndWithoutTheSegment(): void
    {
        $this->assertServed('archive', 'GET', '/archive?page=2');
        $this->assertBlocked('GET', '/archive?sort=1');
        $this->assertServed('archive', 'GET', '/archive/2024?page=2');
        $this->assertBlocked('GET', '/archive/2024?sort=1');
    }

    public function testAParameterSpanningSegmentsUsesItsRoute(): void
    {
        $this->assertServed('file', 'GET', '/files/docs/2024/report.txt?disp=1');
        $this->assertBlocked('GET', '/files/docs/2024/report.txt?sort=1');
        // The audit found $path reaching file_get_contents(); Laravel's value for it is checked.
        $this->assertBlocked('GET', '/files/docs/..%2f..%2f..%2fetc/passwd');
        $this->assertServed('file', 'GET', '/files/docs/..notes/a.txt');
    }

    public function testOptionalParametersWithoutAMatchedRoute(): void
    {
        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => [
            '/archive/{year?}' => ['methods' => ['GET'], 'inputs' => ['year' => 'int', 'page' => 'text'], 'inputs_complete' => true],
        ]]);
        $this->assertSame('unexpected', $risks->reviewFoundMethod('GET', '/archive', 'sort=1', '', 65536, null)['action'] ?? null);
        $this->assertNull($risks->reviewFoundMethod('GET', '/archive/2024', 'page=1', '', 65536, null));
        // The parameter is named year, not year?, so its type applies.
        $this->assertSame('mismatch', $risks->reviewFoundMethod('GET', '/archive/abcd', '', '', 65536, 'sql_comment', 'path')['action'] ?? null);
    }

    public function testATemplateTheManifestDoesNotKnowGetsNoPolicy(): void
    {
        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => [
            '/orders/{slug}' => ['methods' => ['GET'], 'inputs' => ['lang' => 'text'], 'inputs_complete' => true],
        ]]);
        // Without a matched route the path picks /orders/{slug}.
        $this->assertSame('unexpected', $risks->reviewFoundMethod('GET', '/orders/42', 'x=1', '', 65536, null)['action'] ?? null);
        // A template the manifest names differently (->parameters() renames, an older init): the one
        // manifest template of the same shape, noted for a log line.
        $risks->setRequestContext('h', ['uri' => '/orders/{id}', 'method' => 'GET']);
        $this->assertSame('unexpected', $risks->reviewFoundMethod('GET', '/orders/42', 'x=1', '', 65536, null)['action'] ?? null);
        $this->assertSame(['/orders/{id}', '/orders/{slug}'], $risks->staleTemplate);
        // With two of that shape it can't say which: no policy rather than another route's.
        $two = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => [
            '/orders/{slug}' => ['methods' => ['GET'], 'inputs' => ['lang' => 'text'], 'inputs_complete' => true],
            '/orders/{code}' => ['methods' => ['GET'], 'inputs' => ['lang' => 'text'], 'inputs_complete' => true],
        ]]);
        $two->setRequestContext('h', ['uri' => '/orders/{id}', 'method' => 'GET']);
        $this->assertNull($two->reviewFoundMethod('GET', '/orders/42', 'x=1', '', 65536, null));
        $this->assertNull($two->staleTemplate);
        // Laravel's parameters reach the renamed template by position.
        $renamed = new RouteRisks(['routes' => ['/n/{num}' => ['methods' => ['GET'], 'inputs' => ['num' => 'int']]]]);
        $renamed->setRequestContext('h', ['uri' => '/n/{n}', 'parameters' => ['n' => 'x/y']]);
        $this->assertSame('mismatch', $renamed->reviewFoundMethod('GET', '/n/x/y', '', '', 65536, 'sql_comment', 'path')['action'] ?? null);
        $risks->setRequestContext('h', ['uri' => 'orders/{slug}/', 'method' => 'GET']);
        $this->assertSame('unexpected', $risks->reviewFoundMethod('GET', '/orders/42', 'x=1', '', 65536, null)['action'] ?? null);
    }

    public function testParametersSpanningSegmentsComeFromLaravel(): void
    {
        $manifest = ['routes' => ['/files/{path}' => ['methods' => ['GET'], 'inputs' => ['path' => 'text', 'n' => 'int'],
            'injection_risks' => [['sink' => 'path', 'input' => 'path', 'confidence' => 'high']]],
            '/n/{n}' => ['methods' => ['GET'], 'inputs' => ['n' => 'int']]]];
        $risks = new RouteRisks($manifest);
        // The template's own pattern can't read a/b; Laravel's matched parameters can.
        $risks->setRequestContext('h', ['uri' => '/files/{path}', 'parameters' => ['path' => '../../etc/passwd']]);
        $events = $risks->inspect('/files/../../etc/passwd');
        $this->assertSame('path', $events[0]['sink'] ?? null);
        // A type check still applies; a relaxed SQL finding doesn't, with no path to rebuild.
        $risks = new RouteRisks($manifest);
        $risks->setRequestContext('h', ['uri' => '/n/{n}', 'parameters' => ['n' => 'x/y']]);
        $this->assertSame('mismatch', $risks->reviewFoundMethod('GET', '/n/x/y', '', '', 65536, 'sql_comment', 'path')['action'] ?? null);
        $risks->setRequestContext('h', ['uri' => '/n/{n}', 'parameters' => ['n' => '5/6']]);
        $this->assertSame('mismatch', $risks->reviewFoundMethod('GET', '/n/5/6', '', '', 65536, 'sql_comment', 'path')['action'] ?? null);
        $risks = new RouteRisks(['routes' => ['/t/{t}' => ['methods' => ['GET'], 'inputs' => ['t' => 'text']]]]);
        $risks->setRequestContext('h', ['uri' => '/t/{t}', 'parameters' => ['t' => 'a/b']]);
        $this->assertNull($risks->reviewFoundMethod('GET', '/t/a/b', '', '', 65536, 'sql_comment', 'path'));
        $risks->setRequestContext('h', ['uri' => '/t/{t}']);
        $this->assertSame('relax', $risks->reviewFoundMethod('GET', '/t/abc', '', '', 65536, 'sql_comment', 'path')['action'] ?? null);
    }

    public function testTheMatchedMethodPicksTheHandler(): void
    {
        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => ['/orders/{id}' => ['methods' => ['GET', 'PUT'], 'handlers' => [
            ['host' => '', 'methods' => ['GET'], 'view' => 'A::show', 'inputs' => ['expand' => 'text'], 'inputs_complete' => true],
            ['host' => '', 'methods' => ['PUT'], 'view' => 'A::update', 'inputs' => ['qty' => 'text'], 'inputs_complete' => true],
        ]]]]);
        $risks->setRequestContext('h', ['uri' => '/orders/{id}', 'method' => 'PUT']);
        $this->assertNull($risks->reviewFoundMethod('POST', '/orders/1', '', '_method=PUT&qty=1', 65536, null));
        $this->assertSame('unexpected', $risks->reviewFoundMethod('POST', '/orders/1', '', 'expand=1', 65536, null)['action'] ?? null);
    }
}
