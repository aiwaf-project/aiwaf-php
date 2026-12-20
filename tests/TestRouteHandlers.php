<?php

declare(strict_types=1);

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\PathManifest;
use AIWAF\Core\RouteRisks;
use AIWAF\Frameworks\Laravel\Console\AiwafInitCommand;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * One path served by several handlers (GET and POST actions, or the same path on two domains)
 * keeps one input schema per handler, and each request is checked against its own handler's.
 */
class TestRouteHandlers extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aiwaf_handlers_' . bin2hex(random_bytes(4));
        mkdir($this->dir . '/routes', 0777, true);
        mkdir($this->dir . '/app/Http/Controllers', 0777, true);
        touch($this->dir . '/artisan');
        file_put_contents($this->dir . '/app/Http/Controllers/OrderController.php', "<?php\nnamespace App\\Http\\Controllers;\n"
            . "use Illuminate\\Http\\Request;\nclass OrderController {\n"
            . "    public function index(Request \$request) { return \$request->query('filter'); }\n"
            . "    public function store(Request \$request) { return \$request->input('item'); }\n}\n");
        file_put_contents($this->dir . '/app/Http/Controllers/WholesaleController.php', "<?php\nnamespace App\\Http\\Controllers;\n"
            . "use Illuminate\\Http\\Request;\nclass WholesaleController {\n"
            . "    public function store(Request \$request) { return \$request->input('pallets'); }\n}\n");
        file_put_contents($this->dir . '/app/Http/Controllers/RetailController.php', "<?php\nnamespace App\\Http\\Controllers;\n"
            . "use Illuminate\\Http\\Request;\nclass RetailController {\n"
            . "    public function store(Request \$request) { return \$request->input('basket'); }\n}\n");
    }

    protected function tearDown(): void
    {
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->dir);
    }

    private function routes(string $code): void
    {
        file_put_contents($this->dir . '/routes/web.php', "<?php\nuse Illuminate\\Support\\Facades\\Route;\n"
            . "use App\\Http\\Controllers\\OrderController;\nuse App\\Http\\Controllers\\WholesaleController;\n"
            . "use App\\Http\\Controllers\\RetailController;\n" . $code);
    }

    /** The manifest `vendor/bin/aiwaf init` writes, built the same way. */
    private function manifest(): array
    {
        $routes = InputSchema::discoverRoutes($this->dir, 'laravel');
        $report = InjectionAnalysis::analyzePath($this->dir, false);
        $manifest = PathManifest::buildManifest('laravel', InputSchema::enrichRoutesWithAst($routes, $report));
        PathManifest::applyAuditReport($manifest, $report, []);
        return $manifest;
    }

    private function strict(array $manifest): RouteRisks
    {
        $manifest['strict_inputs'] = ['allow' => [], 'exempt' => []];
        return new RouteRisks($manifest);
    }

    /** @return string|null the review action, or null when the request passes */
    private function review(RouteRisks $risks, string $method, string $query, string $body = ''): ?string
    {
        $result = $risks->reviewFoundMethod($method, '/orders', $query, $body, 65536, null);
        return $result['action'] ?? null;
    }

    public function testGetAndPostKeepTheirOwnSchemaWhicheverIsRegisteredFirst(): void
    {
        foreach ([
            "Route::get('/orders', [OrderController::class, 'index']);\nRoute::post('/orders', [OrderController::class, 'store']);\n",
            "Route::post('/orders', [OrderController::class, 'store']);\nRoute::get('/orders', [OrderController::class, 'index']);\n",
        ] as $code) {
            $this->routes($code);
            $manifest = $this->manifest();
            $entry = $manifest['routes']['/orders'];
            $this->assertArrayNotHasKey('inputs', $entry, 'the route itself holds no single schema');
            $byView = [];
            foreach ($entry['handlers'] as $handler) {
                $byView[$handler['view']] = [$handler['methods'], array_keys($handler['inputs'] ?? [])];
            }
            ksort($byView);
            $this->assertSame([
                'App\\Http\\Controllers\\OrderController::index' => [['GET'], ['filter']],
                'App\\Http\\Controllers\\OrderController::store' => [['POST'], ['item']],
            ], $byView);

            $risks = $this->strict($manifest);
            $this->assertTrue($risks->hasInputs);
            $this->assertNull($this->review($risks, 'GET', 'filter=open'));
            $this->assertNull($this->review($risks, 'HEAD', 'filter=open'));
            $this->assertSame('unexpected', $this->review($risks, 'HEAD', 'item=7'));

            // The AST step alone already gives each handler its own action's schema.
            $enriched = InputSchema::enrichRoutesWithAst(InputSchema::discoverRoutes($this->dir, 'laravel'), InjectionAnalysis::analyzePath($this->dir, false));
            $views = [];
            foreach ($enriched['/orders']['handlers'] as $handler) {
                $views[$handler['view']] = array_keys($handler['inputs'] ?? []);
            }
            ksort($views);
            $this->assertSame(['App\\Http\\Controllers\\OrderController::index' => ['filter'], 'App\\Http\\Controllers\\OrderController::store' => ['item']], $views);
            $this->assertNull($this->review($risks, 'POST', '', 'item=7'));
            $this->assertSame('unexpected', $this->review($risks, 'GET', 'item=7'));
            $this->assertSame('unexpected', $this->review($risks, 'POST', '', 'filter=open'));
            $this->assertNull($this->review($risks, 'DELETE', 'anything=1'));
        }
    }

    public function testSubdomainsKeepTheirOwnSchemaAndAnUnresolvedHostIsAmbiguous(): void
    {
        $this->routes("Route::domain('wholesale.example.com')->post('/orders', [WholesaleController::class, 'store']);\n"
            . "Route::group(['domain' => '{shop}.retail.example.com'], function () {\n"
            . "    Route::post('/orders', [RetailController::class, 'store']);\n});\n");
        $manifest = $this->manifest();
        $hosts = array_column($manifest['routes']['/orders']['handlers'], 'host');
        sort($hosts);
        $this->assertSame(['wholesale.example.com', '{shop}.retail.example.com'], $hosts);

        $risks = $this->strict($manifest);
        $risks->setRequestContext('wholesale.example.com:443');
        $this->assertNull($this->review($risks, 'POST', '', 'pallets=3'));
        $this->assertSame('unexpected', $this->review($risks, 'POST', '', 'basket=3'));
        // {shop} is one label, as in Laravel: a deeper host isn't that domain.
        $risks->setRequestContext('a.b.retail.example.com');
        $this->assertNull($this->review($risks, 'POST', '', 'pallets=3'));
        $risks->setRequestContext('north.retail.example.com');
        $this->assertNull($this->review($risks, 'POST', '', 'basket=3'));
        $this->assertSame('unexpected', $this->review($risks, 'POST', '', 'pallets=3'));
        // A host neither domain serves: no handler, so no schema to apply.
        $risks->setRequestContext('elsewhere.example.org');
        $this->assertNull($this->review($risks, 'POST', '', 'pallets=3'));

        // The route the framework matched wins over the Host header.
        $risks->setRequestContext('localhost', ['domain' => 'wholesale.example.com', 'view' => 'App\\Http\\Controllers\\WholesaleController::store']);
        $this->assertNull($this->review($risks, 'POST', '', 'pallets=3'));
        $this->assertSame('unexpected', $this->review($risks, 'POST', '', 'basket=3'));
    }

    public function testHandlersThatBothMatchAreAmbiguousNotTheFirstOneWins(): void
    {
        $manifest = ['routes' => ['/orders' => [
            'methods' => ['POST'],
            'handlers' => [
                ['host' => '', 'methods' => ['POST'], 'view' => 'A::store', 'inputs' => ['a' => 'text'], 'inputs_complete' => true],
                ['host' => '{any}.example.com', 'methods' => ['POST'], 'view' => 'B::store', 'inputs' => ['b' => 'text'], 'inputs_complete' => true],
            ],
        ]]];
        $risks = $this->strict($manifest);
        $risks->setRequestContext('shop.example.com');
        $this->assertSame('ambiguous', $this->review($risks, 'POST', '', 'a=1'));
        $this->assertSame('ambiguous', $this->review($risks, 'POST', '', 'b=1'));
        // A path-sourced finding is reviewed against the handler too.
        $this->assertSame('ambiguous', $risks->reviewFoundMethod('POST', '/orders', '', '', 65536, 'sql_comment', 'path')['action'] ?? null);
        $risks->setRequestContext('other.org');
        $this->assertSame('unexpected', $this->review($risks, 'POST', '', 'b=1'));
        $this->assertNull($this->review($risks, 'POST', '', 'a=1'));
        // A matched route the manifest doesn't know: nothing applies, rather than a guess.
        $risks->setRequestContext('shop.example.com', ['domain' => null, 'view' => 'C::store']);
        $this->assertNull($this->review($risks, 'POST', '', 'zzz=1'));
    }

    public function testPathParametersAreCheckedAgainstTheHandlerForTheMethod(): void
    {
        $risks = new RouteRisks(['routes' => ['/orders/{id}' => [
            'methods' => ['GET', 'POST'],
            'handlers' => [
                ['host' => '', 'methods' => ['GET'], 'view' => 'A::show', 'inputs' => ['id' => 'int']],
                ['host' => '', 'methods' => ['POST'], 'view' => 'A::update', 'inputs' => ['id' => 'uuid']],
            ],
        ]]]);
        $result = $risks->reviewFoundMethod('GET', '/orders/abc', '', '', 65536, 'sql_comment', 'path');
        $this->assertSame('mismatch', $result['action'] ?? null);
    }

    public function testPlainScanKeepsEachHandler(): void
    {
        // An unparseable file goes through the plain scan, which also keeps one handler per action.
        $this->routes("Route::get('/orders', [OrderController::class, 'index']);\n"
            . "Route::post('/orders', [OrderController::class, 'store']);\nthis is not php (\n");
        $entry = InputSchema::discoverRoutes($this->dir, 'laravel')['/orders'];
        $this->assertSame(['App\\Http\\Controllers\\OrderController::index', 'App\\Http\\Controllers\\OrderController::store'], array_column($entry['handlers'], 'view'));
    }

    public function testALaterRouteForTheSameHostAndMethodReplacesTheEarlierOne(): void
    {
        $handlers = PathManifest::addHandler([], '', ['GET', 'POST', 'HEAD'], 'A::both');
        $handlers = PathManifest::addHandler($handlers, '', ['POST'], 'B::store');
        $handlers = PathManifest::addHandler($handlers, 'Shop.Example.com', ['POST'], 'C::store');
        $handlers = PathManifest::addHandler($handlers, '', ['GET'], 'A::both');
        $this->assertSame([
            ['host' => '', 'methods' => ['GET'], 'view' => 'A::both'],
            ['host' => '', 'methods' => ['POST'], 'view' => 'B::store'],
            ['host' => 'shop.example.com', 'methods' => ['POST'], 'view' => 'C::store'],
        ], $handlers);
        $this->assertSame([], PathManifest::addHandler([], '', ['HEAD'], 'X::y'));
        $this->assertSame([['host' => '', 'methods' => ['GET'], 'view' => 'B::get']],
            PathManifest::addHandler([['host' => '', 'methods' => ['GET'], 'view' => 'A::get']], '', ['GET'], 'B::get'));
    }

    public function testRecordedInputsGoToTheHandlerServingTheirMethod(): void
    {
        $this->routes("Route::get('/orders', [OrderController::class, 'index']);\nRoute::post('/orders', [OrderController::class, 'store']);\n");
        $routes = InputSchema::discoverRoutes($this->dir, 'laravel');
        $manifest = PathManifest::buildManifest('laravel', $routes);
        PathManifest::applyAuditReport($manifest, ['findings' => [], 'inputs' => []], ['recorded' => ['/orders' => [
            'inputs' => ['page' => 'int', 'qty' => 'int'],
            'inputs_by_method' => ['GET' => ['page'], 'POST' => ['qty']],
            'inputs_complete' => true,
        ]]]);
        $handlers = [];
        foreach ($manifest['routes']['/orders']['handlers'] as $handler) {
            $handlers[$handler['view']] = [$handler['inputs'], $handler['inputs_by_method']];
        }
        $this->assertSame([['page' => 'int'], ['GET' => ['page']]], $handlers['App\\Http\\Controllers\\OrderController::index']);
        $this->assertSame([['qty' => 'int'], ['POST' => ['qty']]], $handlers['App\\Http\\Controllers\\OrderController::store']);
        $this->assertArrayNotHasKey('inputs', $manifest['routes']['/orders']);
    }

    public function testAuditFindingsLinkToEveryHandlersPath(): void
    {
        $this->routes("Route::get('/orders', [OrderController::class, 'index']);\nRoute::post('/orders', [OrderController::class, 'store']);\n");
        $manifest = PathManifest::buildManifest('laravel', InputSchema::discoverRoutes($this->dir, 'laravel'));
        $stats = PathManifest::applyAuditReport($manifest, ['findings' => [
            ['function' => 'App\\Http\\Controllers\\OrderController::store', 'file' => 'x.php', 'sink' => 'sql', 'source' => "\$_POST['item']", 'confidence' => 'high'],
        ], 'inputs' => []]);
        $this->assertSame(1, $stats['linked']);
        $this->assertSame('item', $manifest['routes']['/orders']['injection_risks'][0]['input']);
    }

    public function testArtisanInitKeepsHandlersPerDomainAndMethod(): void
    {
        $app = new class extends \Illuminate\Container\Container {
            public function runningUnitTests() { return true; }
            public function runningInConsole() { return true; }
        };
        $router = new \Illuminate\Routing\Router(new \Illuminate\Events\Dispatcher($app), $app);
        $app->instance('router', $router);
        $router->get('orders', 'App\\Http\\Controllers\\OrderController@index');
        $router->post('orders', 'App\\Http\\Controllers\\OrderController@store');
        $router->domain('wholesale.example.com')->post('orders', 'App\\Http\\Controllers\\WholesaleController@store');

        $command = new AiwafInitCommand();
        $command->setLaravel($app);
        $out = $this->dir . '/paths.json';
        $this->assertSame(0, $command->run(
            new \Symfony\Component\Console\Input\ArrayInput(['path' => $this->dir, '--output' => $out]),
            new \Symfony\Component\Console\Output\BufferedOutput()
        ));
        $handlers = PathManifest::loadRoutes($out)['/orders']['handlers'];
        $summary = array_map(static fn (array $h): string => $h['host'] . ' ' . implode(',', $h['methods']) . ' ' . $h['view']
            . ' ' . implode(',', array_keys($h['inputs'] ?? [])), $handlers);
        sort($summary);
        $this->assertSame([
            ' GET App\\Http\\Controllers\\OrderController::index filter',
            ' POST App\\Http\\Controllers\\OrderController::store item',
            'wholesale.example.com POST App\\Http\\Controllers\\WholesaleController::store pallets',
        ], $summary);
    }

    public function testLaravelMiddlewareChecksTheRouteLaravelMatched(): void
    {
        $this->routes("Route::domain('wholesale.example.com')->post('/orders', [WholesaleController::class, 'store']);\n"
            . "Route::domain('retail.example.com')->post('/orders', [RetailController::class, 'store']);\n");
        PathManifest::writeManifest($this->manifest(), $this->dir . '/paths.json');

        $script = $this->dir . '/child.php';
        file_put_contents($script, "<?php\nrequire " . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ";\n"
            . "\$field = \$argv[1];\n"
            . "\$_SERVER = array_merge(\$_SERVER, ['REMOTE_ADDR' => '198.51.100.63', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_ACCEPT' => 'text/html',\n"
            . "  'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/orders', 'HTTP_HOST' => 'localhost', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded']);\n"
            . "\$_POST = [\$field => '3'];\n"
            . "\$app = new Illuminate\\Container\\Container();\n"
            . "\$router = new Illuminate\\Routing\\Router(new Illuminate\\Events\\Dispatcher(\$app), \$app);\n"
            . "\$router->domain('wholesale.example.com')->post('orders', 'App\\\\Http\\\\Controllers\\\\WholesaleController@store');\n"
            . "\$router->domain('retail.example.com')->post('orders', 'App\\\\Http\\\\Controllers\\\\RetailController@store');\n"
            . "\$request = Illuminate\\Http\\Request::create('http://wholesale.example.com/orders', 'POST', \$_POST, [], [], ['REMOTE_ADDR' => '198.51.100.63', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_ACCEPT' => 'text/html']);\n"
            . "\$route = \$router->getRoutes()->match(\$request);\n"
            . "\$request->setRouteResolver(static fn () => \$route);\n"
            . "\$response = (new AIWAF\\Frameworks\\Laravel\\AiwafMiddleware())->handle(\$request, static fn () => new Illuminate\\Http\\Response('ok'));\n"
            . "echo \$response->getStatusCode() === 200 ? 'passed' : \$response->getContent();\n");
        $run = function (string $field) use ($script): string {
            exec('AIWAF_STORAGE_BACKEND=memory AIWAF_DISABLE_AI=1 AIWAF_RATE_LIMITING_ENABLED=false AIWAF_LOGGING_MIDDLEWARE_ENABLED=false '
                . 'AIWAF_HEADER_VALIDATION_ENABLED=false AIWAF_ROUTE_SCHEMA_MODE=enforce AIWAF_STRICT_INPUTS=true '
                . 'AIWAF_PATH_MANIFEST=' . escapeshellarg($this->dir . '/paths.json') . ' '
                . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' ' . escapeshellarg($field) . ' 2>&1', $out);
            return implode("\n", $out);
        };

        // The Host header (localhost) matches neither domain; the matched route decides.
        $this->assertStringContainsString('passed', $run('pallets'));
        $blocked = $run('basket');
        $this->assertStringNotContainsString('passed', $blocked);
        $this->assertStringContainsString('schema_unexpected_input', $blocked);
    }

    public function testComputedAndTrailingDomainsAreNotTreatedAsAnyHost(): void
    {
        $this->routes("Route::domain(config('app.wholesale'))->post('/orders', [WholesaleController::class, 'store']);\n"
            . "Route::post('/orders', [RetailController::class, 'store'])->domain('Retail.Example.com');\n");
        $manifest = $this->manifest();
        $hosts = array_column($manifest['routes']['/orders']['handlers'], 'host', 'view');
        $this->assertSame(['App\\Http\\Controllers\\WholesaleController::store' => '?', 'App\\Http\\Controllers\\RetailController::store' => 'retail.example.com'], $hosts);
        $warnings = InputSchema::discoveryWarnings();
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('computed', $warnings[0]);

        $risks = $this->strict($manifest);
        // Without a matched route the unresolved handler matches no Host, so it doesn't make retail ambiguous.
        $risks->setRequestContext('retail.example.com');
        $this->assertSame('unexpected', $this->review($risks, 'POST', '', 'pallets=3'));
        $risks->setRequestContext('wholesale.example.com');
        $this->assertNull($this->review($risks, 'POST', '', 'pallets=3'));
        // The matched route's action picks it even though the manifest can't name its domain.
        $risks->setRequestContext('localhost', ['domain' => 'wholesale.example.com', 'view' => 'App\\Http\\Controllers\\WholesaleController::store']);
        $this->assertNull($this->review($risks, 'POST', '', 'pallets=3'));
        $this->assertSame('unexpected', $this->review($risks, 'POST', '', 'basket=3'));
    }

    public function testHandlersWithTheSameSchemaAreNotAmbiguous(): void
    {
        $risks = $this->strict(['routes' => ['/hook' => ['methods' => ['POST'], 'handlers' => [
            ['host' => 'a.example.com', 'methods' => ['POST'], 'view' => 'A::hook', 'inputs' => ['id' => 'int'], 'inputs_complete' => true],
            ['host' => '{x}.example.com', 'methods' => ['POST'], 'view' => 'B::hook', 'inputs' => ['id' => 'int'], 'inputs_complete' => true],
            ['host' => 'c.example.com', 'methods' => ['GET'], 'view' => 'C::hook'],
        ]]]]);
        $risks->setRequestContext('a.example.com');
        $result = $risks->reviewFoundMethod('POST', '/hook', '', 'other=1', 65536, null);
        $this->assertSame('unexpected', $result['action'] ?? null);
    }

    public function testRoutesWithoutMethodsServeAllMethods(): void
    {
        $handlers = PathManifest::addHandler([], '', [], 'ListController::all');
        $handlers = PathManifest::addHandler($handlers, '', ['POST'], 'CreateController::store');
        $this->assertSame([
            ['host' => '', 'methods' => ['DELETE', 'GET', 'PATCH', 'PUT'], 'view' => 'ListController::all'],
            ['host' => '', 'methods' => ['POST'], 'view' => 'CreateController::store'],
        ], $handlers);
    }

    public function testForwardedHostCountsOnlyFromATrustedProxy(): void
    {
        $server = ['REMOTE_ADDR' => '10.0.0.5', 'HTTP_HOST' => 'backend', 'HTTP_X_FORWARDED_HOST' => 'evil.example, wholesale.example.com'];
        $this->assertSame('wholesale.example.com', \AIWAF\Core\TrustedProxy::requestHost($server, '10.0.0.0/8'));
        $this->assertSame('backend', \AIWAF\Core\TrustedProxy::requestHost(['REMOTE_ADDR' => '203.0.113.9'] + $server, '10.0.0.0/8'));
        $this->assertSame('backend', \AIWAF\Core\TrustedProxy::requestHost($server, ''));
        $this->assertSame('srv', \AIWAF\Core\TrustedProxy::requestHost(['SERVER_NAME' => 'srv'], '10.0.0.0/8'));
    }

    public function testDeprecatedInspectUsesTheHandlerForTheMethod(): void
    {
        $routes = ['/orders' => ['methods' => ['GET', 'POST'], 'handlers' => [
            ['host' => '', 'methods' => ['GET'], 'view' => 'A::index', 'inputs' => ['filter' => 'text'], 'inputs_complete' => true],
            ['host' => '', 'methods' => ['POST'], 'view' => 'A::store', 'inputs' => ['item' => 'int'], 'inputs_complete' => true],
        ]]];
        $this->assertSame('schema_unexpected_input', \AIWAF\Core\RouteSchemaPolicy::inspect($routes, '/orders', 'POST', [], ['evil' => 1], null, true)['rule'] ?? null);
        $this->assertNull(\AIWAF\Core\RouteSchemaPolicy::inspect($routes, '/orders', 'POST', [], ['item' => '5'], null, true));
        $this->assertNull(\AIWAF\Core\RouteSchemaPolicy::inspect($routes, '/orders', 'GET', ['filter' => 'x'], [], null, true));
        $this->assertNull(\AIWAF\Core\RouteSchemaPolicy::inspect($routes, '/orders', 'PUT', [], ['evil' => 1], null, true));
    }

    public function testWithRoutingUsingTellsYouToRunArtisan(): void
    {
        mkdir($this->dir . '/bootstrap');
        file_put_contents($this->dir . '/bootstrap/app.php', "<?php\nreturn Application::configure(basePath: dirname(__DIR__))\n"
            . "    ->withRouting(using: function () { Route::middleware('web')->group(base_path('routes/web.php')); })->create();\n");
        $this->routes("Route::get('/orders', [OrderController::class, 'index']);\n");

        $this->assertSame([], InputSchema::discoverRoutes($this->dir, 'laravel'));
        $warnings = InputSchema::discoveryWarnings();
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('withRouting(using: ...)', $warnings[0]);
        $this->assertStringContainsString('php artisan aiwaf:init', $warnings[0]);

        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/bin/aiwaf') . ' init --no-audit --source='
            . escapeshellarg($this->dir) . ' --output=' . escapeshellarg($this->dir . '/out.json') . ' 2>&1', $out, $code);
        $this->assertSame(1, $code);
        $this->assertStringContainsString('Run `php artisan aiwaf:init` instead', implode("\n", $out));
        $this->assertFileDoesNotExist($this->dir . '/out.json');

        // With using:, Laravel ignores web: and api:, so the files they name aren't read either.
        file_put_contents($this->dir . '/bootstrap/app.php', "<?php\nreturn Application::configure(basePath: dirname(__DIR__))\n"
            . "    ->withRouting(web: __DIR__.'/../routes/web.php', using: function () {})->create();\n");
        $this->assertSame([], InputSchema::discoverRoutes($this->dir, 'laravel'));

        // A later run without the problem starts with no warnings.
        InputSchema::discoverRoutes($this->dir . '/routes', 'laravel');
        $this->assertSame([], InputSchema::discoveryWarnings());
    }
}
