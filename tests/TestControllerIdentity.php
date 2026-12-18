<?php

declare(strict_types=1);

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\PathManifest;
use AIWAF\Core\RouteRisks;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * A route's action is identified by its fully qualified class and method, so imported aliases
 * keep their schemas and two controllers with the same short name never share one. An input read
 * gives the same schema however the code that reads it is written.
 */
class TestControllerIdentity extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aiwaf_identity_' . bin2hex(random_bytes(4));
        mkdir($this->dir . '/routes', 0777, true);
        foreach (['Retail' => 'item', 'Wholesale' => 'company'] as $area => $field) {
            mkdir($this->dir . '/app/Http/Controllers/' . $area, 0777, true);
            file_put_contents($this->dir . "/app/Http/Controllers/$area/OrderController.php", "<?php\n"
                . "namespace App\\Http\\Controllers\\$area;\nuse Illuminate\\Http\\Request;\nclass OrderController {\n"
                . "    public function store(Request \$request) { return \$request->input('$field'); }\n}\n");
        }
        touch($this->dir . '/artisan');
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

    private function manifest(string $routes): array
    {
        file_put_contents($this->dir . '/routes/web.php', "<?php\nuse Illuminate\\Support\\Facades\\Route;\n" . $routes);
        $discovered = InputSchema::discoverRoutes($this->dir, 'laravel');
        $report = InjectionAnalysis::analyzePath($this->dir, false);
        $manifest = PathManifest::buildManifest('laravel', InputSchema::enrichRoutesWithAst($discovered, $report));
        PathManifest::applyAuditReport($manifest, $report, []);
        return $manifest;
    }

    /** @return array<string, array{0: ?array, 1: ?bool}> path => [inputs, complete] */
    private static function schemas(array $manifest): array
    {
        $out = [];
        foreach ($manifest['routes'] as $path => $entry) {
            $out[$path] = [$entry['inputs'] ?? null, $entry['inputs_complete'] ?? null];
        }
        ksort($out);
        return $out;
    }

    public static function routeStyles(): array
    {
        return [
            'aliases' => ["use App\\Http\\Controllers\\Retail\\OrderController as Retail;\n"
                . "use App\\Http\\Controllers\\Wholesale\\OrderController as Wholesale;\n"
                . "Route::post('/retail', [Retail::class, 'store']);\nRoute::post('/wholesale', [Wholesale::class, 'store']);\n"],
            'namespace import' => ["use App\\Http\\Controllers\\Retail;\nuse App\\Http\\Controllers\\Wholesale as W;\n"
                . "Route::post('/retail', [Retail\\OrderController::class, 'store']);\n"
                . "Route::post('/wholesale', [W\\OrderController::class, 'store']);\n"],
            'fully qualified' => ["Route::post('/retail', [\\App\\Http\\Controllers\\Retail\\OrderController::class, 'store']);\n"
                . "Route::post('/wholesale', [\\App\\Http\\Controllers\\Wholesale\\OrderController::class, 'store']);\n"],
            'action strings' => ["Route::post('/retail', 'App\\Http\\Controllers\\Retail\\OrderController@store');\n"
                . "Route::post('/wholesale', '\\App\\Http\\Controllers\\Wholesale\\OrderController@store');\n"],
            'group controller' => ["use App\\Http\\Controllers\\Retail\\OrderController as R;\n"
                . "Route::controller(R::class)->group(function () { Route::post('/retail', 'store'); });\n"
                . "Route::post('/wholesale', [App\\Http\\Controllers\\Wholesale\\OrderController::class, 'store']);\n"],
            // A file php-parser can't read goes through the plain scan, which reads `use` lines too.
            'plain scan' => ["use App\\Http\\Controllers\\Retail\\OrderController as Retail;\n"
                . "use \\App\\Http\\Controllers\\Wholesale\\OrderController;\n"
                . "Route::post('/retail', [Retail::class, 'store']);\nRoute::post('/wholesale', [OrderController::class, 'store']);\n"
                . "this is not php (\n"],
            'plain scan, group import' => ["use App\\Http\\Controllers\\{Retail\\OrderController as Retail, Wholesale\\OrderController};\n"
                . "Route::post('/retail', [Retail::class, 'store']);\nRoute::post('/wholesale', [OrderController::class, 'store']);\n"
                . "this is not php (\n"],
            'plain scan, qualified' => ["Route::post('/retail', [\\App\\Http\\Controllers\\Retail\\OrderController::class, 'store']);\n"
                . "Route::post('/wholesale', '\\App\\Http\\Controllers\\Wholesale\\OrderController@store');\nthis is not php (\n"],
        ];
    }

    /** @dataProvider routeStyles */
    public function testEachControllerKeepsItsOwnSchema(string $routes): void
    {
        $manifest = $this->manifest($routes);
        $this->assertSame([
            '/retail' => [['item' => 'text'], true],
            '/wholesale' => [['company' => 'text'], true],
        ], self::schemas($manifest));
        $this->assertSame('App\\Http\\Controllers\\Retail\\OrderController::store', $manifest['routes']['/retail']['view']);
        $this->assertSame('App\\Http\\Controllers\\Wholesale\\OrderController::store', $manifest['routes']['/wholesale']['view']);
    }

    public function testAShortNameSharedByTwoAuditedActionsGivesNoSchema(): void
    {
        // A short view (an older manifest, or a plain scan without imports) can't say which
        // OrderController::store it is: no schema rather than both, or the wrong one.
        $report = InjectionAnalysis::analyzePath($this->dir, false);
        $routes = InputSchema::enrichRoutesWithAst(['/orders' => ['methods' => ['POST'], 'view' => 'OrderController::store']], $report);
        $this->assertArrayNotHasKey('inputs', $routes['/orders']);
        unlink($this->dir . '/app/Http/Controllers/Wholesale/OrderController.php');
        $report = InjectionAnalysis::analyzePath($this->dir, false);
        $routes = InputSchema::enrichRoutesWithAst(['/orders' => ['methods' => ['POST'], 'view' => 'OrderController::store']], $report);
        $this->assertSame(['item' => 'text'], $routes['/orders']['inputs']);
        // A qualified view is matched only by its qualified name, never by a same-named class.
        $routes = InputSchema::enrichRoutesWithAst(['/orders' => ['methods' => ['POST'], 'view' => 'App\\Http\\Controllers\\Wholesale\\OrderController::store']], $report);
        $this->assertArrayNotHasKey('inputs', $routes['/orders']);
        // Findings and audit inputs link by qualified name too.
        $entry = array_values(array_filter($report['inputs'], static function (array $i): bool {
            return $i['function'] === 'OrderController::store';
        }))[0];
        $this->assertTrue(PathManifest::sameAction('\\App\\Http\\Controllers\\Retail\\OrderController::store', $entry));
        $this->assertFalse(PathManifest::sameAction('App\\Http\\Controllers\\Wholesale\\OrderController::store', $entry));
        $this->assertTrue(PathManifest::sameAction('OrderController::store', $entry));
    }

    public function testTheMatchedLaravelActionPicksBetweenSameNamedControllers(): void
    {
        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => ['/orders' => ['methods' => ['POST'], 'handlers' => [
            ['host' => '?', 'methods' => ['POST'], 'view' => 'App\\Http\\Controllers\\Retail\\OrderController::store', 'inputs' => ['item' => 'text'], 'inputs_complete' => true],
            ['host' => 'wholesale.example.com', 'methods' => ['POST'], 'view' => 'App\\Http\\Controllers\\Wholesale\\OrderController::store', 'inputs' => ['company' => 'text'], 'inputs_complete' => true],
        ]]]]);
        $review = static function (string $body) use ($risks) {
            return $risks->reviewFoundMethod('POST', '/orders', '', $body, 65536, null)['action'] ?? null;
        };
        // What the middleware sends: Laravel's action name, qualified.
        $risks->setRequestContext('shop.example.com', ['domain' => 'shop.example.com', 'view' => 'App\\Http\\Controllers\\Retail\\OrderController::store']);
        $this->assertNull($review('item=1'));
        $this->assertSame('unexpected', $review('company=1'));
        $risks->setRequestContext('x', ['domain' => 'other.example.com', 'view' => 'App\\Http\\Controllers\\Wholesale\\OrderController::store']);
        $this->assertNull($review('company=1'));
        // A short name in the manifest still matches the qualified action Laravel reports.
        $short = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => ['/orders' => ['methods' => ['POST', 'PUT'], 'handlers' => [
            ['host' => '?', 'methods' => ['POST'], 'view' => 'OrderController::store', 'inputs' => ['item' => 'text'], 'inputs_complete' => true],
            ['host' => '', 'methods' => ['PUT'], 'view' => 'OrderController::update'],
        ]]]]);
        $short->setRequestContext('x', ['domain' => 'x', 'view' => 'App\\Http\\Controllers\\Retail\\OrderController::store']);
        $this->assertSame('unexpected', $short->reviewFoundMethod('POST', '/orders', '', 'company=1', 65536, null)['action'] ?? null);
    }

    /** The audit's input schema for each method of a controller. */
    private function audit(string $methods): array
    {
        file_put_contents($this->dir . '/app/Http/Controllers/Retail/ReadController.php', "<?php\n"
            . "namespace App\\Http\\Controllers\\Retail;\nuse Illuminate\\Http\\Request;\nclass ReadController {\n" . $methods . "}\n");
        $out = [];
        foreach (InjectionAnalysis::analyzePath($this->dir, false)['inputs'] as $item) {
            if (strpos($item['qualified'], 'ReadController::') !== false) {
                $out[substr($item['qualified'], strrpos($item['qualified'], ':') + 1)] = array_intersect_key($item, array_flip(
                    ['inputs', 'inputs_complete', 'inputs_incomplete', 'inputs_types_by_location', 'inputs_nested']
                ));
            }
        }
        return $out;
    }

    public static function readStyles(): array
    {
        return [
            'response array' => [
                '$filter = $request->query("filter"); return response()->json(["filter" => $filter]);',
                'return response()->json(["filter" => $request->query("filter")]);',
                ['filter' => 'text'],
            ],
            'call argument' => [
                '$id = $request->integer("id"); $q = $request->input("q"); return Order::where("id", $id)->where("q", $q)->get();',
                'return Order::where("id", $request->integer("id"))->where("q", $request->input("q"))->get();',
                ['id' => 'int', 'q' => 'text'],
            ],
            'cast in array' => [
                '$n = (int) $request->input("n"); $p = intval($_GET["p"]); return view("x", ["n" => $n, "p" => $p]);',
                'return view("x", ["n" => (int) $request->input("n"), "p" => intval($_GET["p"])]);',
                ['n' => 'text', 'p' => 'int'],
            ],
            'nested keys' => [
                '$role = $_POST["user"]["role"]; return compact("role");',
                'return ["role" => $_POST["user"]["role"]];',
                ['user' => 'text'],
            ],
            'match and ternary' => [
                '$t = $request->query("t"); $s = $request->input("s"); return match ($t) { "a" => $s ? 1 : 2, default => 0 };',
                'return match ($request->query("t")) { "a" => $request->input("s") ? 1 : 2, default => 0 };',
                ['t' => 'text', 's' => 'text'],
            ],
            'closure' => [
                '$tag = $request->input("tag"); return collect([1])->map(fn ($i) => $tag);',
                'return collect([1])->map(fn ($i) => $request->input("tag"));',
                ['tag' => 'text'],
            ],
            'statements' => [
                '$k = $request->input("k"); switch ($k) { case 1: break; } $m = $request->query("m"); do {} while ($m); return 1;',
                'switch ($request->input("k")) { case 1: break; } do {} while ($request->query("m")); return 1;',
                ['k' => 'text', 'm' => 'text'],
            ],
            'echo' => [
                '$name = $request->query("name"); echo json_encode(["n" => $name]);',
                'echo json_encode(["n" => $request->query("name")]);',
                ['name' => 'text'],
            ],
            'superglobal' => [
                '$q = $_GET["q"]; return $q;',
                'return ["q" => $_GET["q"]];',
                ['q' => 'text'],
            ],
            'request properties' => [
                '$email = $request->email; $age = $request["age"]; return [$email, $age];',
                'return [$request->email, $request["age"]];',
                ['email' => 'text', 'age' => 'text'],
            ],
            'json key' => [
                '$items = $request->collect("items"); $k = $request->json("meta.k"); return [$items, $k];',
                'return [$request->collect("items")->sum("qty"), $request->json("meta.k")];',
                ['items' => 'text', 'meta' => 'text'],
            ],
            'key list' => [
                '$a = $request->input("a"); $b = $request->input("b"); $c = $request->has("c"); return [$a, $b, $c];',
                'return [$request->only(["a", "b"]), $request->has("c")];',
                ['a' => 'text', 'b' => 'text', 'c' => 'text'],
            ],
        ];
    }

    /** @dataProvider readStyles */
    public function testAReadGivesTheSameSchemaWhereverItIsWritten(string $assigned, string $inline, array $inputs): void
    {
        $schemas = $this->audit("    public function assigned(Request \$request) { $assigned }\n"
            . "    public function inline(Request \$request) { $inline }\n");
        // The schema itself, not only the two styles' agreement: both could be wrong alike.
        $this->assertSame($inputs, $schemas['assigned']['inputs']);
        $this->assertTrue($schemas['assigned']['inputs_complete']);
        $this->assertSame($schemas['assigned'], $schemas['inline'] ?? null);
    }

    public function testInlineReadsKeepTheirTypesAndKeys(): void
    {
        $schemas = $this->audit("    public function inline(Request \$request) { return view('x', ['n' => (int) \$request->input('n'), "
            . "'p' => intval(\$_GET['p']), 'tags' => \$request->only(['a', 'b']), 'c' => \$request->filled('c'), "
            . "'m' => (int) \$_POST['m'], 'x' => \$map[\$request->query('k')]['x']]); }\n");
        // A cast doesn't type a request read (the app converts any value); on $_GET and $_POST it does.
        $this->assertSame(['n' => 'text', 'p' => 'int', 'a' => 'text', 'b' => 'text', 'c' => 'text', 'm' => 'int', 'k' => 'text'], $schemas['inline']['inputs']);
        $this->assertSame(['p' => 'int', 'k' => 'text'], $schemas['inline']['inputs_types_by_location']['query']);
        $this->assertTrue($schemas['inline']['inputs_complete']);
    }

    public function testWritesAreNotReads(): void
    {
        $schemas = $this->audit("    public function write(Request \$request) { \$data = \$request->input('payload'); \$data['extra'] = 1; "
            . "\$_POST['forced'] = 1; \$map[\$request->query('k')] = 2; \$data['n'] .= 'x'; return \$data; }\n");
        $this->assertSame(['payload' => 'text', 'k' => 'text'], $schemas['write']['inputs']);
        $this->assertSame([], $schemas['write']['inputs_nested']);
        $this->assertTrue($schemas['write']['inputs_complete']);
    }

    public function testSinksAreFoundAtAnyDepth(): void
    {
        file_put_contents($this->dir . '/app/Http/Controllers/Retail/ReadController.php', "<?php\n"
            . "namespace App\\Http\\Controllers\\Retail;\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\DB;\nclass ReadController {\n"
            . "    public function rows(Request \$request) { return response()->json(['rows' => DB::select(\$request->input('q'))]); }\n}\n");
        $sinks = array_column(array_filter(InjectionAnalysis::analyzePath($this->dir, false)['findings'], static function (array $f): bool {
            return $f['function'] === 'ReadController::rows';
        }), 'sink');
        $this->assertSame(['sql'], $sinks);
    }

    public function testRelativeActionsFromARouteNamespaceKeepTheirSchema(): void
    {
        // RouteServiceProvider's $namespace: 'Retail\\OrderController@store' is relative to it.
        $report = InjectionAnalysis::analyzePath($this->dir, false);
        $routes = InputSchema::enrichRoutesWithAst(['/orders' => ['methods' => ['POST'], 'view' => 'Retail\\OrderController::store']], $report);
        $this->assertSame(['item' => 'text'], $routes['/orders']['inputs']);
        $routes = InputSchema::enrichRoutesWithAst(['/orders' => ['methods' => ['POST'], 'view' => 'tail\\OrderController::store']], $report);
        $this->assertArrayNotHasKey('inputs', $routes['/orders']);
        $entry = array_values(array_filter($report['inputs'], static function (array $i): bool {
            return $i['qualified'] === 'App\\Http\\Controllers\\Retail\\OrderController::store';
        }))[0];
        $this->assertTrue(PathManifest::sameAction('Retail\\OrderController::store', $entry));
        $this->assertFalse(PathManifest::sameAction('tail\\OrderController::store', $entry));

        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => ['/orders' => ['methods' => ['POST', 'PUT'], 'handlers' => [
            ['host' => '?', 'methods' => ['POST'], 'view' => 'Retail\\OrderController::store', 'inputs' => ['item' => 'text'], 'inputs_complete' => true],
            ['host' => '', 'methods' => ['PUT'], 'view' => 'Retail\\OrderController::update'],
        ]]]]);
        $risks->setRequestContext('x', ['domain' => 'x', 'view' => 'App\\Http\\Controllers\\Retail\\OrderController::store']);
        $this->assertSame('unexpected', $risks->reviewFoundMethod('POST', '/orders', '', 'company=1', 65536, null)['action'] ?? null);
        $risks->setRequestContext('x', ['domain' => 'x', 'view' => 'App\\Http\\Controllers\\OtherRetail\\OrderController::store']);
        $this->assertNull($risks->reviewFoundMethod('POST', '/orders', '', 'company=1', 65536, null));
    }

    public function testReadsTheAuditCannotNameMakeTheSchemaIncomplete(): void
    {
        $schemas = $this->audit(
            "    public function all(Request \$request) { return response()->json(['a' => \$request->input('a'), 'rest' => \$request->all()]); }\n"
            . "    public function except(Request \$request) { return Order::create(\$request->except('id')); }\n"
            . "    public function dynamic(Request \$request) { return ['v' => \$request->input(\$request->query('field'))]; }\n"
            . "    public function only(Request \$request) { return Order::create(\$request->only(\$this->fields)); }\n"
            . "    public function has(Request \$request) { return [\$request->has(\$this->flag)]; }\n"
            . "    public function prop(Request \$request) { return [\$request->{\$this->name}]; }\n"
            . "    public function dim(Request \$request) { return [\$request[\$this->name]]; }\n"
            . "    public function json(Request \$request) { return [\$request->json()->all()]; }\n"
            . "    public function nothing(Request \$request) { return response()->json(['ok' => true]); }\n"
        );
        foreach (['all' => 'container_whole', 'except' => 'container_whole', 'dynamic' => 'dynamic_key',
                  'only' => 'container_whole', 'has' => 'dynamic_key', 'prop' => 'dynamic_key', 'dim' => 'dynamic_key',
                  'json' => 'container_whole'] as $method => $code) {
            $this->assertFalse($schemas[$method]['inputs_complete'], $method);
            $this->assertSame([$code], array_column($schemas[$method]['inputs_incomplete'], 'code'), $method);
        }
        $this->assertSame(['a' => 'text'], $schemas['all']['inputs']);
        // The key expression's own read is still found.
        $this->assertSame(['field' => 'text'], $schemas['dynamic']['inputs']);
        $this->assertSame([], $schemas['nothing']['inputs'] ?? []);
    }
}
