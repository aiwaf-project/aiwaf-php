<?php

declare(strict_types=1);

use AIWAF\Core\PathManifest;
use AIWAF\Frameworks\Laravel\Console\AiwafInitCommand;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * `aiwaf:init` is the one command for route policies: it validates what it builds before
 * writing it, and `--check` rebuilds it in memory and compares it with the deployed file, so a
 * controller that starts reading a new field fails CI even though its route didn't change.
 */
class TestLaravelInitCheck extends TestCase
{
    private const CONTROLLER = <<<'PHP'
<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;
class OrderController {
    public function show(Request $request, int $order) { return $request->query('expand'); }
    public function store(Request $request) { return $request->input('qty'); }
}
PHP;

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aiwaf_check_' . bin2hex(random_bytes(4));
        mkdir($this->dir . '/app/Http/Controllers', 0777, true);
        $this->controller(self::CONTROLLER);
    }

    protected function tearDown(): void
    {
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($this->dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->dir);
    }

    private function controller(string $code): void
    {
        file_put_contents($this->dir . '/app/Http/Controllers/OrderController.php', $code);
    }

    /** @param (callable(\Illuminate\Routing\Router): void)|null $extra */
    private function app(?callable $extra = null, bool $routes = true): \Illuminate\Container\Container
    {
        $app = new class extends \Illuminate\Container\Container {
            public function runningUnitTests() { return true; }
            public function runningInConsole() { return true; }
        };
        $router = new \Illuminate\Routing\Router(new \Illuminate\Events\Dispatcher($app), $app);
        $app->instance('router', $router);
        if ($routes) {
            $router->get('/orders/{order}', 'App\\Http\\Controllers\\OrderController@show');
            $router->post('/orders', 'App\\Http\\Controllers\\OrderController@store');
        }
        if ($extra !== null) {
            $extra($router);
        }
        return $app;
    }

    /** @return array{0: int, 1: string} */
    private function init(array $options = [], ?\Illuminate\Container\Container $app = null): array
    {
        $command = new AiwafInitCommand();
        $command->setLaravel($app ?? $this->app());
        $output = new BufferedOutput();
        $options = array_key_exists('--output', $options) ? $options : ['--output' => $this->dir . '/paths.json'] + $options;
        $options = array_filter($options, static fn ($v): bool => $v !== null);
        $code = $command->run(new ArrayInput(['path' => $this->dir] + $options), $output);
        return [$code, $output->fetch()];
    }

    public function testCheckPassesOnTheFileInitWroteAndIgnoresFormatting(): void
    {
        $app = $this->app(static function (\Illuminate\Routing\Router $router): void {
            $router->match(['PUT', 'PATCH'], '/notes', 'App\\Http\\Controllers\\OrderController@store');
        });
        $this->assertSame(0, $this->init([], $app)[0]);
        [$code, $out] = $this->init(['--check' => true], $app);
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('matches what init generates now, input schemas included.', $out);
        $this->assertStringNotContainsString('Not verified', $out);

        // Another build time, other hashes, other key order and formatting: the same policy.
        $manifest = json_decode((string) file_get_contents($this->dir . '/paths.json'), true);
        $manifest['generated_at'] = '2001-01-01T00:00:00Z';
        $manifest['policy_hash'] = 'x';
        $manifest['routes'] = array_reverse($manifest['routes'], true);
        $this->assertSame(['PATCH', 'PUT'], $manifest['routes']['/notes']['methods']);
        $manifest['routes']['/notes']['methods'] = ['PUT', 'PATCH'];
        $manifest['routes'] = array_map(static fn (array $entry): array => array_reverse($entry, true), $manifest['routes']);
        $manifest = array_reverse($manifest, true);
        file_put_contents($this->dir . '/paths.json', json_encode($manifest));
        [$code, $out] = $this->init(['--check' => true], $app);
        $this->assertSame(0, $code, $out);
    }

    public function testANewFieldOnAnUnchangedRouteFailsTheCheckAndWritesNothing(): void
    {
        $this->init();
        $deployed = (string) file_get_contents($this->dir . '/paths.json');
        // Same URL and method; the action now reads coupon too.
        $this->controller(str_replace("return \$request->input('qty');", "return [\$request->input('qty'), \$request->input('coupon')];", self::CONTROLLER));

        [$code, $out] = $this->init(['--check' => true]);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('is out of date (1 changed):', $out);
        $this->assertStringContainsString('changed: /orders (inputs +coupon)', $out);
        $this->assertStringContainsString('Run php artisan aiwaf:init and deploy the new policy.', $out);
        $this->assertSame($deployed, file_get_contents($this->dir . '/paths.json'));

        // Routes added and removed are reported too.
        $app = $this->app(static function (\Illuminate\Routing\Router $router): void {
            $router->get('/refunds', 'App\\Http\\Controllers\\OrderController@show');
        });
        [$code, $out] = $this->init(['--check' => true], $app);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('(1 changed, 1 missing)', $out);
        $this->assertStringContainsString('missing: /refunds', $out);

        $this->init();
        $this->assertSame(0, $this->init(['--check' => true])[0]);
    }

    public function testAMissingOrInvalidFileFailsTheCheck(): void
    {
        [$code, $out] = $this->init(['--check' => true]);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('No route policy at ' . $this->dir . '/paths.json. Run php artisan aiwaf:init and deploy it.', $out);
        $this->assertFileDoesNotExist($this->dir . '/paths.json');

        file_put_contents($this->dir . '/paths.json', "<<<<<<< HEAD\n");
        [$code, $out] = $this->init(['--check' => true]);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('is not valid: not valid JSON', $out);

        file_put_contents($this->dir . '/paths.json', '{"routes": {"/orders": {"methods": "POST"}}}');
        [$code, $out] = $this->init(['--check' => true]);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString("is not valid: route /orders has methods that aren't a list of names", $out);
    }

    public function testIncompleteInferenceIsReportedNotCalledVerified(): void
    {
        $this->controller(str_replace("return \$request->input('qty');", "return \$request->all();", self::CONTROLLER));
        $app = $this->app(static function (\Illuminate\Routing\Router $router): void {
            $router->get('/', static fn () => 'home');
        });
        [$code, $out] = $this->init([], $app);
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('Not verified: init could not fully infer the inputs of 2 route actions, so their schemas may leave out fields they read:', $out);

        [$code, $out] = $this->init(['--check' => true], $app);
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('matches what init generates now.', $out);
        $this->assertStringNotContainsString('input schemas included', $out);
        $this->assertStringContainsString('so changes to the fields they read may not show here:', $out);
        $this->assertStringContainsString('/orders (OrderController::store): reads container_whole $request->all()', $out);
        $this->assertStringContainsString("/ (closure): closures aren't analyzed", $out);
    }

    public function testWithoutTheAuditOnlyRoutesAndLimitsAreCompared(): void
    {
        $this->init();
        $this->controller(str_replace("return \$request->input('qty');", "return \$request->input('coupon');", self::CONTROLLER));
        [$code, $out] = $this->init(['--check' => true, '--no-audit' => true]);
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('matches the routes and generated limits.', $out);
        $this->assertStringContainsString('Inputs were not inferred (--no-audit), so input schemas were not checked.', $out);
        $app = $this->app(static function (\Illuminate\Routing\Router $router): void {
            $router->delete('/orders/{order}', 'App\\Http\\Controllers\\OrderController@show');
        });
        [$code, $out] = $this->init(['--check' => true, '--no-audit' => true], $app);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('changed: /orders/{order} (', $out);
    }

    public function testAnInvalidPolicyLeavesTheExistingFileAlone(): void
    {
        $this->init();
        $deployed = (string) file_get_contents($this->dir . '/paths.json');
        // Nothing to build from: no routes in the router or in route files.
        [$code, $out] = $this->init([], $this->app(null, false));
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('The generated policy is not valid, so ' . $this->dir . '/paths.json was left as it is:', $out);
        $this->assertStringContainsString('no routes were found', $out);
        $this->assertSame($deployed, file_get_contents($this->dir . '/paths.json'));
        [$code, $out] = $this->init(['--check' => true], $this->app(null, false));
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('The policy init generates now is not valid', $out);
    }

    public function testValidationAndComparisonRules(): void
    {
        $ok = ['routes' => ['/a' => ['methods' => ['GET'], 'inputs' => ['n' => 'int']]]];
        $this->assertSame([], PathManifest::validateManifest($ok));
        $this->assertSame(['no routes were found'], PathManifest::validateManifest(['routes' => []]));
        $this->assertSame(["route /a has inputs that aren't name => type"],
            PathManifest::validateManifest(['routes' => ['/a' => ['handlers' => [['inputs' => ['n' => ['int']]], ['inputs' => []]]]]]));
        $this->assertSame(['route /a is not an object'], PathManifest::validateManifest(['routes' => ['/a' => 'GET']]));
        $this->assertStringStartsWith("it can't be written as JSON", PathManifest::validateManifest(['routes' => ['/a' => ['view' => "\xB1"]]])[0]);
        $big = ['routes' => ['/a' => ['methods' => ['GET'], 'note' => str_repeat('x', PathManifest::MAX_MANIFEST_BYTES)]]];
        $this->assertStringContainsString('over the ' . PathManifest::MAX_MANIFEST_BYTES . ' AIWAF loads', PathManifest::validateManifest($big)[0]);

        // Types, removals and handlers are named.
        $handlers = static fn (string $type): array => ['/o/' => ['handlers' => [
            ['host' => '', 'methods' => ['GET'], 'view' => 'App\\A::show', 'inputs' => ['n' => $type, 'x' => 'text']],
            ['host' => '', 'methods' => ['POST'], 'view' => 'App\\A::store'],
        ]]];
        $this->assertSame([['kind' => 'changed', 'path' => '/o/', 'detail' => 'GET A::show: inputs n "int" -> "text", -x']],
            PathManifest::comparePolicies(['routes' => $handlers('int')], ['routes' => array_map(static function (array $e): array {
                unset($e['handlers'][0]['inputs']['x']);
                return $e;
            }, $handlers('text'))]));
        $this->assertSame([['kind' => 'changed', 'path' => '(manifest)', 'detail' => 'framework changed'], ['kind' => 'removed', 'path' => '/b', 'detail' => '']],
            PathManifest::comparePolicies(['framework' => 'symfony', 'routes' => ['/b' => []]], ['framework' => 'laravel', 'routes' => []]));
        $this->assertSame('inputs_complete removed; protections added', PathManifest::comparePolicies(
            ['routes' => ['/a' => ['inputs_complete' => true]]], ['routes' => ['/a' => ['protections' => []]]]
        )[0]['detail']);
        // An empty schema (accepts nothing) is not the same as no schema.
        $this->assertSame('inputs added', PathManifest::comparePolicies(['routes' => ['/a' => []]], ['routes' => ['/a' => ['inputs' => []]]])[0]['detail']);
    }
    public function testActionsTheAuditNeverReadAreNotVerified(): void
    {
        // A package's controller lives in vendor/, which the audit skips.
        $app = $this->app(static function (\Illuminate\Routing\Router $router): void {
            $router->post('/login', 'Laravel\\Fortify\\Http\\Controllers\\AuthenticatedSessionController@store');
        });
        $this->init([], $app);
        [$code, $out] = $this->init(['--check' => true], $app);
        $this->assertSame(0, $code, $out);
        $this->assertStringNotContainsString('input schemas included', $out);
        $this->assertStringContainsString("/login (AuthenticatedSessionController::store): its code wasn't among the analyzed files (vendor/ is skipped)", $out);
        $this->assertStringNotContainsString('/orders (', $out);
    }

    public function testOtherInputSourcesAreNamedAsTheLikelyCause(): void
    {
        $declared = $this->dir . '/declared.json';
        file_put_contents($declared, '{"routes": {"/orders": {"inputs": {"gift": "text"}}}}');
        $previous = getenv('AIWAF_DECLARED_INPUTS_PATH');
        putenv('AIWAF_DECLARED_INPUTS_PATH=' . $declared);
        try {
            $this->init();
            $manifest = json_decode((string) file_get_contents($this->dir . '/paths.json'), true);
            $this->assertSame(['declared'], array_keys($manifest['input_sources']));
            $this->assertSame(0, $this->init(['--check' => true])[0]);
        } finally {
            putenv($previous === false ? 'AIWAF_DECLARED_INPUTS_PATH' : 'AIWAF_DECLARED_INPUTS_PATH=' . $previous);
        }
        // CI without the variable: the policy differs, and the output says why it may.
        [$code, $out] = $this->init(['--check' => true]);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('changed: /orders (inputs -gift)', $out);
        $this->assertStringContainsString('The deployed policy was built with other input sources (declared) than this run (none).', $out);
        $this->assertStringContainsString('AIWAF_DECLARED_INPUTS_PATH', $out);
        // Without the audit, schemas and the sources behind them aren't compared.
        $this->assertSame(0, $this->init(['--check' => true, '--no-audit' => true])[0]);
        // Without sources nothing is recorded, as in manifests written before it was.
        $this->init();
        $this->assertArrayNotHasKey('input_sources', json_decode((string) file_get_contents($this->dir . '/paths.json'), true));
        [$code, $out] = $this->init(['--check' => true]);
        $this->assertSame(0, $code, $out);
        $this->assertStringNotContainsString('input sources', $out);
    }

    public function testTheFirstInitOfAnAppWithNoRoutesWritesAnEmptyPolicy(): void
    {
        [$code, $out] = $this->init([], $this->app(null, false));
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('No routes were found.', $out);
        $this->assertSame([], json_decode((string) file_get_contents($this->dir . '/paths.json'), true)['routes']);
    }

    public function testListsKeepTheirOrderUnlessItCarriesNoMeaning(): void
    {
        // Inputs named 0 and 1 read like a list after JSON; swapping their types is a change.
        $this->assertSame('inputs 0 "int" -> "text", 1 "text" -> "int"', PathManifest::comparePolicies(
            ['routes' => ['/a' => ['inputs' => ['0' => 'int', '1' => 'text']]]],
            ['routes' => ['/a' => ['inputs' => ['0' => 'text', '1' => 'int']]]]
        )[0]['detail'] ?? null);
        $this->assertSame([], PathManifest::comparePolicies(
            ['routes' => ['/a' => ['methods' => ['GET', 'POST'], 'injection_risks' => [['sink' => 'sql', 'input' => 'a'], ['sink' => 'path', 'input' => 'b']]]]],
            ['routes' => ['/a' => ['methods' => ['POST', 'GET'], 'injection_risks' => [['input' => 'b', 'sink' => 'path'], ['sink' => 'sql', 'input' => 'a']]]]]
        ));
    }

    public function testRisksHandlersAndProtectionsOfTheWrongShapeAreInvalid(): void
    {
        $this->assertSame(["route /a has injection_risks that aren't objects with a sink"],
            PathManifest::validateManifest(['routes' => ['/a' => ['injection_risks' => ['sql']]]]));
        $this->assertSame(["route /a has injection_risks that aren't objects with a sink"],
            PathManifest::validateManifest(['routes' => ['/a' => ['injection_risks' => [['input' => 'q']]]]]));
        $this->assertSame(["route /a has handlers that aren't objects"],
            PathManifest::validateManifest(['routes' => ['/a' => ['handlers' => ['GET']]]]));
        $this->assertSame(["route /a has protections that aren't an object"],
            PathManifest::validateManifest(['routes' => ['/a' => ['protections' => 'on']]]));
        $this->assertSame([], PathManifest::validateManifest(['routes' => ['/a' => ['injection_risks' => [['sink' => 'sql', 'input' => 'q']]]]]));
    }
    public function testWithoutOutputItUsesTheManifestTheRuntimeLoads(): void
    {
        $runtime = $this->dir . '/runtime/policy.json';
        $previous = getenv('AIWAF_PATH_MANIFEST');
        putenv('AIWAF_PATH_MANIFEST=' . $runtime);
        try {
            [$code, $out] = $this->init(['--output' => null]);
            $this->assertSame(0, $code, $out);
            $this->assertStringContainsString('to ' . $runtime, $out);
            $this->assertFileExists($runtime);
            $this->assertFileDoesNotExist($this->dir . '/paths.json');
            [$code, $out] = $this->init(['--check' => true, '--output' => null]);
            $this->assertSame(0, $code, $out);
            $this->assertStringContainsString('The route policy at ' . $runtime . ' matches', $out);

            // The file the runtime loads is the one checked: a current copy elsewhere doesn't pass it.
            copy($runtime, $this->dir . '/paths.json');
            $this->controller(str_replace("return \$request->input('qty');", "return \$request->input('coupon');", self::CONTROLLER));
            $this->init(['--output' => $this->dir . '/paths.json']);
            $this->assertSame(0, $this->init(['--check' => true])[0]);
            [$code, $out] = $this->init(['--check' => true, '--output' => null]);
            $this->assertSame(1, $code, $out);
            $this->assertStringContainsString('The route policy at ' . $runtime . ' is out of date', $out);
        } finally {
            putenv($previous === false ? 'AIWAF_PATH_MANIFEST' : 'AIWAF_PATH_MANIFEST=' . $previous);
        }
    }

    public function testAnUnwritablePathIsAnErrorNotACrash(): void
    {
        file_put_contents($this->dir . '/file.txt', 'x');
        [$code, $out] = $this->init(['--output' => $this->dir . '/file.txt/paths.json']);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('Unable to create manifest directory: ' . $this->dir . '/file.txt', $out);
        $this->assertStringContainsString('Pass --output to write the policy somewhere else.', $out);
    }

    public function testAnEmptyOutputIsAnError(): void
    {
        foreach ([[], ['--check' => true]] as $options) {
            [$code, $out] = $this->init(['--output' => ''] + $options);
            $this->assertSame(1, $code, $out);
            $this->assertStringContainsString('--output is empty.', $out);
        }
        $this->assertFileDoesNotExist($this->dir . '/paths.json');
    }

    public function testARelativePathIsWhereTheRuntimeLooks(): void
    {
        // Run from another folder: a new relative file goes in the project root, where the
        // runtime finds it, and --check reads that same file.
        $name = '.aiwaf_test_' . bin2hex(random_bytes(4)) . '.json';
        $inRoot = \AIWAF\Core\Paths::projectRoot() . '/' . $name;
        $cwd = (string) getcwd();
        chdir($this->dir);
        try {
            [$code, $out] = $this->init(['--output' => $name]);
            $this->assertSame(0, $code, $out);
            $this->assertStringContainsString('to ' . $inRoot, $out);
            $this->assertFileExists($inRoot);
            $this->assertFileDoesNotExist($this->dir . '/' . $name);
            $this->assertSame(PathManifest::resolvePath($name), $inRoot);
            [$code, $out] = $this->init(['--check' => true, '--output' => $name]);
            $this->assertSame(0, $code, $out);
            $this->assertStringContainsString('The route policy at ' . $inRoot . ' matches', $out);
        } finally {
            chdir($cwd);
            @unlink($inRoot);
        }
    }

    public function testTheLaravelConfigCarriesTheManifestPath(): void
    {
        // Read through config(), so config:cache (which stops Laravel loading .env) keeps it.
        $this->assertStringContainsString("'manifest_path' => env('AIWAF_PATH_MANIFEST'),",
            (string) file_get_contents(__DIR__ . '/../src/Frameworks/Laravel/config/aiwaf.php'));
    }

    public function testRelativePathsAreRelativeToTheAppBasePath(): void
    {
        // Artisan and PHP-FPM run in different folders; a stray copy under public/ must not be
        // the file init writes or checks.
        $base = $this->dir;
        $app = $this->app();
        $withBase = new class ($app, $base) extends \Illuminate\Container\Container {
            private string $base;
            public function __construct(\Illuminate\Container\Container $from, string $base)
            {
                $this->base = $base;
                $this->instance('router', $from->make('router'));
            }
            public function basePath($path = '') { return $this->base . ($path !== '' ? '/' . $path : ''); }
            public function runningUnitTests() { return true; }
            public function runningInConsole() { return true; }
        };
        mkdir($this->dir . '/public');
        file_put_contents($this->dir . '/public/policy.json', '{"routes": {"/stale": {}}}');
        $cwd = (string) getcwd();
        chdir($this->dir . '/public');
        try {
            [$code, $out] = $this->init(['--output' => 'policy.json'], $withBase);
            $this->assertSame(0, $code, $out);
            $this->assertStringContainsString('to ' . $base . '/policy.json', $out);
            $this->assertSame('{"routes": {"/stale": {}}}', file_get_contents($this->dir . '/public/policy.json'));
            [$code, $out] = $this->init(['--check' => true, '--output' => 'policy.json'], $withBase);
            $this->assertSame(0, $code, $out);
            $this->assertStringContainsString('The route policy at ' . $base . '/policy.json matches', $out);
        } finally {
            chdir($cwd);
        }

        $config = new \AIWAF\Core\RuntimeConfig(['input_sources' => ['openapi_path' => 'specs/api.json', 'declared_path' => '/abs/declared.json']], null, false);
        \AIWAF\Config::anchorPaths($config, '/srv/app/');
        $this->assertSame('/srv/app/' . PathManifest::DEFAULT_MANIFEST_PATH, $config->get('manifest_path'));
        $this->assertSame('/srv/app/specs/api.json', $config->get('input_sources.openapi_path'));
        $this->assertSame('/abs/declared.json', $config->get('input_sources.declared_path'));
        $this->assertNull($config->get('input_sources.recorded_path'));
    }

    public function testAConfiguredSourceThatDoesNotLoadStopsInit(): void
    {
        $this->assertSame(0, $this->init()[0]);
        $before = (string) file_get_contents($this->dir . '/paths.json');
        $previous = getenv('AIWAF_OPENAPI_PATH');
        putenv('AIWAF_OPENAPI_PATH=' . $this->dir . '/missing-openapi.json');
        try {
            $this->controller(str_replace("return \$request->input('qty');", "return \$request->input('coupon');", self::CONTROLLER));
            [$code, $out] = $this->init();
            $this->assertSame(1, $code, $out);
            $this->assertStringContainsString("An input source is set but can't be loaded, so " . $this->dir . '/paths.json was left as it is:', $out);
            $this->assertStringContainsString('AIWAF_OPENAPI_PATH is ' . $this->dir . '/missing-openapi.json, but there is no file there', $out);
            $this->assertSame($before, file_get_contents($this->dir . '/paths.json'));
            [$code, $out] = $this->init(['--check' => true]);
            $this->assertSame(1, $code, $out);
            $this->assertStringContainsString('so there is no policy to compare', $out);
            // Without the audit, sources aren't used, so they can't block it.
            $this->assertSame(0, $this->init(['--no-audit' => true])[0]);

            putenv('AIWAF_OPENAPI_PATH=' . $this->dir . '/paths.json');
            $this->init();
            [$code, $out] = $this->init();
            $this->assertSame(1, $code, $out);
            $this->assertStringContainsString('it is not an OpenAPI JSON document (with a "paths" object)', $out);
        } finally {
            putenv($previous === false ? 'AIWAF_OPENAPI_PATH' : 'AIWAF_OPENAPI_PATH=' . $previous);
        }
    }

    public function testADeclaredRouteAfterAValidOneIsStillChecked(): void
    {
        $this->assertSame(0, $this->init()[0]);
        $before = (string) file_get_contents($this->dir . '/paths.json');
        $previous = getenv('AIWAF_DECLARED_INPUTS_PATH');
        putenv('AIWAF_DECLARED_INPUTS_PATH=' . $this->dir . '/declared.json');
        $orders = '"/orders": {"inputs": {"qty": "int"}, "inputs_by_method": {"GET": ["qty"]}}';
        // Each file is wrong somewhere, and both init and --check stop on it with the existing
        // policy left byte for byte as it was.
        $broken = [
            // A valid route first must not carry the file past a broken one, directly or under "routes".
            '{' . $orders . ', "/checkout": "typo"}' => 'route "/checkout" is a string, not an object of its inputs',
            '{"routes": {' . $orders . ', "/checkout": "typo"}}' => 'route "/checkout" is a string, not an object of its inputs',
            '{' . $orders . ', "checkout": {"inputs": {}}}' => '"checkout" is not a route path (it must start with "/")',
            // Fields AIWAF doesn't read would declare nothing.
            '{"/orders": {"qty": "int"}}' => 'route "/orders" has "qty", which isn\'t a field AIWAF reads',
            '{"/orders": {}}' => 'route "/orders" declares nothing',
            '{"/orders": {"inputs": {"qty": 1}}}' => 'has input "qty" with a number as its kind',
            '{"/orders": {"inputs_by_method": {"GET": "qty"}}}' => 'has "inputs_by_method" for GET as a string, not a list of field names',
            '{"/orders": {"inputs": {"qty": "int"}, "inputs_complete": "yes"}}' => 'has "inputs_complete" as a string, not true or false',
            // Objects and lists stay apart, and valid JSON of another kind isn't "not valid JSON".
            '{"/orders": []}' => 'route "/orders" is an empty list, not an object of its inputs',
            '[]' => 'it is an empty list, not an object mapping route paths to their inputs',
            '123' => 'it is a number, not an object mapping route paths to their inputs',
            '{"routes": []}' => 'its "routes" is an empty list, not an object',
            '{"0": {"inputs": {}}}' => '"0" is not a route path',
            // A path the app doesn't have (a typo) would be skipped when merging.
            '{' . $orders . ', "/chekout": {"inputs": {"coupon": "text"}}}' => "Declared inputs name routes the app doesn't have",
        ];
        try {
            foreach ($broken as $json => $message) {
                $json = (string) $json;
                file_put_contents($this->dir . '/declared.json', $json);
                foreach ([[], ['--check' => true]] as $options) {
                    [$code, $out] = $this->init($options);
                    $this->assertSame(1, $code, $json . "\n" . $out);
                    $this->assertStringContainsString($message, $out, $json);
                    $this->assertSame($before, file_get_contents($this->dir . '/paths.json'), $json);
                }
            }
            $this->assertStringContainsString('/chekout', $out);

            // An intentionally empty map, either way, is fine.
            foreach (['{}', '{"routes": {}}'] as $json) {
                file_put_contents($this->dir . '/declared.json', $json);
                $this->assertSame([[], []], array_slice(\AIWAF\Core\InputSources::load(), 1), $json);
                $this->assertSame(0, $this->init()[0], $json);
            }

            // A map of valid routes loads, directly or under "routes", with paths as the manifest
            // writes them, and its inputs reach the policy.
            foreach (['{' . str_replace('"/orders"', '"/Orders"', $orders) . '}', '{"routes": {' . $orders . '}}'] as $json) {
                file_put_contents($this->dir . '/declared.json', $json);
                [$sources, $errors] = \AIWAF\Core\InputSources::load();
                $this->assertSame([], $errors, $json);
                $this->assertSame(['qty' => 'int'], $sources['declared']['/orders']['inputs'], $json);
                [$code, $out] = $this->init();
                $this->assertSame(0, $code, $out);
                $this->assertStringContainsString('"qty"', (string) file_get_contents($this->dir . '/paths.json'));
                $this->assertSame(0, $this->init(['--check' => true])[0], $json);
            }
        } finally {
            putenv($previous === false ? 'AIWAF_DECLARED_INPUTS_PATH' : 'AIWAF_DECLARED_INPUTS_PATH=' . $previous);
        }
    }

    public function testSourceErrorsOnlyForConfiguredSources(): void
    {
        $vars = ['AIWAF_OPENAPI_PATH', 'AIWAF_RECORDED_INPUTS_PATH', 'AIWAF_DECLARED_INPUTS_PATH', 'AIWAF_RECORD_INPUTS', 'AIWAF_RESOURCE_DIR'];
        $previous = [];
        foreach ($vars as $var) {
            $previous[$var] = getenv($var);
            putenv($var);
        }
        try {
            // The recorder's default file not existing yet is normal.
            putenv('AIWAF_RESOURCE_DIR=' . $this->dir . '/runtime');
            $this->assertSame([[], [], []], \AIWAF\Core\InputSources::load());

            file_put_contents($this->dir . '/declared.json', '{not json');
            file_put_contents($this->dir . '/recorded.jsonl', "{\"path\": \"/a\", \"query\": {\"x\": \"1\"}}\n");
            file_put_contents($this->dir . '/openapi.json', '{"paths": {"/b": {"get": {"parameters": [{"name": "q", "in": "query"}]}}}}');
            [$sources, $errors] = \AIWAF\Core\InputSources::load([
                'openapi' => $this->dir . '/openapi.json',
                'recorded' => $this->dir . '/recorded.jsonl',
                'declared' => $this->dir . '/declared.json',
            ]);
            $this->assertSame(['AIWAF_DECLARED_INPUTS_PATH is ' . $this->dir . '/declared.json, but it is not valid JSON'], $errors);
            $this->assertSame(['openapi', 'recorded'], array_keys($sources));

            // The recorded file is where the recorder writes, so it may not exist yet: a warning.
            putenv('AIWAF_RECORDED_INPUTS_PATH=' . $this->dir . '/nope.jsonl');
            $this->assertSame([[], [], ['AIWAF_RECORDED_INPUTS_PATH is ' . $this->dir . '/nope.jsonl, but nothing has been recorded there yet, so no recorded inputs were used']],
                \AIWAF\Core\InputSources::load());
            $this->assertSame([], \AIWAF\Core\InputSources::sourcesFromEnvironment());

            // A cut-off line is skipped with a warning; a file with no JSON line at all is an error.
            file_put_contents($this->dir . '/nope.jsonl', "{\"path\": \"/a\", \"query\": {\"x\": \"1\"}}\n{\"path\": \"/b\", \"qu\n");
            [$sources, $errors, $warnings] = \AIWAF\Core\InputSources::load();
            $this->assertSame([], $errors);
            $this->assertSame(['AIWAF_RECORDED_INPUTS_PATH is ' . $this->dir . "/nope.jsonl, but 1 of its 2 entries aren't recorded inputs and were skipped"], $warnings);
            $this->assertSame(['/a'], array_keys($sources['recorded']));
            file_put_contents($this->dir . '/nope.jsonl', "not json\n");
            $this->assertSame(['AIWAF_RECORDED_INPUTS_PATH is ' . $this->dir . '/nope.jsonl, but it has no recorded inputs (JSON or JSON lines with a "path" or "route")'], \AIWAF\Core\InputSources::load()[1]);

            putenv('AIWAF_RECORDED_INPUTS_PATH');
            // Valid JSON of another kind isn't taken as an empty source: an OpenAPI document given
            // as recorded or declared inputs, or "routes" that isn't a map.
            file_put_contents($this->dir . '/other.json', '{"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}');
            $this->assertCount(1, \AIWAF\Core\InputSources::load(['recorded' => $this->dir . '/other.json'])[1]);
            $this->assertCount(1, \AIWAF\Core\InputSources::load(['declared' => $this->dir . '/other.json'])[1]);
            file_put_contents($this->dir . '/other.json', '{"routes": "x"}');
            $this->assertCount(1, \AIWAF\Core\InputSources::load(['declared' => $this->dir . '/other.json'])[1]);
            file_put_contents($this->dir . '/other.json', '{"routes": {"/a": {"inputs": {"q": "text"}}}}');
            $this->assertSame([], \AIWAF\Core\InputSources::load(['declared' => $this->dir . '/other.json'])[1]);
            file_put_contents($this->dir . '/other.json', '{}');
            $this->assertSame([], \AIWAF\Core\InputSources::load(['declared' => $this->dir . '/other.json'])[1]);

            putenv('AIWAF_RECORDED_INPUTS_PATH');
            // Messages name where the path was set.
            $this->assertSame(['aiwaf.input_sources.openapi_path is /nowhere/api.json, but there is no file there'],
                \AIWAF\Core\InputSources::load(['openapi' => '/nowhere/api.json'], ['openapi' => 'aiwaf.input_sources.openapi_path'])[1]);

            // Relative paths are relative to the project root, wherever the command runs, and the
            // recorder writes where init reads.
            $name = '.aiwaf_test_' . bin2hex(random_bytes(4)) . '.json';
            $inRoot = \AIWAF\Core\Paths::projectRoot() . '/' . $name;
            file_put_contents($inRoot, '{"paths": {}}');
            $cwd = (string) getcwd();
            chdir($this->dir);
            try {
                [$sources, $errors] = \AIWAF\Core\InputSources::load(['openapi' => $name]);
                $this->assertSame([], $errors);
                $this->assertSame([], $sources['openapi']);
                // When only the current folder has the file (aiwaf run against another project, or
                // installed globally), that one is read.
                $onlyHere = '.aiwaf_test_' . bin2hex(random_bytes(4)) . '.json';
                file_put_contents($this->dir . '/' . $onlyHere, '{"paths": {}}');
                $this->assertSame([], \AIWAF\Core\InputSources::load(['openapi' => $onlyHere])[1]);
                putenv('AIWAF_RECORD_INPUTS=1');
                putenv('AIWAF_RECORDED_INPUTS_PATH=storage/observed.jsonl');
                $this->assertSame(\AIWAF\Core\Paths::projectRoot() . '/storage/observed.jsonl', \AIWAF\Core\InputRecorder::destination());
                putenv('AIWAF_RECORD_INPUTS=rel/observed.jsonl');
                $this->assertSame(\AIWAF\Core\Paths::projectRoot() . '/rel/observed.jsonl', \AIWAF\Core\InputRecorder::destination());
            } finally {
                chdir($cwd);
                unlink($inRoot);
                putenv('AIWAF_RECORD_INPUTS');
                putenv('AIWAF_RECORDED_INPUTS_PATH');
            }

            // The CLI's init stops too, without writing.
            putenv('AIWAF_RECORDED_INPUTS_PATH');
            putenv('AIWAF_DECLARED_INPUTS_PATH=' . $this->dir . '/declared.json');
            mkdir($this->dir . '/routes');
            file_put_contents($this->dir . '/routes/web.php', "<?php\nRoute::get('/hello', fn() => 'hi');\n");
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg((string) realpath(__DIR__ . '/../bin/aiwaf'))
                . ' init --no-native --source ' . escapeshellarg($this->dir) . ' --output ' . escapeshellarg($this->dir . '/cli.json') . ' 2>&1', $lines, $code);
            $this->assertSame(1, $code, implode("\n", $lines));
            $this->assertStringContainsString('AIWAF_DECLARED_INPUTS_PATH is ' . $this->dir . '/declared.json, but it is not valid JSON', implode("\n", $lines));
            $this->assertFileDoesNotExist($this->dir . '/cli.json');
            // So does a declared route the app doesn't have.
            file_put_contents($this->dir . '/declared.json', '{"/nope": {"inputs": {"a": "text"}}}');
            $lines = [];
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg((string) realpath(__DIR__ . '/../bin/aiwaf'))
                . ' init --no-native --source ' . escapeshellarg($this->dir) . ' --output ' . escapeshellarg($this->dir . '/cli.json') . ' 2>&1', $lines, $code);
            $this->assertSame(1, $code, implode("\n", $lines));
            $this->assertStringContainsString("Declared inputs name routes the app doesn't have", implode("\n", $lines));
            $this->assertStringContainsString('/nope', implode("\n", $lines));
            $this->assertFileDoesNotExist($this->dir . '/cli.json');
        } finally {
            foreach ($previous as $var => $value) {
                putenv($value === false ? $var : $var . '=' . $value);
            }
        }
    }

    public function testInitWarnsButBuildsWhenNothingWasRecordedYet(): void
    {
        $previous = getenv('AIWAF_RECORDED_INPUTS_PATH');
        putenv('AIWAF_RECORDED_INPUTS_PATH=' . $this->dir . '/observed.jsonl');
        try {
            [$code, $out] = $this->init();
            $this->assertSame(0, $code, $out);
            $this->assertStringContainsString('nothing has been recorded there yet', $out);
            [$code, $out] = $this->init(['--check' => true]);
            $this->assertSame(0, $code, $out);
        } finally {
            putenv($previous === false ? 'AIWAF_RECORDED_INPUTS_PATH' : 'AIWAF_RECORDED_INPUTS_PATH=' . $previous);
        }
    }

    public function testAStrayCopyInTheCurrentFolderDoesNotWin(): void
    {
        // Outside Laravel, the runtime looks in the project root before its own folder (public/).
        $name = '.aiwaf_test_' . bin2hex(random_bytes(4)) . '.json';
        $inRoot = \AIWAF\Core\Paths::projectRoot() . '/' . $name;
        file_put_contents($inRoot, '{}');
        file_put_contents($this->dir . '/' . $name, '{}');
        $cwd = (string) getcwd();
        chdir($this->dir);
        try {
            $this->assertSame($inRoot, PathManifest::resolvePath($name));
            unlink($inRoot);
            $this->assertSame($name, PathManifest::resolvePath($name));
        } finally {
            chdir($cwd);
            @unlink($inRoot);
        }
    }

    public function testTheCliReadsAndWritesTheFileTheRuntimeLoads(): void
    {
        $name = '.aiwaf_test_' . bin2hex(random_bytes(4)) . '.json';
        $inRoot = \AIWAF\Core\Paths::projectRoot() . '/' . $name;
        $cwd = (string) getcwd();
        $bin = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg((string) realpath(__DIR__ . '/../bin/aiwaf'));
        mkdir($this->dir . '/routes');
        file_put_contents($this->dir . '/routes/web.php', "<?php\nRoute::get('/hello', fn() => 'hi');\n");
        chdir($this->dir);
        try {
            // locate(): the root's file, else the current folder's, else a new one in the root.
            $this->assertSame($inRoot, PathManifest::locate($name));
            file_put_contents($name, '{}');
            $this->assertSame($name, PathManifest::locate($name));
            unlink($name);

            // init, run from another folder, writes a relative --output where the runtime looks.
            exec($bin . ' init --no-native --no-audit --source ' . escapeshellarg($this->dir) . ' --output ' . escapeshellarg($name) . ' 2>&1', $lines, $code);
            $this->assertSame(0, $code, implode("\n", $lines));
            $this->assertFileExists($inRoot);
            $this->assertFileDoesNotExist($this->dir . '/' . $name);

            // audit --manifest updates that same file, not a copy in the current folder.
            file_put_contents($name, '{"routes": {}}');
            $before = (string) file_get_contents($inRoot);
            exec($bin . ' audit ' . escapeshellarg($this->dir) . ' --manifest ' . escapeshellarg($name) . ' 2>&1', $lines, $code);
            $this->assertSame('{"routes": {}}', file_get_contents($this->dir . '/' . $name), implode("\n", $lines));
            $this->assertNotSame('', $before);
        } finally {
            chdir($cwd);
            @unlink($inRoot);
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testStoragePathsAndAnyContainerWithABasePathAreAnchored(): void
    {
        // Lumen's application is a container with basePath(), not Laravel's Foundation one.
        $app = new class extends \Illuminate\Container\Container {
            public function basePath($path = '')
            {
                return '/srv/lumen' . ($path !== '' ? '/' . $path : '');
            }
        };
        \Illuminate\Container\Container::setInstance($app);
        $app->instance('config', new \Illuminate\Config\Repository(['aiwaf' => [
            'storage' => ['data_dir' => 'aiwaf_data', 'db_path' => 'state/waf.sqlite', 'file_path' => 'aiwaf_data.json'],
            'rate_limiting' => ['db_path' => ':memory:'],
        ]]));
        putenv('AIWAF_PATH_MANIFEST');
        $config = \AIWAF\Config::toRuntimeConfig();
        $this->assertSame('/srv/lumen/' . PathManifest::DEFAULT_MANIFEST_PATH, $config->get('manifest_path'));
        $this->assertSame('/srv/lumen/aiwaf_data', $config->get('storage.data_dir'));
        // An in-memory database and the "no unified file" default are not paths.
        $this->assertSame('/srv/lumen/state/waf.sqlite', $config->get('storage.db_path'));
        $this->assertSame(':memory:', $config->get('rate_limiting.db_path'));
        $this->assertSame('aiwaf_data.json', $config->get('storage.file_path'));
        $app->instance('config', new \Illuminate\Config\Repository(['aiwaf' => ['storage' => ['file_path' => 'state/waf.json']]]));
        $this->assertSame('/srv/lumen/state/waf.json', \AIWAF\Config::toRuntimeConfig()->get('storage.file_path'));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testInsideLaravelTheRuntimeAnchorsPathsToTheBasePath(): void
    {
        // A real Laravel application, booted far enough for app() and config() to answer.
        $app = new \Illuminate\Foundation\Application('/srv/app');
        $app->instance('config', new \Illuminate\Config\Repository(['aiwaf' => []]));
        putenv('AIWAF_PATH_MANIFEST=policies/routes.json');
        putenv('AIWAF_DECLARED_INPUTS_PATH');
        $config = \AIWAF\Config::toRuntimeConfig();
        $this->assertSame('/srv/app/policies/routes.json', $config->get('manifest_path'));
        putenv('AIWAF_PATH_MANIFEST=/abs/routes.json');
        $this->assertSame('/abs/routes.json', \AIWAF\Config::toRuntimeConfig()->get('manifest_path'));
        putenv('AIWAF_PATH_MANIFEST');
        $this->assertSame('/srv/app/' . PathManifest::DEFAULT_MANIFEST_PATH, \AIWAF\Config::toRuntimeConfig()->get('manifest_path'));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testWithACachedConfigTheRecorderWritesWhereInitReads(): void
    {
        // A cached config: the settings are in config('aiwaf'), and .env isn't loaded, so the
        // environment has none of them.
        foreach (['AIWAF_RECORD_INPUTS', 'AIWAF_RECORDED_INPUTS_PATH', 'AIWAF_OPENAPI_PATH', 'AIWAF_DECLARED_INPUTS_PATH', 'AIWAF_PATH_MANIFEST'] as $var) {
            putenv($var);
        }
        putenv('AIWAF_RESOURCE_DIR=' . $this->dir . '/runtime');
        $GLOBALS['aiwaf_test_config'] = [
            'input_sources' => ['record' => true, 'recorded_path' => 'storage/observed.jsonl'],
            'logging_middleware' => ['enabled' => false],
            'storage' => ['backend' => 'file', 'data_dir' => $this->dir . '/runtime'],
        ];
        $app = new \Illuminate\Foundation\Application($this->dir);
        $setConfig = static function () use ($app): void {
            $app->instance('config', new \Illuminate\Config\Repository(['aiwaf' => $GLOBALS['aiwaf_test_config']]));
        };
        $setConfig();

        $runtime = \AIWAF\Config::toRuntimeConfig();
        $expected = $this->dir . '/storage/observed.jsonl';
        $this->assertSame($expected, \AIWAF\Core\InputRecorder::fromConfig($runtime));

        // A clean request is recorded there by the runtime...
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/orders?page=2';
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $_GET = ['page' => '2'];
        \AIWAF\AIWAF::beginRequest(['runtime_config' => $runtime, 'path' => '/orders', 'method' => 'GET']);
        \AIWAF\AIWAF::recordResponse(200, 0.01, '203.0.113.9', '/orders');
        $this->assertFileExists($expected);
        $this->assertStringContainsString('"path":"/orders"', (string) file_get_contents($expected));

        // ...and init reads that file, as the recorder's own when no recorded path is set too.
        [$sources, $errors] = \AIWAF\Core\InputSources::load(['recorded' => (string) $runtime->get('input_sources.recorded_path')]);
        $this->assertSame([], $errors);
        $this->assertSame('int', $sources['recorded']['/orders']['inputs']['page'] ?? null);

        $GLOBALS['aiwaf_test_config']['input_sources'] = ['record' => 'logs/inputs.jsonl'];
        $setConfig();
        $runtime = \AIWAF\Config::toRuntimeConfig();
        $this->assertSame($this->dir . '/logs/inputs.jsonl', \AIWAF\Core\InputRecorder::fromConfig($runtime));
        $GLOBALS['aiwaf_test_config']['input_sources'] = ['record' => false];
        $setConfig();
        $runtime = \AIWAF\Config::toRuntimeConfig();
        $this->assertNull(\AIWAF\Core\InputRecorder::fromConfig($runtime));
        $this->assertSame($this->dir . '/runtime/observed_inputs.jsonl', \AIWAF\Core\InputRecorder::fromConfig($runtime, true));
    }
}
