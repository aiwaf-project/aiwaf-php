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
}
