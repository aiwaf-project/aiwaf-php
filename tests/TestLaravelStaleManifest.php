<?php

declare(strict_types=1);

use AIWAF\Core\PathManifest;
use AIWAF\Core\RouteRisks;
use AIWAF\Frameworks\Laravel\Console\AiwafDiagnoseCommand;
use AIWAF\Frameworks\Laravel\Console\AiwafInitCommand;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * aiwaf:diagnose compares the route manifest with the routes Laravel serves, so CI catches a
 * deploy that changed routes without rerunning aiwaf:init. At runtime a stale route is only
 * logged: it gets the general checks, never another action's schema, and isn't blocked for it.
 */
class TestLaravelStaleManifest extends TestCase
{
    private string $dir;
    private string|false $previousManifest;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aiwaf_stale_' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0777, true);
        $this->previousManifest = getenv('AIWAF_PATH_MANIFEST');
        putenv('AIWAF_PATH_MANIFEST=' . $this->dir . '/paths.json');
    }

    protected function tearDown(): void
    {
        putenv($this->previousManifest === false ? 'AIWAF_PATH_MANIFEST' : 'AIWAF_PATH_MANIFEST=' . $this->previousManifest);
        foreach (glob($this->dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
        @rmdir($this->dir);
    }

    /** @param (callable(\Illuminate\Routing\Router): void)|null $define null: no router bound */
    private function app(?callable $define): \Illuminate\Container\Container
    {
        $app = new class extends \Illuminate\Container\Container {
            public function runningUnitTests() { return true; }
            public function runningInConsole() { return true; }
        };
        if ($define === null) {
            return $app;
        }
        $router = new \Illuminate\Routing\Router(new \Illuminate\Events\Dispatcher($app), $app);
        $app->instance('router', $router);
        $define($router);
        return $app;
    }

    private static function deployed(\Illuminate\Routing\Router $router): void
    {
        $router->get('/orders/{order}', 'App\\Http\\Controllers\\OrderController@show');
        $router->post('/orders', 'App\\Http\\Controllers\\OrderController@store');
        $router->get('/legacy', 'App\\Http\\Controllers\\LegacyController@index');
        $router->domain('api.example.com')->get('/status', 'App\\Http\\Controllers\\StatusController@show');
        $router->get('/', static fn () => 'home');
    }

    /** @return array{0: int, 1: string} */
    private function runCommand(object $command, \Illuminate\Container\Container $app, array $input = []): array
    {
        $command->setLaravel($app);
        $output = new BufferedOutput();
        $code = $command->run(new ArrayInput($input), $output);
        return [$code, $output->fetch()];
    }

    private function init(): void
    {
        [$code] = $this->runCommand(new AiwafInitCommand(), $this->app([self::class, 'deployed']),
            ['path' => $this->dir, '--output' => $this->dir . '/paths.json', '--no-audit' => true]);
        $this->assertSame(0, $code);
    }

    public function testACurrentManifestPasses(): void
    {
        $this->init();
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']));
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString("matches Laravel's routes", $out);
        $this->assertStringContainsString('Only route registrations are compared: run php artisan aiwaf:init again when a controller reads other fields.', $out);
        $this->assertStringContainsString('Configuration valid.', $out);
    }

    public function testChangedRoutesFailWithWhatChangedAndHowToFixIt(): void
    {
        $this->init();
        $app = $this->app(static function (\Illuminate\Routing\Router $router): void {
            // {order} renamed to {id}, and PUT added with another action.
            $router->get('/orders/{id}', 'App\\Http\\Controllers\\OrderController@show');
            $router->put('/orders/{id}', 'App\\Http\\Controllers\\OrderController@update');
            // Now served by another controller.
            $router->post('/orders', 'App\\Http\\Controllers\\CheckoutController@store');
            // Moved to another domain.
            $router->domain('status.example.com')->get('/status', 'App\\Http\\Controllers\\StatusController@show');
            // Added; /legacy removed.
            $router->get('/orders/{order}/refund', 'App\\Http\\Controllers\\RefundController@create');
            $router->get('/', static fn () => 'home');
        });

        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $app);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('Route manifest out of date: ' . $this->dir . "/paths.json differs from Laravel's routes (1 missing, 3 changed, 1 removed).", $out);
        $this->assertStringContainsString('missing: /orders/{order}/refund (GET RefundController::create)', $out);
        $this->assertStringContainsString('changed: /orders/{id} (parameters renamed from /orders/{order}; PUT added)', $out);
        $this->assertStringContainsString('changed: /orders (POST now CheckoutController::store, was OrderController::store)', $out);
        $this->assertStringContainsString('changed: /status (status.example.com GET added; api.example.com GET no longer served)', $out);
        $this->assertStringContainsString('removed: /legacy (GET LegacyController::index)', $out);
        $this->assertStringContainsString('Run php artisan aiwaf:init', $out);
        $this->assertStringContainsString('Traffic is not blocked for this', $out);
        $this->assertStringContainsString('Configuration valid, but the route manifest is out of date.', $out);
        $this->assertStringNotContainsString('Configuration valid.', $out);

        [$code, $json] = $this->runCommand(new AiwafDiagnoseCommand(), $app, ['--json' => true]);
        $this->assertSame(1, $code);
        $report = json_decode($json, true)['route_manifest'];
        $this->assertSame('stale', $report['status']);
        $this->assertSame([1, 3, 1], [$report['missing_routes'], $report['changed_routes'], $report['removed_routes']]);
        $this->assertSame([false, true], [json_decode($json, true)['ok'], json_decode($json, true)['valid']]);
        $this->assertSame(['/legacy', '/orders', '/orders/{id}', '/orders/{order}/refund', '/status'],
            array_column($report['routes'], 'path'));
    }

    public function testRegeneratingTheManifestClearsTheReport(): void
    {
        $this->init();
        $changed = static function (\Illuminate\Routing\Router $router): void {
            self::deployed($router);
            $router->delete('/orders/{order}', 'App\\Http\\Controllers\\OrderController@destroy');
        };
        $this->assertSame(1, $this->runCommand(new AiwafDiagnoseCommand(), $this->app($changed))[0]);
        $this->runCommand(new AiwafInitCommand(), $this->app($changed),
            ['path' => $this->dir, '--output' => $this->dir . '/paths.json', '--no-audit' => true]);
        $this->assertSame(0, $this->runCommand(new AiwafDiagnoseCommand(), $this->app($changed))[0]);
    }

    public function testNoManifestIsAWarningUnlessRequired(): void
    {
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']));
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('No route manifest at ' . $this->dir . '/paths.json', $out);
        $this->assertStringContainsString('Run php artisan aiwaf:init to create it.', $out);
        $this->assertStringContainsString('Configuration valid.', $out);

        // --require-manifest: for CI on apps that deploy one, a missing file fails.
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']), ['--require-manifest' => true]);
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('Run php artisan aiwaf:init to create it and deploy it (--require-manifest).', $out);
        $this->assertStringContainsString('Configuration valid, but the route manifest is missing.', $out);
        [$code, $json] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']), ['--json' => true, '--require-manifest' => true]);
        $this->assertSame(1, $code);
        $payload = json_decode($json, true);
        $this->assertSame(['no_manifest', true, false], [$payload['route_manifest']['status'], $payload['route_manifest']['required'], $payload['ok']]);
        [$code, $json] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']), ['--json' => true]);
        $this->assertSame(0, $code);
        $this->assertFalse(json_decode($json, true)['route_manifest']['required']);

        $this->init();
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']), ['--require-manifest' => true]);
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('Configuration valid.', $out);
        // Nothing to compare with is still not a failure: the manifest is there.
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app(null), ['--require-manifest' => true]);
        $this->assertSame(0, $code, $out);
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app(null));
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString('Route manifest not checked: no router is bound.', $out);
    }

    public function testManifestsFromAFileScanCompareByShortActionAndRouteMethods(): void
    {
        // No handlers, short views: what vendor/bin/aiwaf init writes from the route files.
        $manifest = ['/orders/{order}' => ['methods' => ['GET'], 'view' => 'OrderController::show']];
        $live = ['/orders/{order}' => ['methods' => ['GET', 'HEAD'], 'handlers' => [
            ['host' => '', 'methods' => ['GET'], 'view' => 'App\\Http\\Controllers\\OrderController::show'],
        ]]];
        $this->assertSame([], PathManifest::compareRoutes($manifest, $live));
        $live['/orders/{order}']['handlers'][0]['view'] = 'App\\Http\\Controllers\\Admin\\OrderController::view';
        $this->assertSame([['kind' => 'changed', 'path' => '/orders/{order}', 'detail' => 'GET now OrderController::view, was OrderController::show']],
            PathManifest::compareRoutes($manifest, $live));
        // Same short name, other namespace: shown qualified so the difference is visible.
        $this->assertSame('GET now App\\Admin\\OrderController::show, was App\\Shop\\OrderController::show',
            PathManifest::compareRoutes(
                ['/o' => ['handlers' => [['host' => '', 'methods' => ['GET'], 'view' => 'App\\Shop\\OrderController::show']]]],
                ['/o' => ['handlers' => [['host' => '', 'methods' => ['GET'], 'view' => 'App\\Admin\\OrderController::show']]]]
            )[0]['detail']);
        // A suffix that isn't a whole class name is another controller.
        $this->assertSame('GET now AdminOrderController::show, was OrderController::show', PathManifest::compareRoutes(
            ['/o' => ['methods' => ['GET'], 'view' => 'OrderController::show']],
            ['/o' => ['methods' => ['GET'], 'view' => 'App\\Http\\Controllers\\AdminOrderController::show']]
        )[0]['detail']);
        // HEAD and OPTIONS come with GET; a route with no methods serves them all.
        $this->assertSame([], PathManifest::compareRoutes(['/h' => ['methods' => ['GET']]], ['/h' => ['methods' => ['GET', 'HEAD', 'OPTIONS']]]));
        $this->assertSame([], PathManifest::compareRoutes(['/any' => ['methods' => PathManifest::ALL_METHODS]], ['/any' => ['methods' => []]]));
        // A trailing slash or case doesn't make a route differ; a closure is named as one.
        $this->assertSame([], PathManifest::compareRoutes(['/Orders/' => ['methods' => ['POST']]], ['/orders' => ['methods' => ['POST']]]));
        $this->assertSame('GET now a closure, was HomeController::index', PathManifest::compareRoutes(
            ['/' => ['methods' => ['GET'], 'view' => 'HomeController::index']], ['/' => ['methods' => ['GET'], 'view' => '']]
        )[0]['detail']);
        // Two routes of the renamed shape: reported as they are, not paired by guess.
        $this->assertSame(['removed', 'removed', 'missing'], array_column(PathManifest::compareRoutes(
            ['/a/{x}' => ['methods' => ['GET']], '/a/{y}' => ['methods' => ['GET']]],
            ['/a/{z}' => ['methods' => ['GET']]]
        ), 'kind'));
    }

    public function testARouteNowServedByAnotherActionGetsNoSchemaAndIsNotBlocked(): void
    {
        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => [
            '/orders' => ['methods' => ['POST'], 'view' => 'App\\Http\\Controllers\\OrderController::store',
                'inputs' => ['qty' => 'int'], 'inputs_complete' => true],
        ]]);
        $risks->setRequestContext('h', ['uri' => '/orders', 'method' => 'POST', 'view' => 'App\\Http\\Controllers\\OrderController::store']);
        $this->assertSame('unexpected', $risks->reviewFoundMethod('POST', '/orders', '', 'coupon=x', 65536, null)['action'] ?? null);
        $this->assertNull($risks->staleAction);

        $risks->setRequestContext('h', ['uri' => '/orders', 'method' => 'POST', 'view' => 'App\\Http\\Controllers\\CheckoutController::store']);
        $this->assertNull($risks->reviewFoundMethod('POST', '/orders', '', 'coupon=x', 65536, null));
        $this->assertSame(['/orders', 'app\\http\\controllers\\ordercontroller::store', 'app\\http\\controllers\\checkoutcontroller::store'], $risks->staleAction);

        // A renamed template is noted for that request only.
        $risks->setRequestContext('h', ['uri' => '/Orders/', 'method' => 'POST']);
        $risks->reviewFoundMethod('POST', '/orders', '', '', 65536, null);
        $this->assertNull($risks->staleTemplate);
        $renamed = new RouteRisks(['routes' => ['/n/{num}' => ['methods' => ['GET'], 'inputs' => ['num' => 'int']]]]);
        $renamed->setRequestContext('h', ['uri' => '/n/{n}']);
        $renamed->reviewFoundMethod('GET', '/n/1', '', '', 65536, null);
        $this->assertSame(['/n/{n}', '/n/{num}'], $renamed->staleTemplate);
        $renamed->setRequestContext('h', ['uri' => '/n/{num}']);
        $renamed->reviewFoundMethod('GET', '/n/1', '', '', 65536, null);
        $this->assertNull($renamed->staleTemplate);

        // Without a framework's action, or for the next request, nothing is stale.
        $risks->setRequestContext('h', ['uri' => '/orders', 'method' => 'POST']);
        $this->assertSame('unexpected', $risks->reviewFoundMethod('POST', '/orders', '', 'coupon=x', 65536, null)['action'] ?? null);
        $this->assertNull($risks->staleAction);
    }
    public function testAnEmptyRouterIsNotComparedAndAnUnreadableManifestFails(): void
    {
        $this->init();
        // No routes at console time: init reads the route files then, so there's nothing to compare.
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app(static function (): void {}));
        $this->assertSame(0, $code, $out);
        $this->assertStringContainsString("Route manifest not checked: Laravel's router lists no routes.", $out);
        $this->assertStringNotContainsString('removed:', $out);

        file_put_contents($this->dir . '/paths.json', "<<<<<<< HEAD\n{}\n=======\n");
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']));
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('Route manifest at ' . $this->dir . "/paths.json can't be read", $out);
        $this->assertStringContainsString("Configuration valid, but the route manifest can't be read.", $out);
        $this->assertStringNotContainsString('No route manifest', $out);
        [$code, $json] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']), ['--json' => true]);
        $this->assertSame(1, $code);
        $payload = json_decode($json, true);
        $this->assertSame('unreadable', $payload['route_manifest']['status']);
        $this->assertSame([true, false], [$payload['telemetry']['manifest']['exists'], $payload['telemetry']['manifest']['readable']]);

        // Valid JSON with no routes: every route Laravel serves is missing from it.
        file_put_contents($this->dir . '/paths.json', '{"rules": []}');
        [$code, $out] = $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']));
        $this->assertSame(1, $code, $out);
        $this->assertStringContainsString('(5 missing)', $out);
        file_put_contents($this->dir . '/paths.json', '{"routes": 5}');
        $this->assertStringContainsString('(5 missing)', $this->runCommand(new AiwafDiagnoseCommand(), $this->app([self::class, 'deployed']))[1]);
    }

    public function testAChangedActionSkipsTheOldRisksAndAClosureCountsAsChanged(): void
    {
        $manifest = ['routes' => ['/search' => ['methods' => ['GET'], 'view' => 'App\\Http\\Controllers\\LegacySearch::run',
            'inputs' => ['q' => 'text'], 'injection_risks' => [['sink' => 'sql', 'input' => 'q', 'confidence' => 'high']]]]];
        $risks = new RouteRisks($manifest);
        $risks->setRequestContext('h', ['uri' => '/search', 'method' => 'GET', 'view' => 'App\\Http\\Controllers\\LegacySearch::run']);
        $this->assertNotSame([], $risks->inspect('/search', "q=1' OR '1'='1"));
        $this->assertNull($risks->staleAction);

        $risks->setRequestContext('h', ['uri' => '/search', 'method' => 'GET', 'view' => 'App\\Http\\Controllers\\SearchController::index']);
        $this->assertSame([], $risks->inspect('/search', "q=1' OR '1'='1"));
        $this->assertSame('app\\http\\controllers\\searchcontroller::index', $risks->staleAction[2] ?? null);

        // Now a closure: '' from the framework is a closure, not an unknown action.
        $schema = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => [
            '/webhook' => ['methods' => ['POST'], 'view' => 'App\\WebhookController::handle', 'inputs' => ['id' => 'int'], 'inputs_complete' => true],
        ]]);
        $schema->setRequestContext('h', ['uri' => '/webhook', 'method' => 'POST', 'view' => '']);
        $this->assertNull($schema->reviewFoundMethod('POST', '/webhook', '', 'event=x', 65536, null));
        $this->assertSame(['/webhook', 'app\\webhookcontroller::handle', 'a closure'], $schema->staleAction);
        // An action the framework doesn't name (null) is not a change.
        $schema->setRequestContext('h', ['uri' => '/webhook', 'method' => 'POST', 'view' => null]);
        $this->assertSame('unexpected', $schema->reviewFoundMethod('POST', '/webhook', '', 'event=x', 65536, null)['action'] ?? null);
        $this->assertNull($schema->staleAction);

        // A manifest that doesn't name the action can't tell it changed.
        $unnamed = new RouteRisks(['routes' => ['/u' => ['methods' => ['GET'], 'inputs' => ['n' => 'int']]]]);
        $unnamed->setRequestContext('h', ['uri' => '/u', 'method' => 'GET', 'view' => 'App\\U::show']);
        $this->assertSame('mismatch', $unnamed->reviewFoundMethod('GET', '/u', 'n=x', '', 65536, null)['action'] ?? null);
        $this->assertNull($unnamed->staleAction);

        // Several handlers, none of them the matched action: none of their schemas applies.
        $multi = new RouteRisks(['routes' => ['/o' => ['methods' => ['GET', 'POST'], 'handlers' => [
            ['host' => '', 'methods' => ['GET'], 'view' => 'A::show', 'inputs' => ['n' => 'int']],
            ['host' => '', 'methods' => ['POST'], 'view' => 'A::store', 'inputs' => ['n' => 'int']],
        ]]]]);
        $multi->setRequestContext('h', ['uri' => '/o', 'method' => 'GET', 'view' => 'B::show']);
        $this->assertNull($multi->reviewFoundMethod('GET', '/o', 'n=x', '', 65536, null));
        $this->assertSame(['/o', 'a::show, a::store', 'b::show'], $multi->staleAction);
        $multi->setRequestContext('h', ['uri' => '/o', 'method' => 'GET', 'view' => 'A::show']);
        $this->assertSame('mismatch', $multi->reviewFoundMethod('GET', '/o', 'n=x', '', 65536, null)['action'] ?? null);
        $this->assertNull($multi->staleAction);
    }

    public function testSymfonyNamesAnInvokableControllerByItsClass(): void
    {
        $risks = new RouteRisks(['routes' => ['/pay' => ['methods' => ['POST'], 'view' => 'App\\Controller\\PayController::__invoke',
            'inputs' => ['amount' => 'int']]]]);
        $risks->setRequestContext('h', ['uri' => '/pay', 'method' => 'POST', 'view' => 'App\\Controller\\PayController']);
        $this->assertSame('mismatch', $risks->reviewFoundMethod('POST', '/pay', '', 'amount=x', 65536, null)['action'] ?? null);
        $this->assertNull($risks->staleAction);
        $risks->setRequestContext('h', ['uri' => '/pay', 'method' => 'POST', 'view' => 'App\\Controller\\RefundController']);
        $this->assertNull($risks->reviewFoundMethod('POST', '/pay', '', 'amount=x', 65536, null));
        $this->assertSame('app\\controller\\refundcontroller', $risks->staleAction[2] ?? null);
    }
}
