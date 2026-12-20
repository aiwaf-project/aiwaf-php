<?php

declare(strict_types=1);

use AIWAF\Config;
use AIWAF\Core\InputSchema;
use AIWAF\Core\PathManifest;
use AIWAF\Core\PathRulePolicy;
use AIWAF\Frameworks\Laravel\Console\AiwafInitCommand;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Route inventory for Laravel apps, and how generated rate limits combine with the global one.
 */
class TestLaravelRouteInventory extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aiwaf_routes_' . bin2hex(random_bytes(4));
        mkdir($this->dir . '/routes', 0777, true);
        mkdir($this->dir . '/bootstrap', 0777, true);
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
        putenv('AIWAF_PATH_MANIFEST');
        putenv('AIWAF_RATE_MAX_REQUESTS');
        putenv('AIWAF_RATE_WINDOW_SECONDS');
        putenv('AIWAF_RATE_MANIFEST_LIMITS');
    }

    private function write(string $path, string $code): void
    {
        $full = $this->dir . '/' . $path;
        if (!is_dir(dirname($full))) {
            mkdir(dirname($full), 0777, true);
        }
        file_put_contents($full, "<?php\nuse Illuminate\\Support\\Facades\\Route;\n" . $code);
    }

    /** @return array<string, array<int, string>> path => methods */
    private function discovered(): array
    {
        $out = [];
        foreach (InputSchema::discoverRoutes($this->dir, 'laravel') as $path => $entry) {
            $out[$path] = $entry['methods'];
        }
        ksort($out);
        return $out;
    }

    public function testApiRoutesKeepTheirPrefixInLaravel11Apps(): void
    {
        $this->write('bootstrap/app.php', "return Application::configure(basePath: dirname(__DIR__))\n"
            . "    ->withRouting(web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php', health: '/up')->create();\n");
        $this->write('routes/web.php', "Route::get('/', fn () => view('welcome'));\n");
        $this->write('routes/api.php', "Route::post('/orders', [OrderController::class, 'store']);\n"
            . "Route::middleware('auth:sanctum')->get('/orders/{order}', [OrderController::class, 'show']);\n"
            . "Route::prefix('v1')->group(function () { Route::get('/items', [ItemController::class, 'index']); });\n");

        $this->assertSame([
            '/' => ['GET'],
            '/api/orders' => ['POST'],
            '/api/orders/{order}' => ['GET'],
            '/api/v1/items' => ['GET'],
            '/up' => ['GET'],
        ], $this->discovered());
    }

    public function testCustomApiPrefixFromBootstrapIsUsed(): void
    {
        $this->write('bootstrap/app.php', "return Application::configure(basePath: dirname(__DIR__))\n"
            . "    ->withRouting(api: __DIR__.'/../routes/api.php', apiPrefix: 'api/v2')->create();\n");
        $this->write('routes/api.php', "Route::get('/status', fn () => 'ok');\n");

        $this->assertSame(['/api/v2/status' => ['GET']], $this->discovered());
    }

    public function testRouteServiceProviderPrefixesAndIncludedFilesAreNotListedTwice(): void
    {
        $this->write('app/Providers/RouteServiceProvider.php', "class RouteServiceProvider {\n"
            . "  public function boot(): void { \$this->routes(function () {\n"
            . "    Route::middleware('api')->prefix('api')->group(base_path('routes/api.php'));\n"
            . "    Route::middleware('web')->group(base_path('routes/web.php'));\n"
            . "  }); }\n}\n");
        $this->write('routes/api.php', "Route::apiResource('photos', PhotoController::class)->only(['index', 'show']);\n"
            . "Route::apiResource('tags', TagController::class);\n");
        // Loaded under a prefix by a file that sorts after it, so it must not also be read on its own.
        $this->write('routes/a_admin.php', "Route::get('/dashboard', DashboardController::class);\n");
        $this->write('routes/zz_admin.php', "Route::prefix('admin')->group(__DIR__.'/a_admin.php');\n");
        $this->write('routes/web.php', "Route::controller(PostController::class)->group(function () {\n"
            . "  Route::match(['get', 'post'], '/posts/search', 'search');\n});\n"
            . "Route::group(['prefix' => 'account'], function () { Route::view('/settings', 'settings'); });\n"
            . "Route::resource('comments', CommentController::class)->except(['destroy', 'create', 'edit']);\n"
            . "require __DIR__.'/auth.php';\n");
        $this->write('routes/auth.php', "Route::prefix('auth')->group(function () { Route::post('login', [LoginController::class, 'store']); });\n");

        $this->assertSame([
            '/account/settings' => ['GET'],
            '/admin/dashboard' => ['GET'],
            '/api/photos' => ['GET'],
            '/api/photos/{photo}' => ['GET'],
            '/api/tags' => ['GET', 'POST'],
            '/api/tags/{tag}' => ['DELETE', 'GET', 'PATCH', 'PUT'],
            '/auth/login' => ['POST'],
            '/comments' => ['GET', 'POST'],
            '/comments/{comment}' => ['GET', 'PATCH', 'PUT'],
            '/posts/search' => ['GET', 'POST'],
        ], $this->discovered());
        $routes = InputSchema::discoverRoutes($this->dir, 'laravel');
        $this->assertSame('PostController::search', $routes['/posts/search']['view']);
        $this->assertSame('LoginController::store', $routes['/auth/login']['view']);
    }

    public function testArtisanInitUsesOnlyTheRoutesLaravelServes(): void
    {
        $this->write('routes/api.php', "Route::post('/orders', [OrderController::class, 'store']);\n"
            . "Route::get('/legacy', fn () => 'only in the file');\n");

        $app = new class extends \Illuminate\Container\Container {
            public function runningUnitTests() { return true; }
            public function runningInConsole() { return true; }
        };
        $router = new \Illuminate\Routing\Router(new \Illuminate\Events\Dispatcher($app), $app);
        $app->instance('router', $router);
        $router->prefix('api')->group(static function () use ($router): void {
            $router->post('orders', 'App\\Http\\Controllers\\OrderController@store');
        });
        $router->get('/', static fn () => 'home');
        $router->fallback(static fn () => 'not found');

        $command = new AiwafInitCommand();
        $command->setLaravel($app);
        $out = $this->dir . '/paths.json';
        $code = $command->run(
            new \Symfony\Component\Console\Input\ArrayInput(['path' => $this->dir, '--output' => $out, '--no-audit' => true]),
            new \Symfony\Component\Console\Output\BufferedOutput()
        );

        $this->assertSame(0, $code);
        $routes = PathManifest::loadRoutes($out);
        ksort($routes);
        $this->assertSame(['/', '/api/orders'], array_keys($routes));
        $this->assertSame(['POST'], $routes['/api/orders']['methods']);
        $this->assertSame('App\\Http\\Controllers\\OrderController::store', $routes['/api/orders']['view']);
        $this->assertSame('', $routes['/']['view']);
    }

    public function testGeneratedLimitsOnlyTightenTheGlobalLimitByDefault(): void
    {
        $rules = [['PREFIX' => '/api/orders/', 'SOURCE' => 'manifest', 'RATE_LIMIT' => ['MAX' => 120, 'WINDOW' => 60]]];

        $this->assertSame([2, 60, 40], PathRulePolicy::rateLimit('/api/orders', $rules, 2, 60, 40));
        // Applied: the flood threshold (40 per minute) is kept above the route's limit.
        $this->assertSame([120, 60, 121], PathRulePolicy::rateLimit('/api/orders', $rules, 1000, 60, 40));
        // 120 a minute is 2 a second, the same as 20 per 10 seconds: not stricter, so the global stays.
        $this->assertSame([20, 10, 40], PathRulePolicy::rateLimit('/api/orders', $rules, 20, 10, 40));
        // Applied with a longer window: 40 per 10 seconds becomes 240 per minute.
        $this->assertSame([119, 60, 240], PathRulePolicy::rateLimit('/api/orders', [['PREFIX' => '/api/orders/', 'SOURCE' => 'manifest', 'RATE_LIMIT' => ['MAX' => 119, 'WINDOW' => 60]]], 20, 10, 40));
        $this->assertSame([120, 60, 121], PathRulePolicy::rateLimit('/api/orders', $rules, 2, 60, 40, 'replace'));
        $this->assertSame([1000, 60, 40], PathRulePolicy::rateLimit('/api/orders', $rules, 1000, 60, 40, 'off'));
        $this->assertSame([2, 60, 40], PathRulePolicy::rateLimit('/api/orders', $rules, 2, 60, 40, 'bogus'));

        // A rule you wrote is used as it is, even when it's looser.
        $written = [['PREFIX' => '/api/orders/', 'RATE_LIMIT' => ['MAX' => 120, 'WINDOW' => 60, 'FLOOD' => 300]]];
        $this->assertSame([120, 60, 300], PathRulePolicy::rateLimit('/api/orders', $written, 2, 60, 40));
        $this->assertSame([5, 60, 40], PathRulePolicy::rateLimit('/other', [], 5, 60, 40));
    }

    public function testAWrittenRuleBeatsALongerGeneratedOne(): void
    {
        $rules = [
            ['PREFIX' => '/api/', 'RATE_LIMIT' => ['MAX' => 5]],
            ['PREFIX' => '/api/orders/', 'SOURCE' => 'manifest', 'RATE_LIMIT' => ['MAX' => 120, 'WINDOW' => 60]],
            ['PREFIX' => '/api/users/', 'SOURCE' => 'manifest', 'DISABLE' => ['honeypot']],
        ];
        $this->assertSame([5, 10, 40], PathRulePolicy::rateLimit('/api/orders', $rules, 20, 10, 40));
        $this->assertSame([5, 10, 40], PathRulePolicy::rateLimit('/api/users', $rules, 20, 10, 40));
        // A written rule without a rate limit (only DISABLE) doesn't hide a generated limit.
        $this->assertSame([3, 60, 240], PathRulePolicy::rateLimit('/login', [
            ['PREFIX' => '/login/', 'DISABLE' => ['honeypot']],
            ['PREFIX' => '/login/', 'SOURCE' => 'manifest', 'RATE_LIMIT' => ['MAX' => 3, 'WINDOW' => 60]],
        ], 20, 10, 40));
        // Where no written rule applies, the generated one is considered.
        $this->assertSame([3, 60, 240], PathRulePolicy::rateLimit('/login', [
            ['PREFIX' => '/api/', 'RATE_LIMIT' => ['MAX' => 5]],
            ['PREFIX' => '/login/', 'SOURCE' => 'manifest', 'RATE_LIMIT' => ['MAX' => 3, 'WINDOW' => 60]],
        ], 20, 10, 40));
    }

    public function testManifestRulesAreMarkedAsGeneratedAndTheModeIsConfigurable(): void
    {
        $manifest = PathManifest::buildManifest('laravel', InputSchema::discoverRoutes($this->writeApiApp(), 'laravel'));
        PathManifest::writeManifest($manifest, $this->dir . '/manifest.json');
        putenv('AIWAF_PATH_MANIFEST=' . $this->dir . '/manifest.json');
        putenv('AIWAF_RATE_MAX_REQUESTS=2');
        putenv('AIWAF_RATE_WINDOW_SECONDS=60');

        $config = Config::toRuntimeConfig();
        $rule = PathRulePolicy::bestRule('/api/orders', (array) $config->get('path_rules'));
        $this->assertNotNull($rule);
        $this->assertSame('manifest', $rule['SOURCE']);
        $this->assertSame('tighten', $config->get('rate_limiting.manifest_limits'));
        $this->assertSame([], $config->validate());

        putenv('AIWAF_RATE_MANIFEST_LIMITS=replace');
        $this->assertSame('replace', Config::toRuntimeConfig()->get('rate_limiting.manifest_limits'));
        putenv('AIWAF_RATE_MANIFEST_LIMITS=sometimes');
        $this->assertContains('Invalid AIWAF_RATE_MANIFEST_LIMITS', Config::toRuntimeConfig()->validate());
    }

    public function testGlobalLimitOfTwoStillThrottlesAGeneratedApiRoute(): void
    {
        $manifest = PathManifest::buildManifest('laravel', InputSchema::discoverRoutes($this->writeApiApp(), 'laravel'));
        PathManifest::writeManifest($manifest, $this->dir . '/manifest.json');
        $this->assertSame(120, $manifest['routes']['/api/orders']['protections']['rate_limit']['requests']);

        $script = $this->dir . '/child.php';
        file_put_contents($script, "<?php\nrequire " . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ";\n"
            . "\$_SERVER['REMOTE_ADDR'] = '198.51.100.62'; \$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0';\n"
            . "\$_SERVER['HTTP_ACCEPT'] = 'application/json'; \$_SERVER['REQUEST_METHOD'] = 'POST'; \$_SERVER['REQUEST_URI'] = '/api/orders';\n"
            . "for (\$i = 1; \$i <= 3; \$i++) { \\AIWAF\\AIWAF::protect(); echo 'allowed' . \$i . ' '; }\n");
        $run = function (string $mode) use ($script): string {
            exec('AIWAF_STORAGE_BACKEND=memory AIWAF_DISABLE_AI=1 AIWAF_LOGGING_MIDDLEWARE_ENABLED=false '
                . 'AIWAF_HEADER_VALIDATION_ENABLED=false AIWAF_RATE_LIMIT_BACKEND=memory '
                . 'AIWAF_RATE_MAX_REQUESTS=2 AIWAF_RATE_WINDOW_SECONDS=60 AIWAF_RATE_FLOOD_THRESHOLD=40 '
                . 'AIWAF_PATH_MANIFEST=' . escapeshellarg($this->dir . '/manifest.json') . ' '
                . ($mode !== '' ? 'AIWAF_RATE_MANIFEST_LIMITS=' . $mode . ' ' : '')
                . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1', $out);
            return implode("\n", $out);
        };

        $default = $run('');
        $this->assertStringContainsString('allowed2', $default);
        $this->assertStringNotContainsString('allowed3', $default);
        $this->assertStringContainsString('too_many_requests', $default);
        $this->assertStringContainsString('allowed3', $run('replace'));
    }

    public function testApiFileIsSkippedWhenWithRoutingDoesNotLoadIt(): void
    {
        $this->write('bootstrap/app.php', "return Application::configure(basePath: dirname(__DIR__))\n"
            . "    ->withRouting(web: __DIR__.'/../routes/web.php')->create();\n");
        $this->write('routes/web.php', "Route::get('/', fn () => 'home');\nrequire __DIR__.'/extra.php';\n");
        $this->write('routes/api.php', "Route::get('/left-over', fn () => 'x');\n");
        $this->write('routes/extra.php', "Route::get('/extra', fn () => 'x');\n");
        $this->write('routes/unused.php', "Route::get('/unused', fn () => 'x');\n");

        $this->assertSame(['/' => ['GET'], '/extra' => ['GET']], $this->discovered());
    }

    public function testNestedResourcesAndIrregularPluralsMatchLaravel(): void
    {
        $this->write('routes/web.php', "Route::resource('photos.comments', CommentController::class)->only(['index', 'show']);\n"
            . "Route::apiResource('categories', CategoryController::class)->only(['show']);\n"
            . "Route::apiResource('user-addresses', AddressController::class)->only(['show']);\n");

        $this->assertSame([
            '/categories/{category}' => ['GET'],
            '/photos/{photo}/comments' => ['GET'],
            '/photos/{photo}/comments/{comment}' => ['GET'],
            '/user-addresses/{user_address}' => ['GET'],
        ], $this->discovered());
    }

    public function testSingularWithoutLaravelsStr(): void
    {
        $singular = (new ReflectionMethod(\AIWAF\Core\LaravelRoutes::class, 'simpleSingular'))->getClosure(null);
        $this->assertSame(
            ['category', 'box', 'branch', 'photo', 'address', 'day'],
            array_map($singular, ['categories', 'boxes', 'branches', 'photos', 'addresses', 'days'])
        );
    }

    public function testBothIfBranchesCountAndDeclarationsDoNot(): void
    {
        $this->write('routes/web.php', "if (app()->isLocal()) { Route::get('/debug', fn () => 1); }\n"
            . "elseif (config('x')) { Route::get('/maybe', fn () => 1); }\n"
            . "else { Route::get('/status', fn () => 1); }\n"
            . "function unused() { Route::get('/never', fn () => 1); }\n"
            . "class Helper { public function routes() { Route::get('/never2', fn () => 1); } }\n"
            . "Route::redirect('/old-form', '/new-form');\n"
            . "Route::permanentRedirect('/older', '/new-form');\n");

        $this->assertSame([
            '/debug' => ['GET'],
            '/maybe' => ['GET'],
            '/old-form' => ['DELETE', 'GET', 'PATCH', 'POST', 'PUT'],
            '/older' => ['DELETE', 'GET', 'PATCH', 'POST', 'PUT'],
            '/status' => ['GET'],
        ], $this->discovered());
    }

    public function testAFileThatDoesNotParseFallsBackToThePlainScan(): void
    {
        $this->write('routes/web.php', "Route::get('/fine', fn () => 1);\n");
        $this->write('routes/api.php', "Route::get('/orders', [OrderController::class, 'index']);\nthis is not php (\n");
        $routes = $this->discovered();

        $this->assertSame(['/api/orders' => ['GET'], '/fine' => ['GET']], $routes);
        $warnings = InputSchema::discoveryWarnings();
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('api.php', $warnings[0]);
    }

    public function testSingletonResourceRoutesAreDiscovered(): void
    {
        $this->write('routes/web.php', "Route::singleton('profile', ProfileController::class);\n"
            . "Route::singleton('settings', SettingsController::class)->creatable()->only(['show', 'store', 'destroy']);\n"
            . "Route::apiSingleton('account', AccountController::class)->destroyable();\n"
            . "Route::apiSingleton('billing', BillingController::class)->only(['show', 'edit']);\n"
            . "Route::singleton('teams.profile', TeamProfileController::class)->only(['show']);\n"
            . "Route::singleton('avatar', AvatarController::class, ['creatable' => true, 'only' => ['store', 'show']]);\n");
        $this->assertSame([
            '/account' => ['DELETE', 'GET', 'PATCH', 'PUT'],
            '/avatar' => ['GET', 'POST'],
            '/billing' => ['GET'],
            '/profile' => ['GET', 'PATCH', 'PUT'],
            '/profile/edit' => ['GET'],
            '/settings' => ['DELETE', 'GET', 'POST'],
            '/teams/{team}/profile' => ['GET'],
        ], $this->discovered());
    }

    private function writeApiApp(): string
    {
        $this->write('routes/api.php', "Route::post('/orders', [OrderController::class, 'store']);\n");
        return $this->dir;
    }
}
