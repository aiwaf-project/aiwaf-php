<?php

declare(strict_types=1);

use AIWAF\Core\PathRulePolicy;
use AIWAF\Core\RouteRisks;
use AIWAF\Frameworks\Symfony\AiwafSubscriber;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The route a framework matched decides which policy applies: its schema, the _method field it
 * honours, and its generated rate limit. Symfony passes its matched route like Laravel does.
 */
class TestMatchedRouteIdentity extends TestCase
{
    private string $cache;

    protected function setUp(): void
    {
        $this->cache = sys_get_temp_dir() . '/aiwaf_router_' . bin2hex(random_bytes(4));
        AiwafSubscriber::resetRouteTemplates();
    }

    protected function tearDown(): void
    {
        AiwafSubscriber::resetRouteTemplates();
        foreach (glob($this->cache . '/*') ?: [] as $file) {
            unlink($file);
        }
        @rmdir($this->cache);
    }

    private function router(bool $debug, bool $fail = false): object
    {
        $routes = new RouteCollection();
        $routes->add('order_show', new Route('/orders/{id<\d+>}'));
        $routes->add('order_slug', new Route('/orders/{slug}'));
        $routes->add('archive', new Route('/archive/{page?1}'));
        return new class($routes, $this->cache, $debug, $fail) {
            public int $loads = 0;
            public function __construct(private RouteCollection $routes, private string $cache, private bool $debug, private bool $fail) {}
            public function getRouteCollection(): RouteCollection
            {
                if ($this->fail) {
                    throw new RuntimeException('routes not loadable');
                }
                $this->loads++;
                return $this->routes;
            }
            public function getOption(string $key)
            {
                return $key === 'cache_dir' ? $this->cache : $this->debug;
            }
        };
    }

    private function request(string $route, array $params, string $method = 'GET'): Request
    {
        $request = Request::create('/orders/42', $method);
        $request->attributes->add(['_route' => $route, '_route_params' => $params + ['_locale' => 'en'],
            '_controller' => 'App\\Controller\\OrderController::show']);
        return $request;
    }

    public function testSymfonyPassesTheMatchedRouteTemplate(): void
    {
        $subscriber = new AiwafSubscriber(null, $this->router(false));
        $this->assertSame([
            'uri' => '/orders/{id}',
            'method' => 'GET',
            'view' => 'App\\Controller\\OrderController::show',
            'parameters' => ['id' => '42'],
        ], $subscriber->matchedRoute($this->request('order_show', ['id' => 42])));
        $this->assertSame('/archive/{page}', $subscriber->matchedRoute($this->request('archive', []))['uri']);
        $this->assertSame('PUT', $subscriber->matchedRoute($this->request('order_show', ['id' => 1], 'PUT'))['method']);
        $this->assertNull($subscriber->matchedRoute($this->request('missing', [])));
        $this->assertNull((new AiwafSubscriber())->matchedRoute($this->request('order_show', [])));

        // Outside debug the map is kept in the router's cache directory and read from there.
        $this->assertFileExists($this->cache . '/aiwaf_route_templates.php');
        AiwafSubscriber::resetRouteTemplates();
        $cached = new AiwafSubscriber(null, $this->router(false, true));
        $this->assertSame('/orders/{slug}', $cached->matchedRoute($this->request('order_slug', ['slug' => 'blue']))['uri']);
    }

    public function testDebugRoutersAreNotCachedOnDisk(): void
    {
        $router = $this->router(true);
        (new AiwafSubscriber(null, $router))->matchedRoute($this->request('order_show', ['id' => 1]));
        $this->assertFileDoesNotExist($this->cache . '/aiwaf_route_templates.php');
        $this->assertSame(1, $router->loads);
        AiwafSubscriber::resetRouteTemplates();
        $this->assertNull((new AiwafSubscriber(null, $this->router(true, true)))->matchedRoute($this->request('order_show', [])));
    }

    public function testSymfonyTemplatesWithInlineRequirementsFindTheirRoute(): void
    {
        // The manifest keeps the path as written in #[Route]; the router reports it without <\d+>.
        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => [
            '/orders/{id<\d+>}' => ['methods' => ['GET'], 'inputs' => ['id' => 'int', 'expand' => 'text'], 'inputs_complete' => true],
            '/orders/{slug}' => ['methods' => ['GET'], 'inputs' => ['slug' => 'text', 'lang' => 'text'], 'inputs_complete' => true],
            '/archive/{page?1}' => ['methods' => ['GET'], 'inputs' => ['page' => 'int'], 'inputs_complete' => true],
        ]]);
        $risks->setRequestContext('h', ['uri' => '/orders/{id}', 'method' => 'GET']);
        $this->assertNull($risks->reviewFoundMethod('GET', '/orders/42', 'expand=1', '', 65536, null));
        $this->assertSame('unexpected', $risks->reviewFoundMethod('GET', '/orders/42', 'lang=en', '', 65536, null)['action'] ?? null);
        $this->assertNull($risks->staleTemplate);
        // {page?1} is optional, named page, and typed.
        $risks->setRequestContext('h', ['uri' => '/archive/{page}', 'method' => 'GET']);
        $this->assertSame('unexpected', $risks->reviewFoundMethod('GET', '/archive', 'x=1', '', 65536, null)['action'] ?? null);
        $this->assertSame('mismatch', $risks->reviewFoundMethod('GET', '/archive/abc', '', '', 65536, 'sql_comment', 'path')['action'] ?? null);
    }

    public function testMethodOverrideFieldIsAllowedOnlyForARoutingFramework(): void
    {
        $risks = new RouteRisks(['strict_inputs' => ['allow' => [], 'exempt' => []], 'routes' => [
            '/orders/{id}' => ['methods' => ['PUT'], 'inputs' => ['qty' => 'text'], 'inputs_complete' => true],
        ]]);
        $this->assertSame('_method', $risks->reviewFoundMethod('PUT', '/orders/1', '', '_method=PUT&qty=1', 65536, null)['input'] ?? null);
        $risks->setRequestContext('h', ['uri' => '/orders/{id}', 'method' => 'PUT']);
        $this->assertNull($risks->reviewFoundMethod('POST', '/orders/1', '', '_method=PUT&qty=1', 65536, null));
        $this->assertNotContains('_method', RouteRisks::STRICT_ALLOWED);
    }

    public function testGeneratedRateLimitsFollowTheMatchedTemplate(): void
    {
        $rules = [
            ['PREFIX' => '/orders/{id<\d+>}/', 'SOURCE' => 'manifest', 'RATE_LIMIT' => ['MAX' => 5, 'WINDOW' => 60]],
            ['PREFIX' => '/orders/{slug}/', 'SOURCE' => 'manifest', 'RATE_LIMIT' => ['MAX' => 50, 'WINDOW' => 60]],
            ['PREFIX' => '/static/', 'RATE_LIMIT' => ['MAX' => 7, 'WINDOW' => 60]],
        ];
        $limit = static function (string $path, ?string $template) use ($rules): int {
            return PathRulePolicy::rateLimit($path, $rules, 100, 60, 200, PathRulePolicy::MANIFEST_LIMITS_REPLACE, $template)[0];
        };
        $this->assertSame(5, $limit('/orders/42', '/orders/{id}'));
        $this->assertSame(50, $limit('/orders/42', '/orders/{slug}'));
        // Without a framework, the template's shape: before this, a template prefix never matched a path.
        // (both templates fit /orders/blue then; only a matched route can tell them apart).
        $this->assertContains($limit('/orders/blue', null), [5, 50]);
        $this->assertSame(100, $limit('/orders/1/items', null));
        $this->assertSame(100, $limit('/other', '/other'));
        // Plain prefix rules still match the path.
        $this->assertSame(7, $limit('/static/app.js', '/static/{file}'));
    }
}
