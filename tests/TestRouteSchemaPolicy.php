<?php

use AIWAF\Core\RouteSchemaPolicy;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestRouteSchemaPolicy extends TestCase
{
    private array $routes = [
        '/orders' => ['inputs' => ['quantity' => 'int', 'id' => 'uuid'], 'inputs_complete' => true],
        '/partial' => ['inputs' => ['quantity' => 'int'], 'inputs_complete' => false],
    ];

    public function testTypedMismatchAndUnexpectedInput(): void
    {
        $this->assertSame('schema_type_mismatch', RouteSchemaPolicy::inspect($this->routes, '/orders', 'POST',
            ['quantity' => 'oops'], [], null, false)['rule']);
        $this->assertSame('schema_unexpected_input', RouteSchemaPolicy::inspect($this->routes, '/orders', 'POST',
            ['extra' => 'x'], [], null, true)['rule']);
        $this->assertNull(RouteSchemaPolicy::inspect($this->routes, '/partial', 'POST', ['extra' => 'x'], [], null, true));
    }

    public function testJsonAndSafeTrackingNames(): void
    {
        $this->assertNull(RouteSchemaPolicy::inspect($this->routes, '/orders', 'POST', ['utm_source' => 'test'], [],
            '{"quantity":2}', true));
        $this->assertSame('schema_type_mismatch', RouteSchemaPolicy::inspect($this->routes, '/orders', 'POST', [], [],
            '{"quantity":"abc"}', true)['rule']);
        $this->assertNull(RouteSchemaPolicy::inspect($this->routes, '/orders', 'POST', [], [], '["extra"]', true));
        $this->assertSame('schema_type_mismatch', RouteSchemaPolicy::inspect($this->routes, '/orders', 'POST',
            ['quantity' => 'oops'], ['quantity' => '2'], null, false)['rule']);
    }

    public function testTemplateRouteUsesSavedInputSchema(): void
    {
        $routes = ['/orders/{order_id}' => ['inputs' => ['quantity' => 'int'], 'inputs_complete' => true]];
        $this->assertSame('schema_type_mismatch', RouteSchemaPolicy::inspect($routes, '/orders/42', 'POST',
            ['quantity' => 'oops'], [], null, false)['rule']);
        $this->assertNull(RouteSchemaPolicy::inspect($routes, '/orders/42/items', 'POST',
            ['quantity' => 'oops'], [], null, false));
    }

    public function testMethodAndLocationSpecificInputRules(): void
    {
        $routes = ['/reports' => [
            'inputs' => ['limit' => 'text', 'title' => 'text'], 'inputs_complete' => true,
            'inputs_by_method' => ['GET' => ['limit'], 'POST' => ['title', 'limit']],
            'inputs_types_by_location' => ['POST' => ['query' => ['limit' => 'int']]],
        ]];
        $this->assertSame('schema_type_mismatch', RouteSchemaPolicy::inspect($routes, '/reports', 'POST',
            ['limit' => 'oops'], [], null, false)['rule']);
        $this->assertNull(RouteSchemaPolicy::inspect($routes, '/reports', 'POST', [], ['limit' => 'oops'], null, false));
        $this->assertSame('schema_unexpected_input', RouteSchemaPolicy::inspect($routes, '/reports', 'GET',
            ['title' => 'x'], [], null, true)['rule']);
    }

    public function testNestedNamesAndStrictExemptions(): void
    {
        $routes = ['/profile' => ['inputs' => ['user' => 'text'], 'inputs_complete' => true,
            'inputs_nested' => ['user' => ['name', 'address'], 'user.address' => ['city']]]];
        $body = '{"user":{"name":"Ada","address":{"city":"Austin","role":"admin"}}}';
        $this->assertSame('user.address.role', RouteSchemaPolicy::inspect($routes, '/profile', 'POST',
            [], [], $body, true)['input']);
        $this->assertNull(RouteSchemaPolicy::inspect($routes, '/profile', 'POST', [], [], $body, true, [], ['/profile']));
    }
}
