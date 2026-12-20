<?php

// A PHP built-in server front controller that routes with Laravel's own router, then runs the
// AIWAF middleware on the route Laravel matched, as an application's HTTP kernel would.

require_once __DIR__ . '/../../../vendor/autoload.php';

use AIWAF\Frameworks\Laravel\AiwafMiddleware;
use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Router;

// A public client address, so enforcement applies as it would to an external client.
$_SERVER['REMOTE_ADDR'] = '203.0.113.42';

$app = new Container();
$router = new Router(new Dispatcher($app), $app);
// Kept in step with routes/web.php in TestLaravelMatchedRouteHttp.
$router->get('orders/{id}', 'App\Http\Controllers\OrderController@show')->where('id', '[0-9]+');
$router->get('orders/{slug}', 'App\Http\Controllers\OrderController@bySlug');
$router->put('orders/{id}', 'App\Http\Controllers\OrderController@update')->where('id', '[0-9]+');
$router->get('archive/{year?}', 'App\Http\Controllers\OrderController@archive')->where('year', '[0-9]{4}');
$router->get('files/{path}', 'App\Http\Controllers\OrderController@file')->where('path', '.*');

// Laravel's HTTP kernel turns a form's _method field into the request method.
Request::enableHttpMethodParameterOverride();
$request = Request::createFromGlobals();
try {
    $route = $router->getRoutes()->match($request);
} catch (\Symfony\Component\HttpKernel\Exception\HttpException $e) {
    http_response_code($e->getStatusCode());
    echo 'no route';
    return;
}
$request->setRouteResolver(static function () use ($route) {
    return $route;
});
$response = (new AiwafMiddleware())->handle($request, static function () use ($route) {
    return new Response($route->getActionName());
});
http_response_code($response->getStatusCode());
echo $response->getContent();
