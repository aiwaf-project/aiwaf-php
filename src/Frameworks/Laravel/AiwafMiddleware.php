<?php

namespace AIWAF\Frameworks\Laravel;

use Closure;
use AIWAF\AIWAF;
use AIWAF\Core\RouteAttributeResolver;
use Illuminate\Http\Request;

class AiwafMiddleware
{
    public function handle(Request $request, Closure $next)
    {
        $start = microtime(true);
        $route = method_exists($request, 'route') ? $request->route() : null;
        $routeMethods = null;
        $routeOptions = [];

        if (is_object($route)) {
            if (method_exists($route, 'methods')) {
                $methods = $route->methods();
                if (is_array($methods) && $methods !== []) {
                    $routeMethods = array_values(array_map('strtoupper', array_map('strval', $methods)));
                }
            }
            if (method_exists($route, 'getAction')) {
                $controller = $route->getAction('controller') ?? $route->getAction('uses');
                if ($controller !== null) {
                    $routeOptions = RouteAttributeResolver::resolveController($controller);
                }
            }
        }

        AIWAF::beginRequest(['start_time' => $start]);
        AIWAF::protect($request->user() !== null, $routeMethods, $routeOptions);

        $response = $next($request);
        $status = is_object($response) && method_exists($response, 'getStatusCode')
            ? (int) $response->getStatusCode()
            : 200;
        AIWAF::recordResponse($status, microtime(true) - $start);

        return $response;
    }
}
