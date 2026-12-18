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
            // The route Laravel matched, so AIWAF checks inputs against this action's schema when
            // several actions (other methods, other domains) share the path.
            $routeOptions['matched_route'] = [
                'domain' => method_exists($route, 'getDomain') ? $route->getDomain() : null,
                'view' => self::shortView(method_exists($route, 'getActionName') ? (string) $route->getActionName() : ''),
            ];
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

    /** "App\\Http\\Controllers\\OrderController@store" as "OrderController::store", as the manifest names it. */
    private static function shortView(string $actionName): string
    {
        if ($actionName === '' || $actionName === 'Closure') {
            return '';
        }
        [$class, $method] = array_pad(explode('@', $actionName, 2), 2, '__invoke');
        $parts = explode('\\', $class);
        return end($parts) . '::' . $method;
    }
}
