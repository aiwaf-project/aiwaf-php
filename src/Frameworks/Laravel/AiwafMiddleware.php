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
            // The route Laravel matched: AIWAF looks its policy up by this template, method,
            // domain and action rather than matching the path itself, so overlapping templates
            // that Laravel tells apart by parameter constraints are never confused.
            $routeOptions['matched_route'] = [
                'uri' => method_exists($route, 'uri') ? '/' . ltrim((string) $route->uri(), '/') : null,
                'method' => strtoupper((string) $request->getMethod()),
                'domain' => method_exists($route, 'getDomain') ? $route->getDomain() : null,
                'view' => self::actionView(method_exists($route, 'getActionName') ? (string) $route->getActionName() : ''),
                'parameters' => self::rawParameters($route),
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

    /** "App\\Http\\Controllers\\OrderController@store" as "App\\Http\\Controllers\\OrderController::store", as the manifest names it. */
    /**
     * The path parameters as matched, before route model binding replaces them with models.
     *
     * @return array<string, string>
     */
    private static function rawParameters(object $route): array
    {
        $parameters = [];
        try {
            $given = method_exists($route, 'originalParameters') ? $route->originalParameters() : [];
        } catch (\Throwable $e) {
            return [];
        }
        foreach ((array) $given as $name => $value) {
            if (is_scalar($value)) {
                $parameters[(string) $name] = (string) $value;
            }
        }
        return $parameters;
    }

    private static function actionView(string $actionName): string
    {
        if ($actionName === '' || $actionName === 'Closure') {
            return '';
        }
        [$class, $method] = array_pad(explode('@', $actionName, 2), 2, '__invoke');
        return ltrim($class, '\\') . '::' . $method;
    }
}
