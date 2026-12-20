<?php

namespace AIWAF\Frameworks\Laravel;

use Closure;
use AIWAF\AIWAF;
use AIWAF\Core\RouteAttributeResolver;
use AIWAF\Frameworks\RequestGlobals;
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
                'view' => method_exists($route, 'getActionName') ? LiveRoutes::actionView((string) $route->getActionName()) : null,
                'parameters' => self::rawParameters($route),
            ];
        }

        // Checked against this request object, not PHP's globals, which Octane workers don't fill
        // per request; a block becomes a response instead of exit(), which would end the worker.
        $authenticated = $request->user() !== null;
        $blocked = RequestGlobals::protect($request, static function (array $bodyOption) use ($start, $authenticated, $routeMethods, $routeOptions): void {
            AIWAF::beginRequest(['start_time' => $start]);
            AIWAF::protect($authenticated, $routeMethods, $routeOptions + $bodyOption);
        });
        if ($blocked !== null) {
            $response = new \Illuminate\Http\JsonResponse($blocked[0], $blocked[1]);
            RequestGlobals::with($request, static function () use ($blocked, $start): void {
                AIWAF::recordResponse($blocked[1], microtime(true) - $start);
            });
            return $response;
        }

        $response = $next($request);
        $status = is_object($response) && method_exists($response, 'getStatusCode')
            ? (int) $response->getStatusCode()
            : 200;
        RequestGlobals::with($request, static function () use ($status, $start): void {
            AIWAF::recordResponse($status, microtime(true) - $start);
        });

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
}
