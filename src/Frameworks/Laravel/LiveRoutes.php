<?php

namespace AIWAF\Frameworks\Laravel;

use AIWAF\Core\PathManifest;

/**
 * The routes Laravel's router serves, keyed and shaped like the manifest's routes: what
 * `aiwaf:init` writes, and what `aiwaf:diagnose` compares the manifest with.
 */
final class LiveRoutes
{
    /**
     * Routes from the application's router, or null when no router is bound.
     *
     * @return array<string, array<string, mixed>>|null
     */
    public static function fromApplication($app): ?array
    {
        if ($app === null || !method_exists($app, 'bound') || !$app->bound('router')) {
            return null;
        }
        $router = $app->make('router');
        return is_object($router) && method_exists($router, 'getRoutes') ? self::fromRouter($router) : null;
    }

    /** @return array<string, array<string, mixed>> */
    public static function fromRouter(object $router): array
    {
        $routes = [];
        foreach ($router->getRoutes() as $route) {
            if (!is_object($route) || !method_exists($route, 'uri') || !method_exists($route, 'methods')) {
                continue;
            }
            // Route::fallback() matches any path; it isn't a route of its own.
            if (property_exists($route, 'isFallback') && $route->isFallback) {
                continue;
            }
            $uri = '/' . ltrim((string) $route->uri(), '/');
            $methods = array_values(array_map('strtoupper', array_map('strval', (array) $route->methods())));
            $view = self::actionView(method_exists($route, 'getActionName') ? (string) $route->getActionName() : '');
            $host = method_exists($route, 'getDomain') ? (string) $route->getDomain() : '';
            [$norm, $entry] = PathManifest::buildRouteEntry($uri, $methods, $view);
            if (!isset($routes[$norm])) {
                $entry['handlers'] = PathManifest::addHandler([], $host, $methods, $view);
                $routes[$norm] = $entry;
                continue;
            }
            // Another action (other methods, or another domain) on the same path: it keeps its
            // own handler entry, and with it its own input schema.
            $routes[$norm]['methods'] = array_values(array_unique(array_merge(
                (array) ($routes[$norm]['methods'] ?? []),
                $entry['methods']
            )));
            sort($routes[$norm]['methods']);
            $routes[$norm]['handlers'] = PathManifest::addHandler((array) ($routes[$norm]['handlers'] ?? []), $host, $methods, $view);
        }
        return $routes;
    }

    /**
     * "App\Http\Controllers\OrderController@store" as "App\Http\Controllers\OrderController::store",
     * the qualified action the manifest records; '' for a closure.
     */
    public static function actionView(string $actionName): string
    {
        if ($actionName === '' || $actionName === 'Closure') {
            return '';
        }
        [$class, $method] = array_pad(explode('@', $actionName, 2), 2, '__invoke');
        return ltrim($class, '\\') . '::' . $method;
    }
}
