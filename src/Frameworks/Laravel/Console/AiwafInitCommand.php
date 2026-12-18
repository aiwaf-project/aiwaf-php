<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\InputSources;
use AIWAF\Core\PathManifest;
use Illuminate\Console\Command;

class AiwafInitCommand extends Command
{
    protected $signature = 'aiwaf:init {path=. : Application root} {--output=.aiwaf/paths.json : Manifest output path} {--no-audit : Skip static AST injection audit}';
    protected $description = 'Discover Laravel routes and FormRequest schemas into .aiwaf/paths.json';

    public function handle(): int
    {
        $root = (string) $this->argument('path');
        $out = (string) $this->option('output');
        $routes = InputSchema::discoverRoutes($root, 'laravel');

        // The live router lists exactly the routes Laravel serves, with every prefix applied, so
        // when it has routes it replaces what was read from the route files.
        $live = $this->liveRoutes();
        if ($live !== []) {
            $routes = $live;
        } else {
            foreach (InputSchema::discoveryWarnings() as $warning) {
                $this->warn($warning);
            }
        }

        $manifest = PathManifest::buildManifest('laravel', $routes, ['schema_version' => '1']);
        if (!(bool) $this->option('no-audit')) {
            $ast = InjectionAnalysis::analyzePath($root, false);
            $routes = InputSchema::enrichRoutesWithAst($routes, $ast);
            $manifest = PathManifest::buildManifest('laravel', $routes, ['schema_version' => '1']);
            PathManifest::applyAuditReport($manifest, $ast, InputSources::sourcesFromEnvironment());
        }

        PathManifest::writeManifest($manifest, $out);
        $this->info('Wrote ' . count($routes) . ' routes to ' . $out);
        return 0;
    }

    /**
     * Routes from Laravel's router, keyed like discoverRoutes(), or [] when it isn't available.
     *
     * @return array<string, array<string, mixed>>
     */
    private function liveRoutes(): array
    {
        if ($this->laravel === null || !method_exists($this->laravel, 'bound') || !$this->laravel->bound('router')) {
            return [];
        }
        $router = $this->laravel->make('router');
        if (!is_object($router) || !method_exists($router, 'getRoutes')) {
            return [];
        }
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
            $actionName = method_exists($route, 'getActionName') ? (string) $route->getActionName() : '';
            $view = $actionName === 'Closure' ? '' : self::actionView($actionName);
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

    /** "App\Http\Controllers\OrderController@store" as "App\Http\Controllers\OrderController::store", the qualified action the manifest records. */
    private static function actionView(string $actionName): string
    {
        if ($actionName === '') {
            return '';
        }
        [$class, $method] = array_pad(explode('@', $actionName, 2), 2, '__invoke');
        return ltrim($class, '\\') . '::' . $method;
    }
}
