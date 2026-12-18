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

        if ($this->laravel !== null && method_exists($this->laravel, 'bound') && $this->laravel->bound('router')) {
            $router = $this->laravel->make('router');
            if (is_object($router) && method_exists($router, 'getRoutes')) {
                foreach ($router->getRoutes() as $route) {
                    if (!is_object($route) || !method_exists($route, 'uri') || !method_exists($route, 'methods')) {
                        continue;
                    }
                    $uri = '/' . ltrim((string) $route->uri(), '/');
                    $methods = array_values(array_map('strtoupper', array_map('strval', (array) $route->methods())));
                    $actionName = method_exists($route, 'getActionName') ? (string) $route->getActionName() : '';
                    $view = str_replace('@', '::', $actionName);
                    [$norm, $entry] = PathManifest::buildRouteEntry($uri, $methods, $view);
                    if (!isset($routes[$norm])) {
                        $routes[$norm] = $entry;
                    } else {
                        $routes[$norm]['methods'] = array_values(array_unique(array_merge(
                            (array) ($routes[$norm]['methods'] ?? []),
                            $entry['methods']
                        )));
                        sort($routes[$norm]['methods']);
                    }
                }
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
}
