<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\InputSources;
use AIWAF\Core\PathManifest;
use AIWAF\Frameworks\Laravel\LiveRoutes;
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
        $live = LiveRoutes::fromApplication($this->laravel) ?? [];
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
}
