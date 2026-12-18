<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\PathManifest;
use Illuminate\Console\Command;

class AiwafInitCommand extends Command
{
    protected $signature = 'aiwaf:init {path=. : Application root} {--output=.aiwaf-paths.json : Manifest output path}';
    protected $description = 'Discover Laravel routes and FormRequest schemas into .aiwaf-paths.json';

    public function handle(): int
    {
        $root = (string) $this->argument('path');
        $out = (string) $this->option('output');
        $routes = InputSchema::discoverRoutes($root, 'laravel');
        $ast = InjectionAnalysis::analyzePath($root, false);
        $routes = InputSchema::enrichRoutesWithAst($routes, $ast);

        $manifest = PathManifest::buildManifest($routes, 'laravel', ['schema_version' => '1']);
        PathManifest::writeManifest($manifest, $out);
        $this->info('Wrote ' . count($routes) . ' routes to ' . $out);
        return 0;
    }
}
