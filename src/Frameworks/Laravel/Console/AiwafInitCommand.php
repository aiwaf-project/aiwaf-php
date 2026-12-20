<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\Config;
use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputRecorder;
use AIWAF\Core\InputSchema;
use AIWAF\Core\InputSources;
use AIWAF\Core\PathManifest;
use AIWAF\Frameworks\Laravel\LiveRoutes;
use Illuminate\Console\Command;

class AiwafInitCommand extends Command
{
    protected $signature = 'aiwaf:init
        {path=. : Application root}
        {--output= : Manifest path; default: the manifest_path AIWAF loads at runtime (AIWAF_PATH_MANIFEST or aiwaf.manifest_path, else .aiwaf/paths.json)}
        {--no-audit : Skip static AST injection audit}
        {--check : Build the policy in memory and compare it with the manifest; write nothing, exit 1 if it is missing, invalid or out of date}';
    protected $description = 'Discover Laravel routes and FormRequest schemas into the route policy AIWAF loads (manifest_path), or check that file against them';

    /** At most this many differences or inference gaps are printed. */
    private const SHOWN = 20;

    public function handle(): int
    {
        // The file the runtime loads, unless --output names another: a check of any other file
        // could pass while the app runs with a stale one.
        $out = (string) $this->option('output');
        if ($out === '' && $this->input->hasParameterOption('--output', true)) {
            // An empty --output (often an unset variable in CI) must not quietly check another file.
            $this->error('--output is empty. Pass a manifest path, or leave out --output to use the one AIWAF loads at runtime.');
            return 1;
        }
        $runtime = Config::toRuntimeConfig();
        $base = $this->basePath();
        if ($out === '') {
            $out = (string) $runtime->get('manifest_path', PathManifest::DEFAULT_MANIFEST_PATH);
        }
        $out = self::manifestFile($out, $base);

        $sources = [];
        if (!(bool) $this->option('no-audit')) {
            // A source that is set but doesn't load would quietly drop its fields from every
            // schema, so stop before writing or comparing anything.
            $paths = [];
            $labels = [];
            foreach (InputSources::SETTINGS as $kind => [$env, $key]) {
                $path = trim((string) $runtime->get($key, ''));
                // Name where the path was set: config/aiwaf.php may take it from elsewhere.
                $labels[$kind] = $path !== '' ? 'aiwaf.' . $key . ' (' . $env . ' by default)' : $env;
                if ($path === '') {
                    $path = trim((string) \AIWAF\Core\Env::get($env));
                }
                $paths[$kind] = $path !== '' ? self::manifestFile($path, $base) : null;
            }
            [$sources, $sourceErrors, $sourceWarnings] = InputSources::load($paths, $labels, InputRecorder::fromConfig($runtime, true));
            foreach ($sourceWarnings as $warning) {
                $this->warn($warning . '.');
            }
            if ($sourceErrors !== []) {
                $this->error((bool) $this->option('check')
                    ? 'An input source is set but can\'t be loaded, so there is no policy to compare ' . $out . ' with:'
                    : 'An input source is set but can\'t be loaded, so ' . $out . ' was left as it is:');
                foreach ($sourceErrors as $error) {
                    $this->line('  ' . $error);
                }
                $this->line('Fix the file, or unset the setting to build without that source.');
                return 1;
            }
        }
        [$manifest, $gaps] = $this->buildPolicy($sources);
        $unmatched = PathManifest::unmatchedDeclaredRoutes($manifest, $sources);
        if ($unmatched !== []) {
            $this->error((bool) $this->option('check')
                ? 'Declared inputs name routes the app doesn\'t have, so there is no policy to compare ' . $out . ' with:'
                : 'Declared inputs name routes the app doesn\'t have, so ' . $out . ' was left as it is:');
            foreach ($unmatched as $path) {
                $this->line('  ' . $path);
            }
            $this->line('Fix the path (as the route list shows it) or remove the route from the declared inputs.');
            return 1;
        }
        $errors = PathManifest::validateManifest($manifest);

        if ((bool) $this->option('check')) {
            return $this->check($manifest, $errors, $gaps, $out);
        }
        if ($errors === ['no routes were found'] && !is_file(PathManifest::resolvePath($out))) {
            // Nothing to protect yet: write the empty policy (an app with no routes so far).
            $this->warn('No routes were found.');
            $errors = [];
        }
        if ($errors !== []) {
            $this->error('The generated policy is not valid, so ' . $out . ' was left as it is:');
            foreach ($errors as $error) {
                $this->line('  ' . $error);
            }
            return 1;
        }
        try {
            PathManifest::writeManifest($manifest, $out);
        } catch (\RuntimeException $e) {
            $this->error($e->getMessage() . '. Pass --output to write the policy somewhere else.');
            return 1;
        }
        $this->info('Wrote ' . count($manifest['routes']) . ' routes to ' . $out);
        $this->printGaps($gaps, 'their schemas may leave out fields they read');
        return 0;
    }

    /** The application's base path, which the runtime resolves relative paths against; null without one. */
    private function basePath(): ?string
    {
        $app = $this->laravel;
        return is_object($app) && method_exists($app, 'basePath') ? rtrim((string) $app->basePath(), '/\\') : null;
    }

    /**
     * Where a relative path is. In a Laravel app, relative to its base path, as Config resolves it
     * for HTTP requests too, whatever folder each process runs in. Without one, PathManifest::locate().
     * Writing, checking and messages all use this one path.
     */
    private static function manifestFile(string $path, ?string $base): string
    {
        if (PathManifest::isAbsolutePath($path)) {
            return $path;
        }
        if ($base !== null) {
            return $base . '/' . $path;
        }
        return PathManifest::locate($path);
    }

    /**
     * The policy init would write now, and where its input inference is incomplete (null when
     * the audit was skipped).
     *
     * @param array<string, array<string, mixed>> $sources the loaded input sources
     * @return array{0: array<string, mixed>, 1: array<int, array{path: string, action: string, reason: string}>|null}
     */
    private function buildPolicy(array $sources): array
    {
        $root = (string) $this->argument('path');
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

        if ((bool) $this->option('no-audit')) {
            return [PathManifest::buildManifest('laravel', $routes, ['schema_version' => '1']), null];
        }
        $ast = InjectionAnalysis::analyzePath($root, false);
        $routes = InputSchema::enrichRoutesWithAst($routes, $ast);
        $manifest = PathManifest::buildManifest('laravel', $routes, ['schema_version' => '1']);
        PathManifest::applyAuditReport($manifest, $ast, $sources);
        // Which external input sources shaped the schemas, so --check can tell a run with other
        // sources (another environment) from a code change. Left out when there are none, as in
        // manifests written before it was recorded.
        if ($sources !== []) {
            $manifest['input_sources'] = PathManifest::sourceFingerprints($sources);
        }
        return [$manifest, PathManifest::inferenceGaps($manifest, $ast)];
    }

    /**
     * @param array<int, string> $errors the generated policy's validation errors
     * @param array<int, array{path: string, action: string, reason: string}>|null $gaps
     */
    private function check(array $manifest, array $errors, ?array $gaps, string $out): int
    {
        if ($errors !== []) {
            $this->error('The policy init generates now is not valid, so there is nothing to compare ' . $out . ' with:');
            foreach ($errors as $error) {
                $this->line('  ' . $error);
            }
            return 1;
        }
        if (!is_file(PathManifest::resolvePath($out))) {
            $this->error("No route policy at $out. Run php artisan aiwaf:init and deploy it.");
            return 1;
        }
        $deployed = PathManifest::loadManifest($out);
        $deployedErrors = is_array($deployed) ? PathManifest::validateManifest($deployed) : ['not valid JSON, or over ' . PathManifest::MAX_MANIFEST_BYTES . ' bytes'];
        if ($deployedErrors !== []) {
            $this->error("The route policy at $out is not valid: " . implode('; ', $deployedErrors) . '. Run php artisan aiwaf:init and deploy it.');
            return 1;
        }

        // Without the audit, the inferred input schemas and risks aren't rebuilt, so they aren't compared.
        $issues = PathManifest::comparePolicies($deployed, $manifest, $gaps !== null);
        if ($issues !== []) {
            $counts = array_count_values(array_column($issues, 'kind'));
            ksort($counts);
            $this->error("The route policy at $out is out of date (" . implode(', ', array_map(
                static fn (string $kind, int $n): string => "$n $kind", array_keys($counts), $counts
            )) . '):');
            foreach (array_slice($issues, 0, self::SHOWN) as $issue) {
                $this->line('  ' . $issue['kind'] . ': ' . $issue['path'] . ($issue['detail'] !== '' ? ' (' . $issue['detail'] . ')' : ''));
            }
            if (count($issues) > self::SHOWN) {
                $this->line('  ... and ' . (count($issues) - self::SHOWN) . ' more');
            }
            $deployedSources = (array) ($deployed['input_sources'] ?? []);
            $sources = (array) ($manifest['input_sources'] ?? []);
            if ($gaps !== null && $deployedSources != $sources) {
                $this->warn('The deployed policy was built with other input sources (' . self::describeSources($deployedSources)
                    . ') than this run (' . self::describeSources($sources) . '). Set AIWAF_OPENAPI_PATH, AIWAF_RECORDED_INPUTS_PATH and '
                    . 'AIWAF_DECLARED_INPUTS_PATH as they were for the build, or input differences may come from that rather than the code.');
            }
            $this->line('Run php artisan aiwaf:init and deploy the new policy.');
            $this->printGaps($gaps, 'changes to the fields they read may not show here');
            return 1;
        }

        if ($gaps === null) {
            $this->info("The route policy at $out matches the routes and generated limits.");
            $this->warn('Inputs were not inferred (--no-audit), so input schemas were not checked.');
        } elseif ($gaps === []) {
            $this->info("The route policy at $out matches what init generates now, input schemas included.");
        } else {
            $this->info("The route policy at $out matches what init generates now.");
            $this->printGaps($gaps, 'changes to the fields they read may not show here');
        }
        return 0;
    }

    /** @param array<string, mixed> $sources */
    private static function describeSources(array $sources): string
    {
        return $sources === [] ? 'none' : implode(', ', array_keys($sources));
    }

    /** @param array<int, array{path: string, action: string, reason: string}>|null $gaps */
    private function printGaps(?array $gaps, string $consequence): void
    {
        if ($gaps === null || $gaps === []) {
            return;
        }
        $this->warn('Not verified: init could not fully infer the inputs of ' . count($gaps)
            . ' route action' . (count($gaps) === 1 ? '' : 's') . ", so $consequence:");
        foreach (array_slice($gaps, 0, self::SHOWN) as $gap) {
            $this->line('  ' . $gap['path'] . ' (' . $gap['action'] . '): ' . $gap['reason']);
        }
        if (count($gaps) > self::SHOWN) {
            $this->line('  ... and ' . (count($gaps) - self::SHOWN) . ' more');
        }
    }
}
