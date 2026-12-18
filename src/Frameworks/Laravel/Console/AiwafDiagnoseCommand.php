<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\Config;
use AIWAF\Core\PathManifest;
use AIWAF\Core\Telemetry;
use AIWAF\Frameworks\Laravel\LiveRoutes;
use Illuminate\Console\Command;

class AiwafDiagnoseCommand extends Command
{
    protected $signature = 'aiwaf:diagnose {--json : Emit JSON diagnostics}';
    protected $description = 'Validate AIWAF runtime configuration, compare the route manifest with Laravel\'s routes, and print storage/backend diagnostics';

    /** At most this many route differences are printed; --json lists them all. */
    private const SHOWN_ROUTES = 20;

    public function handle(): int
    {
        $runtime = Config::toRuntimeConfig();
        $errors = $runtime->validate();
        $routes = $this->routeManifestCheck((string) $runtime->get('manifest_path', PathManifest::DEFAULT_MANIFEST_PATH));
        // An unreadable manifest switches route schemas off just as a stale one leaves routes out.
        $stale = in_array($routes['status'], ['stale', 'unreadable'], true);
        $payload = [
            'profile' => $runtime->get('profile'),
            'storage_backend' => $runtime->get('storage.backend'),
            'rate_limit_backend' => $runtime->get('rate_limiting.backend'),
            'logging_middleware_enabled' => $runtime->get('logging_middleware.enabled'),
            'valid' => $errors === [],
            'errors' => $errors,
            'route_manifest' => $routes,
            'telemetry' => Telemetry::diagnose($runtime),
        ];

        if ((bool) $this->option('json')) {
            $this->line(json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        } else {
            $this->info('AIWAF profile: ' . (string) $payload['profile']);
            $this->line('Storage backend: ' . (string) $payload['storage_backend']);
            $this->line('Rate limit backend: ' . (string) $payload['rate_limit_backend']);
            foreach (Telemetry::warnings($runtime) as $warning) {
                $this->warn($warning);
            }
            $this->printRouteCheck($routes);
            foreach ($errors as $err) {
                $this->error($err);
            }
            if ($errors === [] && !$stale) {
                $this->info('Configuration valid.');
            } elseif ($errors === []) {
                $this->error($routes['status'] === 'unreadable'
                    ? 'Configuration valid, but the route manifest can\'t be read.'
                    : 'Configuration valid, but the route manifest is out of date.');
            }
        }

        // A stale or unreadable manifest fails the command (for CI and deploy checks) but changes nothing at
        // runtime: requests on routes the manifest doesn't match get the general checks.
        return $errors === [] && !$stale ? 0 : 1;
    }

    /**
     * The manifest compared with the routes Laravel serves now.
     *
     * status: current, stale (differences listed), unreadable (the file exists but isn't a
     * manifest AIWAF can load), no_manifest, or no_router / no_routes (nothing to compare with:
     * `aiwaf:init` then reads the route files instead).
     *
     * @return array{status: string, path: string, missing: int, changed: int, removed: int, routes: array<int, array{kind: string, path: string, detail: string}>}
     */
    private function routeManifestCheck(string $manifestPath): array
    {
        $result = ['status' => 'current', 'path' => $manifestPath, 'missing' => 0, 'changed' => 0, 'removed' => 0, 'routes' => []];
        if (!is_file(PathManifest::resolvePath($manifestPath))) {
            $result['status'] = 'no_manifest';
            return $result;
        }
        $manifest = PathManifest::loadManifest($manifestPath);
        if (!is_array($manifest)) {
            $result['status'] = 'unreadable';
            return $result;
        }
        $live = LiveRoutes::fromApplication($this->laravel);
        if ($live === null || $live === []) {
            $result['status'] = $live === null ? 'no_router' : 'no_routes';
            return $result;
        }
        $manifestRoutes = $manifest['routes'] ?? [];
        $issues = PathManifest::compareRoutes(is_array($manifestRoutes) ? $manifestRoutes : [], $live);
        foreach ($issues as $issue) {
            $result[$issue['kind']]++;
        }
        $result['routes'] = $issues;
        if ($issues !== []) {
            $result['status'] = 'stale';
        }
        return $result;
    }

    private function printRouteCheck(array $routes): void
    {
        $path = $routes['path'];
        if ($routes['status'] === 'no_router') {
            $this->warn('Route manifest not checked: no router is bound.');
            return;
        }
        if ($routes['status'] === 'no_routes') {
            $this->warn("Route manifest not checked: Laravel's router lists no routes.");
            return;
        }
        if ($routes['status'] === 'unreadable') {
            $this->error("Route manifest at $path can't be read (not valid JSON, or over 2 MB): route schemas and generated per-route limits are off. Run php artisan aiwaf:init and deploy the new manifest.");
            return;
        }
        if ($routes['status'] === 'no_manifest') {
            $this->warn("No route manifest at $path: route schemas and generated per-route limits are off. Run php artisan aiwaf:init to create it.");
            return;
        }
        if ($routes['status'] === 'current') {
            $this->line("Route manifest: $path matches Laravel's routes.");
            return;
        }
        $counts = [];
        foreach (['missing', 'changed', 'removed'] as $kind) {
            if ($routes[$kind] > 0) {
                $counts[] = $routes[$kind] . ' ' . $kind;
            }
        }
        $this->error("Route manifest out of date: $path differs from Laravel's routes (" . implode(', ', $counts) . ').');
        foreach (array_slice($routes['routes'], 0, self::SHOWN_ROUTES) as $issue) {
            $this->line('  ' . $issue['kind'] . ': ' . $issue['path'] . ($issue['detail'] !== '' ? ' (' . $issue['detail'] . ')' : ''));
        }
        $more = count($routes['routes']) - self::SHOWN_ROUTES;
        if ($more > 0) {
            $this->line("  ... and $more more (--json lists them all)");
        }
        $this->line('Traffic is not blocked for this: routes the manifest lacks, or whose action changed, get the general checks without that route\'s schema or risk rules until the manifest is regenerated.');
        $this->line('Run php artisan aiwaf:init and deploy the new manifest.');
    }
}
