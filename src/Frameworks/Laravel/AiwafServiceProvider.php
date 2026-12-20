<?php

namespace AIWAF\Frameworks\Laravel;

use AIWAF\Config;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\StorageBackend;
use Illuminate\Support\ServiceProvider;

class AiwafServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = __DIR__ . '/config/aiwaf.php';
        if (file_exists($configPath) && method_exists($this, 'mergeConfigFrom')) {
            $this->mergeConfigFrom($configPath, 'aiwaf');
        }

        if ($this->app !== null && method_exists($this->app, 'singleton')) {
            $this->app->singleton(RuntimeConfig::class, static function (): RuntimeConfig {
                return Config::toRuntimeConfig();
            });
            $this->app->singleton(StorageBackend::class, static function ($app): StorageBackend {
                return StorageBackend::fromRuntimeConfig($app->make(RuntimeConfig::class));
            });
        }
    }

    public function boot(): void
    {
        $configPath = __DIR__ . '/config/aiwaf.php';
        if ($this->app !== null && method_exists($this->app, 'bound') && $this->app->bound('router')) {
            $router = $this->app->make('router');
            if (is_object($router) && method_exists($router, 'aliasMiddleware')) {
                $router->aliasMiddleware('aiwaf', AiwafMiddleware::class);
            }
        }

        if ($this->app !== null && method_exists($this->app, 'bound') && $this->app->bound('blade.compiler')) {
            $blade = $this->app->make('blade.compiler');
            if (is_object($blade) && method_exists($blade, 'directive')) {
                // @aiwafHoneypot or @aiwafHoneypot(['class' => 'x']): the field name comes from configuration.
                $blade->directive('aiwafHoneypot', static function (string $expression = ''): string {
                    return '<?php echo \\AIWAF\\HoneypotChecker::renderField(' . (trim($expression) !== '' ? $expression : '[]') . '); ?>';
                });
            }
        }

        $isConsole = $this->app !== null && method_exists($this->app, 'runningInConsole')
            ? (bool) $this->app->runningInConsole()
            : PHP_SAPI === 'cli';

        if ($isConsole) {
            if (file_exists($configPath) && method_exists($this, 'publishes')) {
                $target = ($this->app !== null && method_exists($this->app, 'configPath'))
                    ? $this->app->configPath('aiwaf.php')
                    : getcwd() . '/config/aiwaf.php';
                $this->publishes([$configPath => $target], 'aiwaf-config');
            }

            if (method_exists($this, 'commands')) {
                $this->commands([
                    Console\AiwafAuditCommand::class,
                    Console\AiwafDiagnoseCommand::class,
                    Console\AiwafTrainCommand::class,
                    Console\AiwafInitCommand::class,
                ]);
            }

            if ($this->app !== null && method_exists($this->app, 'bound') && $this->app->bound('config')
                && method_exists($this, 'callAfterResolving')
                && class_exists(\Illuminate\Console\Scheduling\Schedule::class)) {
                $config = $this->app->make('config');
                if (is_object($config) && method_exists($config, 'get') && (bool) $config->get('aiwaf.training.schedule_enabled', false)) {
                    $cron = trim((string) $config->get('aiwaf.training.schedule_cron', '0 3 * * *'));
                    if ($cron === '') {
                        $cron = '0 3 * * *';
                    }
                    $this->callAfterResolving(
                        \Illuminate\Console\Scheduling\Schedule::class,
                        static function (\Illuminate\Console\Scheduling\Schedule $schedule) use ($cron): void {
                            $schedule->command('aiwaf:train')->cron($cron)->withoutOverlapping();
                        }
                    );
                }
            }
        }
    }

    /**
     * @return array<int, class-string>
     */
    public function getArtisanCommandClasses(): array
    {
        return [
            Console\AiwafAuditCommand::class,
            Console\AiwafDiagnoseCommand::class,
            Console\AiwafTrainCommand::class,
            Console\AiwafInitCommand::class,
        ];
    }
}
