<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\Telemetry;
use Illuminate\Console\Command;

class AiwafDiagnoseCommand extends Command
{
    protected $signature = 'aiwaf:diagnose {--json : Emit JSON diagnostics}';
    protected $description = 'Validate AIWAF runtime configuration and print storage/backend diagnostics';

    public function handle(): int
    {
        $runtime = Config::toRuntimeConfig();
        $errors = $runtime->validate();
        $payload = [
            'profile' => $runtime->get('profile'),
            'storage_backend' => $runtime->get('storage.backend'),
            'rate_limit_backend' => $runtime->get('rate_limiting.backend'),
            'logging_middleware_enabled' => $runtime->get('logging_middleware.enabled'),
            'valid' => $errors === [],
            'errors' => $errors,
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
            if ($errors !== []) {
                foreach ($errors as $err) {
                    $this->error($err);
                }
            } else {
                $this->info('Configuration valid.');
            }
        }

        return $errors === [] ? 0 : 1;
    }
}
