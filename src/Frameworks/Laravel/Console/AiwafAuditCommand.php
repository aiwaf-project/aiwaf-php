<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\PathManifest;
use AIWAF\Core\Telemetry;
use Illuminate\Console\Command;

class AiwafAuditCommand extends Command
{
    protected $signature = 'aiwaf:audit {path=. : Root path to scan} {--format=text : text, json, or sarif} {--include-tests : Include test directories}';
    protected $description = 'Run static PHP AST injection & input schema audit via AIWAF';

    public function handle(): int
    {
        $path = (string) $this->argument('path');
        $format = strtolower((string) $this->option('format'));
        $report = InjectionAnalysis::analyzePath($path, (bool) $this->option('include-tests'));

        if ($format === 'json') {
            $this->line(InjectionAnalysis::toJson($report));
        } elseif ($format === 'sarif') {
            $this->line(InjectionAnalysis::toSarif($report));
        } else {
            $this->line(InjectionAnalysis::formatReport($report));
        }

        return !empty($report['findings']) ? 1 : 0;
    }
}
