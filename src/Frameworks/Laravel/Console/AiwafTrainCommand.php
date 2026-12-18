<?php

namespace AIWAF\Frameworks\Laravel\Console;

use AIWAF\AIWAF;
use Illuminate\Console\Command;

class AiwafTrainCommand extends Command
{
    protected $signature = 'aiwaf:train {--disable-ai : Train keywords without fitting IsolationForest} {--force-ai : Force AI training regardless of log size}';
    protected $description = 'Train AIWAF IsolationForest anomaly model and dynamic keyword filters';

    public function handle(): int
    {
        $aiwaf = new AIWAF();
        $aiwaf->detectAndTrain((bool) $this->option('disable-ai'), (bool) $this->option('force-ai'));
        $telemetry = AIWAF::getLastTrainingTelemetry();
        $this->info('AIWAF training completed (' . (string) ($telemetry['status'] ?? 'ok') . ').');
        return 0;
    }
}
