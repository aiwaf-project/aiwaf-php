<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Symfony\Scheduler;

use AIWAF\AIWAF;

/**
 * Handles TrainMessage by invoking AIWAF::train().
 * Register as a Messenger handler (e.g. with #[AsMessageHandler]) when using
 * Symfony Scheduler.
 */
#[\Symfony\Component\Messenger\Attribute\AsMessageHandler]
final class TrainMessageHandler
{
    /** @var callable */
    private $runner;

    public function __construct(?callable $runner = null)
    {
        $this->runner = $runner ?? static function (?string $logPath): array {
            $waf = new AIWAF();
            $waf->train($logPath);
            return AIWAF::getLastTrainingTelemetry();
        };
    }

    /**
     * @return array<string, mixed>
     */
    public function __invoke(TrainMessage $message): array
    {
        return (array) ($this->runner)($message->logPath);
    }
}
