<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Symfony\Scheduler;

use AIWAF\Core\Env;

/**
 * Opt-in schedule configuration for Symfony Scheduler.
 * Enable with AIWAF_TRAIN_SCHEDULE_ENABLED=true and customize with
 * AIWAF_TRAIN_SCHEDULE_CRON (default: "0 3 * * *").
 */
trait TrainScheduleProviderTrait
{
    public const DEFAULT_CRON = '0 3 * * *';

    public static function isEnabled(): bool
    {
        $raw = Env::get('AIWAF_TRAIN_SCHEDULE_ENABLED');
        if ($raw === false) {
            return false;
        }
        return in_array(strtolower(trim($raw)), ['1', 'true', 'yes', 'on'], true);
    }

    public static function cronExpression(): string
    {
        $raw = Env::get('AIWAF_TRAIN_SCHEDULE_CRON');
        $cron = is_string($raw) ? trim($raw) : '';
        return $cron !== '' ? $cron : self::DEFAULT_CRON;
    }

    /**
     * @return \Symfony\Component\Scheduler\Schedule
     */
    public function getSchedule()
    {
        if (!class_exists(\Symfony\Component\Scheduler\Schedule::class)
            || !class_exists(\Symfony\Component\Scheduler\RecurringMessage::class)) {
            throw new \RuntimeException('symfony/scheduler is required to build the AIWAF training schedule.');
        }

        $schedule = new \Symfony\Component\Scheduler\Schedule();
        if (self::isEnabled()) {
            $schedule->add(
                \Symfony\Component\Scheduler\RecurringMessage::cron(
                    self::cronExpression(),
                    new TrainMessage()
                )
            );
        }
        return $schedule;
    }
}

if (interface_exists(\Symfony\Component\Scheduler\ScheduleProviderInterface::class)) {
    final class TrainScheduleProvider implements \Symfony\Component\Scheduler\ScheduleProviderInterface
    {
        use TrainScheduleProviderTrait;
    }
} else {
    final class TrainScheduleProvider
    {
        use TrainScheduleProviderTrait;
    }
}
