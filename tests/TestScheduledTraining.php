<?php

declare(strict_types=1);

use AIWAF\Frameworks\Laravel\AiwafServiceProvider;
use AIWAF\Frameworks\Symfony\Scheduler\TrainMessage;
use AIWAF\Frameworks\Symfony\Scheduler\TrainMessageHandler;
use AIWAF\Frameworks\Symfony\Scheduler\TrainScheduleProvider;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Foundation\Application;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Opt-in scheduled retraining in Laravel's scheduler and Symfony Scheduler.
 */
final class TestScheduledTraining extends TestCase
{
    /** @var array<string, string|false> */
    private array $savedEnv = [];

    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
    }

    protected function tearDown(): void
    {
        foreach ($this->savedEnv as $name => $value) {
            putenv($value === false ? $name : $name . '=' . $value);
        }
        exec('rm -rf ' . escapeshellarg($this->tmpDir));
    }

    public function testTheScheduleProviderLoadsAgainstSymfonysInterface(): void
    {
        // symfony/scheduler's interface, as declared since 6.3, ahead of the autoloader.
        $script = $this->tmpDir . '/schedule.php';
        file_put_contents($script, '<?php
namespace Symfony\Component\Scheduler { class Schedule { public array $added = []; public function add(...$m): static { $this->added = array_merge($this->added, $m); return $this; } }
  class RecurringMessage { public static function cron(string $c, object $m): self { return new self(); } }
  interface ScheduleProviderInterface { public function getSchedule(): Schedule; } }
namespace {
require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ';
putenv("AIWAF_TRAIN_SCHEDULE_ENABLED=true");
$provider = new AIWAF\Frameworks\Symfony\Scheduler\TrainScheduleProvider();
$attribute = (new ReflectionClass($provider))->getAttributes()[0] ?? null;
echo json_encode([$provider instanceof Symfony\Component\Scheduler\ScheduleProviderInterface, count($provider->getSchedule()->added),
    $attribute ? [$attribute->getName(), $attribute->getArguments()] : null]), "\n";
}');
        $output = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1');
        $this->assertSame([true, 1, ['Symfony\Component\Scheduler\Attribute\AsSchedule', ['aiwaf']]], json_decode(trim($output), true), $output);
    }

    public function testLaravelSchedulerRegistersTrainCommandOnlyWhenOptedIn(): void
    {
        $tmpDir = sys_get_temp_dir() . '/aiwaf_sched_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/config', 0777, true);
        $previousContainer = \Illuminate\Container\Container::getInstance();
        try {
            $mutex = new class implements \Illuminate\Console\Scheduling\EventMutex {
                public function create(\Illuminate\Console\Scheduling\Event $event) { return true; }
                public function exists(\Illuminate\Console\Scheduling\Event $event) { return false; }
                public function forget(\Illuminate\Console\Scheduling\Event $event) {}
            };

            $schedulingMutex = new class implements \Illuminate\Console\Scheduling\SchedulingMutex {
                public function create(\Illuminate\Console\Scheduling\Event $event, \DateTimeInterface $time) { return true; }
                public function exists(\Illuminate\Console\Scheduling\Event $event, \DateTimeInterface $time) { return false; }
            };

            $app = new Application($tmpDir);
            $app->instance('config', new \Illuminate\Config\Repository());
            $app->instance(\Illuminate\Console\Scheduling\EventMutex::class, $mutex);
            $app->instance(\Illuminate\Console\Scheduling\SchedulingMutex::class, $schedulingMutex);
            $provider = new AiwafServiceProvider($app);
            $provider->register();
            $app->make('config')->set('aiwaf.training.schedule_enabled', false);
            $provider->boot();
            $scheduleOff = new Schedule();
            $app->instance(Schedule::class, $scheduleOff);
            self::assertCount(0, $scheduleOff->events());

            $appOn = new Application($tmpDir);
            $appOn->instance('config', new \Illuminate\Config\Repository());
            $appOn->instance(\Illuminate\Console\Scheduling\EventMutex::class, $mutex);
            $appOn->instance(\Illuminate\Console\Scheduling\SchedulingMutex::class, $schedulingMutex);
            $providerOn = new AiwafServiceProvider($appOn);
            $providerOn->register();
            $appOn->make('config')->set('aiwaf.training.schedule_enabled', true);
            $appOn->make('config')->set('aiwaf.training.schedule_cron', '15 4 * * *');
            $providerOn->boot();
            $scheduleOn = $appOn->make(Schedule::class);
            $events = $scheduleOn->events();
            self::assertCount(1, $events);
            self::assertSame('15 4 * * *', $events[0]->expression);
            self::assertStringContainsString('aiwaf:train', (string) $events[0]->command);
        } finally {
            \Illuminate\Container\Container::setInstance($previousContainer);
            @rmdir($tmpDir . '/config');
            @rmdir($tmpDir);
        }
    }

    public function testSymfonyTrainMessageHandlerAndScheduleSettings(): void
    {
        $seen = null;
        $handler = new TrainMessageHandler(static function (?string $logPath) use (&$seen): array {
            $seen = $logPath;
            return ['status' => 'ok'];
        });
        $result = $handler(new TrainMessage('/var/log/access.log'));
        self::assertSame('/var/log/access.log', $seen);
        self::assertSame(['status' => 'ok'], $result);

        $prevEnabled = getenv('AIWAF_TRAIN_SCHEDULE_ENABLED');
        $prevCron = getenv('AIWAF_TRAIN_SCHEDULE_CRON');
        try {
            putenv('AIWAF_TRAIN_SCHEDULE_ENABLED=false');
            putenv('AIWAF_TRAIN_SCHEDULE_CRON');
            self::assertFalse(TrainScheduleProvider::isEnabled());
            self::assertSame('0 3 * * *', TrainScheduleProvider::cronExpression());

            putenv('AIWAF_TRAIN_SCHEDULE_ENABLED=true');
            putenv('AIWAF_TRAIN_SCHEDULE_CRON=30 2 * * *');
            self::assertTrue(TrainScheduleProvider::isEnabled());
            self::assertSame('30 2 * * *', TrainScheduleProvider::cronExpression());
        } finally {
            putenv($prevEnabled === false ? 'AIWAF_TRAIN_SCHEDULE_ENABLED' : 'AIWAF_TRAIN_SCHEDULE_ENABLED=' . $prevEnabled);
            putenv($prevCron === false ? 'AIWAF_TRAIN_SCHEDULE_CRON' : 'AIWAF_TRAIN_SCHEDULE_CRON=' . $prevCron);
        }
    }
}
