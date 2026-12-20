<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\Telemetry;
use AIWAF\Core\TelemetryHook;
use AIWAF\DynamicKeywordManager;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Training options and which log lines a run judges.
 */
final class TestTrainingRuns extends TestCase
{
    private array $environment = [];

    private array $server;

    private array $knownPaths;

    private array $keywords;

    private ?string $consentFile = null;

    protected function setUp(): void
    {
        $this->server = $_SERVER;
        $this->knownPaths = Config::$knownPaths;
        $this->keywords = DynamicKeywordManager::getKeywords();
        Telemetry::resetRuntimeRuleCounts();
        // Only the keyword check (and the blocklist lookup that goes with it) runs.
        $this->env('AIWAF_PROFILE', 'monitor');
        foreach (['AIWAF_HEADER_VALIDATION_ENABLED', 'AIWAF_RATE_LIMITING_ENABLED', 'AIWAF_HONEYPOT_ENABLED',
            'AIWAF_UUID_TAMPER_ENABLED', 'AIWAF_AI_ANOMALY_ENABLED'] as $name) {
            $this->env($name, 'false');
        }
        foreach (['AIWAF_ALLOWED_PATH_KEYWORDS', 'AIWAF_EXEMPT_KEYWORDS', 'DO_NOT_TRACK', 'AIWAF_TELEMETRY',
            'AIWAF_TELEMETRY_ENABLED', 'AIWAF_DYNAMIC_TOP_N', 'AIWAF_AI_ANOMALY_THRESHOLD', 'AIWAF_AI_N_ESTIMATORS',
            'AIWAF_AI_MAX_SAMPLES', 'AIWAF_AI_CONTAMINATION', 'AIWAF_AI_MAX_FEATURES', 'AIWAF_AI_BOOTSTRAP',
            'AIWAF_AI_RANDOM_STATE'] as $name) {
            $this->env($name, null);
        }
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
        Config::$knownPaths = $this->knownPaths;
        DynamicKeywordManager::resetKeywords();
        DynamicKeywordManager::addKeywords($this->keywords);
        Telemetry::resetRuntimeRuleCounts();
        TelemetryHook::setTransport(null);
        TelemetryHook::setConsentFile(null);
        if ($this->consentFile !== null) {
            @unlink($this->consentFile);
        }
        foreach ($this->environment as $name => $value) {
            if ($value === false) putenv($name);
            else putenv($name . '=' . $value);
        }
    }

    private function env(string $name, ?string $value): void
    {
        if (!array_key_exists($name, $this->environment)) {
            $this->environment[$name] = getenv($name);
        }
        if ($value === null) putenv($name);
        else putenv($name . '=' . $value);
    }

    public function testTrainingOptionsFollowThePythonDefaultsAndSettings(): void
    {
        $this->assertSame(['nEstimators' => 100, 'maxSamples' => 'auto', 'contamination' => 0.05,
            'maxFeatures' => 1.0, 'bootstrap' => false, 'randomState' => 42],
            AIWAF::forestTrainingOptions(Config::toRuntimeConfig()));

        $this->env('AIWAF_AI_N_ESTIMATORS', '60');
        $this->env('AIWAF_AI_MAX_SAMPLES', '0.5');
        $this->env('AIWAF_AI_CONTAMINATION', 'auto');
        $this->env('AIWAF_AI_MAX_FEATURES', '3');
        $this->env('AIWAF_AI_BOOTSTRAP', 'true');
        $this->env('AIWAF_AI_RANDOM_STATE', '7');
        $this->assertSame(['nEstimators' => 60, 'maxSamples' => 0.5, 'contamination' => 'auto',
            'maxFeatures' => 3, 'bootstrap' => true, 'randomState' => 7],
            AIWAF::forestTrainingOptions(Config::toRuntimeConfig()));

        // Values training would reject fall back to the default instead of failing the run.
        $this->env('AIWAF_AI_N_ESTIMATORS', '0');
        $this->env('AIWAF_AI_CONTAMINATION', '0.9');
        $this->env('AIWAF_AI_MAX_SAMPLES', 'lots');
        $options = AIWAF::forestTrainingOptions(Config::toRuntimeConfig());
        $this->assertSame([100, 0.05, 'auto'], [$options['nEstimators'], $options['contamination'], $options['maxSamples']]);
    }

    /**
     * Two real training runs in child processes (training needs 10,000 log lines): exempt IPs are
     * never blocked, and a rerun judges only lines added since the last run.
     */
    public function testTrainingSkipsExemptIpsAndOnlyJudgesNewLines(): void
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aiwaf_train_' . uniqid('', true);
        mkdir($dir, 0700, true);
        $script = $dir . '/run.php';
        file_put_contents($script, '<?php require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ';' . <<<'PHP'
[$_, $mode] = $argv; $ip = $argv[2] ?? '';
$log = getenv('AIWAF_ACCESS_LOG');
$line = fn($ip, $t, $path, $status) => sprintf('%s - - [%s] "GET %s HTTP/1.1" %s 123 "-" "UA" response-time=%s',
    $ip, gmdate('d/M/Y:H:i:s', $t) . ' +0000', $path, $status, $status === '404' ? '0.900' : '0.040');
$attack = function (array $ips, int $start) use ($line): array {
    $out = [];
    foreach ($ips as $a) for ($i = 0; $i < 150; $i++) $out[] = $line($a, $start + intdiv($i, 10), '/.env/shell' . $i . '.bak', '404');
    return $out;
};
$t0 = 1776500000;
if ($mode === 'write') {
    mt_srand(5); $lines = [];
    for ($i = 0; $i < 9800; $i++) $lines[] = $line('198.51.100.' . ($i % 200 + 1), $t0 + $i * 7, '/products/' . mt_rand(1, 500), '200');
    file_put_contents($log, implode("\n", array_merge($lines, $attack(['203.0.113.50', '203.0.113.51'], $t0 + 30000))) . "\n");
} elseif ($mode === 'append') {
    // .53 is in the last second the first run judged; .52 comes later.
    $lines = [];
    for ($i = 0; $i < 150; $i++) $lines[] = $line('203.0.113.53', $t0 + 9799 * 7, '/.env/shell' . $i . '.bak', '404');
    $lines = array_merge($lines, $attack(['203.0.113.52'], $t0 + 90000));
    file_put_contents($log, implode("\n", $lines) . "\n", FILE_APPEND);
} elseif ($mode === 'train') {
    (new AIWAF\AIWAF())->detectAndTrain(false, true);
} elseif ($mode === 'unblock') {
    AIWAF\IPBlocker::unblockIp($ip);
} else {
    echo AIWAF\IPBlocker::isBlocked($ip) ? 'yes' : 'no';
}
PHP
        );
        $env = ['AIWAF_RESOURCE_DIR' => $dir, 'AIWAF_DATA_DIR' => $dir, 'AIWAF_STORAGE_FILE_PATH' => $dir . '/data.json',
            'AIWAF_ACCESS_LOG' => $dir . '/access.log', 'AIWAF_EXEMPT_IPS' => '203.0.113.51', 'AIWAF_MIN_TRAIN_LOGS' => '1',
            'TMPDIR' => $dir . '/tmp', 'PATH' => (string) getenv('PATH')];
        $run = static function (string ...$args) use ($script, $env): string {
            $proc = proc_open(array_merge([PHP_BINARY, $script], $args), [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
            $out = (string) stream_get_contents($pipes[1]);
            stream_get_contents($pipes[2]);
            proc_close($proc);
            return $out;
        };
        $remove = static function (string $path) use (&$remove): void {
            if (is_dir($path) && !is_link($path)) {
                foreach (array_diff(scandir($path) ?: [], ['.', '..']) as $name) {
                    $remove($path . '/' . $name);
                }
                @rmdir($path);
            } else {
                @unlink($path);
            }
        };
        mkdir($dir . '/tmp', 0700);
        try {
            $run('write');
            $run('train');
            $this->assertSame('yes', $run('blocked', '203.0.113.50'));
            $this->assertSame('no', $run('blocked', '203.0.113.51'), 'an exempt IP was blocked');

            // An admin unblocks .50; the next run must not block it again for the same lines, but
            // judges the attack added since.
            $run('unblock', '203.0.113.50');
            // A reboot empties the temp folder; how far training got must survive it.
            $remove($dir . '/tmp');
            mkdir($dir . '/tmp', 0700);
            $run('append');
            $run('train');
            $this->assertSame('no', $run('blocked', '203.0.113.50'), 'old lines were judged again');
            $this->assertSame('yes', $run('blocked', '203.0.113.52'));
            $this->assertSame('yes', $run('blocked', '203.0.113.53'), 'lines in the last judged second were skipped');
            $this->assertFileExists($dir . '/training_evidence.json');
            $this->assertSame('no', $run('blocked', '203.0.113.51'));
        } finally {
            $remove($dir);
        }
    }
}
