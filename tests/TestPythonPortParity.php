<?php

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\Telemetry;
use AIWAF\Core\TelemetryHook;
use AIWAF\DynamicKeywordManager;
use AIWAF\IPBlocker;
use AIWAF\IsolationForest;
use AIWAF\Core\RuntimeConfig;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/** Behavior ported from the Python package: keyword settings, telemetry rules and opt-outs. */
class TestPythonPortParity extends TestCase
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

    private function request(string $path, ?string $ip = null): void
    {
        $_SERVER['REMOTE_ADDR'] = $ip ?? '203.0.113.' . random_int(20, 250);
        $_SERVER['REQUEST_URI'] = $path;
        $_SERVER['REQUEST_METHOD'] = 'GET';
        unset($_SERVER['CONTENT_LENGTH']);
        AIWAF::protect();
    }

    private function ruleCount(string $rule): int
    {
        return Telemetry::getRuntimeRuleCounts()['php:' . $rule] ?? 0;
    }

    public function testExemptKeywordsSettingStopsKeywordBlocks(): void
    {
        DynamicKeywordManager::addKeywords(['quarterly']);
        $this->request('/quarterly/q3');
        $this->assertSame(1, $this->ruleCount('ip_keyword_block'));

        Telemetry::resetRuntimeRuleCounts();
        $this->env('AIWAF_EXEMPT_KEYWORDS', 'quarterly');
        $this->request('/quarterly/q3');
        $this->assertSame(0, $this->ruleCount('ip_keyword_block'));
    }

    public function testAllowedPathKeywordsAndRouteWordsAreTheAppsOwnWords(): void
    {
        // 'hackathon' contains 'hack', so on a path AIWAF doesn't know it looks like an attack.
        Config::$knownPaths = ['/reports'];
        $this->request('/hackathon-2026/register');
        $this->assertSame(1, $this->ruleCount('ip_keyword_block'));

        // A word from one of the app's own routes is the app's.
        Telemetry::resetRuntimeRuleCounts();
        Config::$knownPaths = ['/hackathon'];
        $this->request('/hackathon-2026/register');
        $this->assertSame(0, $this->ruleCount('ip_keyword_block'));

        // So is a word named in the setting.
        Config::$knownPaths = ['/reports'];
        $this->env('AIWAF_ALLOWED_PATH_KEYWORDS', 'hackathon');
        $this->request('/hackathon-2026/register');
        $this->assertSame(0, $this->ruleCount('ip_keyword_block'));
    }

    public function testBlocklistedIpCountsAsBlocklistInMonitorMode(): void
    {
        $this->consentFile = tempnam(sys_get_temp_dir(), 'aiwaf-consent');
        TelemetryHook::saveConsent(true, $this->consentFile);
        TelemetryHook::setConsentFile($this->consentFile);
        $events = [];
        TelemetryHook::setTransport(static function (array $payload) use (&$events): void {
            $events[] = $payload;
        });
        $ip = '203.0.113.' . random_int(20, 250);
        IPBlocker::blockIp($ip, 'test');
        try {
            $this->request('/fine', $ip);
        } finally {
            IPBlocker::unblockIp($ip);
        }
        $this->assertSame(1, $this->ruleCount('blocklist'));
        $rules = array_map(static fn(array $e): string => $e['rule'] . ':' . $e['mode'],
            array_filter($events, static fn(array $e): bool => ($e['event'] ?? '') === 'runtime_rule'));
        $this->assertContains('blocklist:monitor', $rules);
    }

    public function testTelemetryOptOutsWinOverSavedConsent(): void
    {
        $this->consentFile = tempnam(sys_get_temp_dir(), 'aiwaf-consent');
        TelemetryHook::saveConsent(true, $this->consentFile);
        TelemetryHook::setConsentFile($this->consentFile);
        $this->assertTrue(TelemetryHook::hasConsent());

        $this->env('DO_NOT_TRACK', '1');
        $this->assertFalse(TelemetryHook::hasConsent());
        $this->env('DO_NOT_TRACK', '0');
        $this->assertTrue(TelemetryHook::hasConsent());

        $this->env('AIWAF_TELEMETRY', 'off');
        $this->assertFalse(TelemetryHook::hasConsent());
        $this->env('AIWAF_TELEMETRY_ENABLED', '1');
        $this->assertFalse(TelemetryHook::hasConsent());
    }

    public function testLegacyScoringUsesFullEulerConstant(): void
    {
        $forest = new IsolationForest(1, 256);
        $score = (new ReflectionMethod($forest, 'anomalyScore'));
        $score->setAccessible(true);
        $c = 2.0 * (log(255.0) + 0.5772156649015329) - (2.0 * 255.0 / 256.0);
        $this->assertSame(0.5, $score->invoke($forest, $c));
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

    public function testAnomaliesUseTheLearnedCutoffUnlessAThresholdIsSet(): void
    {
        $this->assertNull(Config::toRuntimeConfig()->get('ai_anomaly_threshold'));

        mt_srand(3);
        $rows = [];
        for ($i = 0; $i < 400; $i++) {
            $rows[] = [mt_rand(0, 100) / 100, mt_rand(0, 100) / 100, mt_rand(0, 100) / 100];
        }
        $forest = new IsolationForest();
        $forest->fit($rows, AIWAF::forestTrainingOptions(Config::toRuntimeConfig()));
        $path = tempnam(sys_get_temp_dir(), 'aiwaf-forest');
        try {
            $forest->saveModel($path);
            $loaded = new IsolationForest();
            $loaded->loadModel($path);
        } finally {
            @unlink($path);
        }
        // About 5% of the training rows are past the cutoff, as contamination 0.05 asks.
        $flagged = count(array_filter((array) $loaded->predictLearned($rows), static fn(int $p): bool => $p === -1));
        $this->assertGreaterThanOrEqual(10, $flagged);
        $this->assertLessThanOrEqual(30, $flagged);
        $this->assertSame([-1, 1], $loaded->predictLearned([[40.0, -30.0, 25.0], [0.5, 0.5, 0.5]]));
        $this->assertTrue(AIWAF::isAnomalous($loaded, [40.0, -30.0, 25.0], null));
        $this->assertFalse(AIWAF::isAnomalous($loaded, [0.5, 0.5, 0.5], null));
        // The rows the learned cutoff flags all score below the old fixed 0.65, which would flag none.
        $scores = $loaded->scoreSamples($rows);
        $predictions = (array) $loaded->predictLearned($rows);
        $edge = null;
        foreach ($rows as $i => $row) {
            if ($predictions[$i] === -1 && $scores[$i] <= 0.65) {
                $edge = $row;
                break;
            }
        }
        $this->assertNotNull($edge);
        $this->assertTrue(AIWAF::isAnomalous($loaded, $edge, null));
        $this->assertFalse(AIWAF::isAnomalous($loaded, $edge, 0.65));
        // A fixed threshold decides instead: no score reaches 1.0, and every score is above 0.
        $this->assertFalse(AIWAF::isAnomalous($loaded, [40.0, -30.0, 25.0], 1.0));
        $this->assertTrue(AIWAF::isAnomalous($loaded, [0.5, 0.5, 0.5], 0.0));

        $this->env('AIWAF_AI_ANOMALY_THRESHOLD', '0.72');
        $this->assertSame(0.72, Config::toRuntimeConfig()->get('ai_anomaly_threshold'));
    }

    private function trainOnProbes(): void
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aiwaf_port_' . uniqid('', true);
        mkdir($dir, 0700, true);
        $log = $dir . DIRECTORY_SEPARATOR . 'access.log';
        $lines = [];
        for ($i = 0; $i < 60; $i++) {
            $word = $i % 2 === 0 ? 'xploittest' : 'quarterly';
            $lines[] = sprintf('198.51.100.12 - - [18/Apr/2026:12:00:%02d +0000] "GET /x/../..//%s/config.php?x=union+select HTTP/1.1" 404 123 "-" "UA" response-time=0.250',
                $i % 60, $word);
        }
        file_put_contents($log, implode(PHP_EOL, $lines) . PHP_EOL);
        $this->env('AIWAF_ACCESS_LOG', $log);
        $this->env('AIWAF_MIN_TRAIN_LOGS', '1');
        try {
            (new AIWAF())->detectAndTrain(true, false);
        } finally {
            @unlink($log);
            @rmdir($dir);
        }
    }

    public function testTrainingSkipsTheAppsOwnWords(): void
    {
        DynamicKeywordManager::resetKeywords();
        $this->trainOnProbes();
        $this->assertContains('quarterly', DynamicKeywordManager::getKeywords());

        // An allowed word isn't learned, and one learned before is taken out.
        $this->env('AIWAF_ALLOWED_PATH_KEYWORDS', 'quarterly');
        $this->trainOnProbes();
        $this->assertNotContains('quarterly', DynamicKeywordManager::getKeywords());
        $this->assertContains('xploittest', DynamicKeywordManager::getKeywords());

        // So is an exempt word.
        $this->env('AIWAF_ALLOWED_PATH_KEYWORDS', null);
        DynamicKeywordManager::resetKeywords();
        DynamicKeywordManager::addKeywords(['quarterly']);
        $this->env('AIWAF_EXEMPT_KEYWORDS', 'quarterly');
        $this->trainOnProbes();
        $this->assertNotContains('quarterly', DynamicKeywordManager::getKeywords());

        // And a word from one of the app's routes.
        $this->env('AIWAF_EXEMPT_KEYWORDS', null);
        DynamicKeywordManager::resetKeywords();
        Config::$knownPaths = ['/quarterly'];
        $this->trainOnProbes();
        $this->assertNotContains('quarterly', DynamicKeywordManager::getKeywords());
    }

    public function testDynamicTopNLimitsKeywordsLearnedPerRun(): void
    {
        DynamicKeywordManager::resetKeywords();
        $before = DynamicKeywordManager::getKeywords();
        $this->env('AIWAF_DYNAMIC_TOP_N', '1');
        $this->trainOnProbes();
        // Several words qualify (xploittest, quarterly, union, ...); only one is learned.
        $this->assertCount(1, array_diff(DynamicKeywordManager::getKeywords(), $before));
    }

    public function testExtendedRequestInfoRedactsAndLimitsHeaders(): void
    {
        $_SERVER['HTTP_HOST'] = 'shop.test';
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer secret';
        $_SERVER['HTTP_COOKIE'] = 'session=abc';
        $_SERVER['HTTP_X_LONG'] = str_repeat('a', 600);
        $_SERVER['QUERY_STRING'] = 'page=2';
        $info = AIWAF::extendedRequestInfo(Config::toRuntimeConfig());
        $this->assertSame('[redacted]', $info['headers']['Authorization']);
        $this->assertSame('[redacted]', $info['headers']['Cookie']);
        $this->assertSame(str_repeat('a', 512) . '...(truncated)', $info['headers']['X-Long']);
        $this->assertSame('page=2', $info['query_string']);
        $this->assertSame('shop.test', $info['host']);

        $config = Config::toRuntimeConfig();
        $config->update(['blacklist' => ['max_headers' => 1, 'redact_headers' => ['X-Long']]]);
        $this->assertCount(1, AIWAF::extendedRequestInfo($config)['headers']);
    }

    public function testBlocksSaveRequestHeadersOnlyWhenTurnedOn(): void
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'aiwaf_block_' . uniqid('', true);
        mkdir($dir, 0700, true);
        $script = $dir . DIRECTORY_SEPARATOR . 'block.php';
        file_put_contents($script, '<?php require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ';'
            . '$_SERVER["REMOTE_ADDR"] = "203.0.113.61"; $_SERVER["REQUEST_URI"] = "/.env"; $_SERVER["REQUEST_METHOD"] = "GET";'
            . '$_SERVER["HTTP_AUTHORIZATION"] = "Bearer secret"; AIWAF\AIWAF::protect();');
        $info = function (bool $on, bool $blocking = true) use ($dir, $script): array {
            $env = ['AIWAF_DATA_DIR' => $dir, 'AIWAF_STORAGE_FILE_PATH' => $dir . '/data-' . ($on ? 'on' : 'off') . ($blocking ? '' : '-noblock') . '.json',
                'AIWAF_BLOCKLIST_STORE_EXTENDED_INFO' => $on ? 'true' : 'false', 'AIWAF_PROFILE' => 'balanced',
                'AIWAF_HEADER_VALIDATION_ENABLED' => 'false', 'AIWAF_RATE_LIMITING_ENABLED' => 'false',
                'AIWAF_ENABLE_IP_BLOCKING' => $blocking ? 'true' : 'false', 'PATH' => (string) getenv('PATH')];
            $proc = proc_open([PHP_BINARY, $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
            stream_get_contents($pipes[1]);
            stream_get_contents($pipes[2]);
            proc_close($proc);
            if (!$blocking) {
                return ['json' => (string) @file_get_contents($env['AIWAF_STORAGE_FILE_PATH'])];
            }
            $data = json_decode((string) @file_get_contents($env['AIWAF_STORAGE_FILE_PATH']), true);
            $this->assertIsArray($data, 'the block was not saved');
            $json = json_encode($data);
            $this->assertStringContainsString('203.0.113.61', (string) $json);
            return ['json' => (string) $json];
        };
        try {
            $this->assertStringNotContainsString('"headers"', $info(false)['json']);
            $on = $info(true)['json'];
            $this->assertStringContainsString('"Authorization":"[redacted]"', $on);
            $this->assertStringNotContainsString('Bearer secret', $on);
            // With IP blocking off the request is refused but nothing is blocklisted, as in Python.
            $this->assertStringNotContainsString('203.0.113.61', $info(false, false)['json']);
        } finally {
            array_map('unlink', glob($dir . '/*') ?: []);
            @rmdir($dir);
        }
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
            $this->assertCount(1, glob($dir . '/training_mark_*.txt') ?: [], 'the mark is not beside the model');
            $this->assertSame('no', $run('blocked', '203.0.113.51'));
        } finally {
            $remove($dir);
        }
    }

    public function testCredentialHeadersAndQueryValuesAreAlwaysRedacted(): void
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Bearer secret';
        $_SERVER['HTTP_PROXY_AUTHORIZATION'] = 'Basic abc';
        $_SERVER['HTTP_X_API_KEY'] = 'live-key';
        $_SERVER['HTTP_X_TRACE'] = 'trace-1';
        $_SERVER['HTTP_X_ACCESS_TOKEN'] = 'tok-1';
        $_SERVER['HTTP_X_GOOG_API_KEY'] = 'goog-1';
        $_SERVER['HTTP_ACCEPT'] = 'text/html';
        $_SERVER['QUERY_STRING'] = 'page=2&api_key=live-key&access_token=t0k&jwt=e30';
        $config = Config::toRuntimeConfig();
        // Naming another header adds to the redacted ones rather than replacing them.
        $config->update(['blacklist' => ['redact_headers' => ['X-Trace']]]);
        $info = AIWAF::extendedRequestInfo($config);
        foreach (['Authorization', 'Proxy-Authorization', 'X-Api-Key', 'X-Trace', 'X-Access-Token', 'X-Goog-Api-Key'] as $name) {
            $this->assertSame('[redacted]', $info['headers'][$name], $name);
        }
        $this->assertSame('text/html', $info['headers']['Accept']);
        $this->assertSame('page=2&api_key=[redacted]&access_token=[redacted]&jwt=[redacted]', $info['query_string']);
    }
}
