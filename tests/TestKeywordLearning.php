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
 * Learned keywords: the app's own words, exempt keywords, and how many a run learns.
 */
final class TestKeywordLearning extends TestCase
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
}
