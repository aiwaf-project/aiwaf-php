<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\Telemetry;
use AIWAF\Core\TelemetryHook;
use AIWAF\DynamicKeywordManager;
use AIWAF\IsolationForest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Anomaly scores and the cutoff that flags them.
 */
final class TestAnomalyScoring extends TestCase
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

    public function testLegacyScoringUsesFullEulerConstant(): void
    {
        $forest = new IsolationForest(1, 256);
        $score = (new ReflectionMethod($forest, 'anomalyScore'));
        $score->setAccessible(true);
        $c = 2.0 * (log(255.0) + 0.5772156649015329) - (2.0 * 255.0 / 256.0);
        $this->assertSame(0.5, $score->invoke($forest, $c));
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
            @unlink($path . '.lock');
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
}
