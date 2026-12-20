<?php

declare(strict_types=1);

use AIWAF\Config;
use AIWAF\Core\Telemetry;
use AIWAF\Core\TelemetryHook;
use AIWAF\DynamicKeywordManager;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Telemetry opt-outs.
 */
final class TestTelemetryConsent extends TestCase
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
}
