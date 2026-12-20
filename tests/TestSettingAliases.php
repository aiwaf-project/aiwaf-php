<?php

declare(strict_types=1);

use AIWAF\Config;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\Telemetry;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Setting names: aliases shared with the other runtimes, conflict warnings, and the config-file, disabled-check and method-policy settings.
 */
final class TestSettingAliases extends TestCase
{
    public function testPythonAliasesAndConflictWarning(): void
    {
        $names = [
            'AIWAF_RATE_FLOOD' => '55',
            'AIWAF_MIN_FORM_TIME' => '2.5',
            'AIWAF_HEADER_QUALITY_MIN_SCORE' => '4',
            'AIWAF_GEO_CACHE_SECONDS' => '120',
            'AIWAF_GEO_CACHE_PREFIX' => 'geo:',
            'AIWAF_RATE_CACHE_FAILURE_MODE' => 'open',
            'AIWAF_REDIS_URL' => 'rediss://localhost:6380/2',
            'AIWAF_ALLOWED_METHODS' => 'GET,POST',
            'AIWAF_RATE_FLOOD_THRESHOLD' => '40',
        ];
        $previous = [];
        foreach ($names as $name => $value) {
            $previous[$name] = getenv($name);
            putenv($name . '=' . $value);
        }
        try {
            $config = new RuntimeConfig([], null, true);
            self::assertSame(55, $config->get('rate_limiting.flood_threshold'));
            self::assertSame(2.5, $config->get('honeypot.min_form_time'));
            self::assertSame(4, $config->get('header_validation.quality_threshold'));
            self::assertSame(120, $config->get('geo_block.cache_seconds'));
            self::assertSame('geo:', $config->get('geo_block.cache_prefix'));
            self::assertSame('open', $config->get('rate_limiting.failure_mode'));
            self::assertSame('rediss://localhost:6380/2', $config->get('rate_limiting.redis_url'));
            self::assertSame(['GET', 'POST'], $config->get('method_validation.allowed_methods'));
            self::assertStringContainsString('AIWAF_RATE_FLOOD_THRESHOLD and AIWAF_RATE_FLOOD differ', implode(' ', Telemetry::warnings($config)));
        } finally {
            foreach ($previous as $name => $value) {
                putenv($value === false ? $name : $name . '=' . $value);
            }
        }
    }

    public function testSettingsAliasesFixture(): void
    {
        $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/settings_aliases.json'), true);
        self::assertIsArray($fixture);
        foreach ($fixture as $case) {
            $env = (string) $case['env'];
            $previous = getenv($env);
            putenv($env . '=' . (string) $case['value']);
            try {
                $config = new RuntimeConfig([], null, true);
                self::assertSame(
                    $case['expected'],
                    $config->get((string) $case['key']),
                    'Alias mismatch for ' . $env . ' -> ' . $case['key']
                );
            } finally {
                putenv($previous === false ? $env : $env . '=' . $previous);
            }
        }
    }

    public function testConfigPreservesExemptPathsRequiredHeadersAndStrictAliasOverrides(): void
    {
        $vars = [
            'AIWAF_PROFILE' => 'strict',
            'AIWAF_EXEMPT_PATHS' => '/health,/status',
            'AIWAF_REQUIRED_HEADERS' => 'User-Agent,Accept',
            'AIWAF_RATE_MAX' => '30',
            'AIWAF_RATE_FLOOD' => '70',
        ];
        $previous = [];
        foreach ($vars as $name => $value) {
            $previous[$name] = getenv($name);
            putenv($name . '=' . $value);
        }
        try {
            $config = Config::toRuntimeConfig();
            self::assertSame(['/health', '/status'], $config->get('exempt_paths'));
            self::assertSame(['User-Agent', 'Accept'], $config->get('required_headers'));
            self::assertSame(30, $config->get('rate_limiting.max_requests'));
            self::assertSame(70, $config->get('rate_limiting.flood_threshold'));

            // Empty AIWAF_EXEMPT_PATHS clears exempt_paths instead of falling back to defaults.
            putenv('AIWAF_EXEMPT_PATHS=');
            $cleared = Config::toRuntimeConfig();
            self::assertSame([], $cleared->get('exempt_paths'));
        } finally {
            foreach ($previous as $name => $value) {
                putenv($value === false ? $name : $name . '=' . $value);
            }
        }
    }

    public function testAliasConflictWarningsForNewAliases(): void
    {
        $vars = [
            'AIWAF_RATE_MAX_REQUESTS' => '20',
            'AIWAF_RATE_MAX' => '30',
            'AIWAF_RATE_WINDOW_SECONDS' => '10',
            'AIWAF_RATE_WINDOW' => '25',
            'AIWAF_HONEYPOT_MAX_PAGE_TIME' => '240',
            'AIWAF_MAX_PAGE_TIME' => '120',
            'AIWAF_STORAGE_BACKEND' => 'file',
            'AIWAF_STORAGE_MODE' => 'csv',
        ];
        $previous = [];
        foreach ($vars as $name => $value) {
            $previous[$name] = getenv($name);
            putenv($name . '=' . $value);
        }
        try {
            $config = new RuntimeConfig([], null, true);
            $warnings = implode(' ', Telemetry::warnings($config));
            self::assertSame(30, $config->get('rate_limiting.max_requests'));
            self::assertSame(25, $config->get('rate_limiting.window_seconds'));
            self::assertSame(120.0, $config->get('honeypot.max_page_time'));
            self::assertSame('csv', $config->get('storage.backend'));
            self::assertStringContainsString('AIWAF_RATE_MAX_REQUESTS and AIWAF_RATE_MAX differ', $warnings);
            self::assertStringContainsString('AIWAF_RATE_WINDOW_SECONDS and AIWAF_RATE_WINDOW differ', $warnings);
            self::assertStringContainsString('AIWAF_HONEYPOT_MAX_PAGE_TIME and AIWAF_MAX_PAGE_TIME differ', $warnings);
            self::assertStringContainsString('AIWAF_STORAGE_BACKEND and AIWAF_STORAGE_MODE differ', $warnings);
        } finally {
            foreach ($previous as $name => $value) {
                putenv($value === false ? $name : $name . '=' . $value);
            }
        }
    }

    public function testConfigFileAndDisableMiddlewaresAndMethodPolicySettings(): void
    {
        $tmpBase = (string) tempnam(sys_get_temp_dir(), 'aiwaf_cfg_');
        $tmpFile = $tmpBase . '.json';
        file_put_contents($tmpFile, json_encode([
            'rate_limiting' => ['max_requests' => 42],
            'method_validation' => ['enabled' => false],
            'disabled_middlewares' => ['header_validation'],
        ]));
        $prevFile = getenv('AIWAF_CONFIG_FILE');
        $prevRate = getenv('AIWAF_RATE_MAX');
        try {
            putenv('AIWAF_CONFIG_FILE=' . $tmpFile);
            putenv('AIWAF_RATE_MAX');
            $cfg = Config::toRuntimeConfig();
            self::assertSame(42, $cfg->get('rate_limiting.max_requests'));
            self::assertFalse($cfg->get('method_validation.enabled'));
            self::assertSame(['header_validation'], $cfg->get('disabled_middlewares'));

            // Environment variables still override values from AIWAF_CONFIG_FILE.
            putenv('AIWAF_RATE_MAX=99');
            $override = Config::toRuntimeConfig();
            self::assertSame(99, $override->get('rate_limiting.max_requests'));

            $shouldApply = new ReflectionMethod(\AIWAF\AIWAF::class, 'shouldApplyMiddlewareForPath');
            $shouldApply->setAccessible(true);
            self::assertFalse($shouldApply->invoke(null, '/home', 'header_validation', $cfg));
            self::assertTrue($shouldApply->invoke(null, '/home', 'rate_limiting', $cfg));
        } finally {
            @unlink($tmpFile);
            @unlink($tmpBase);
            putenv($prevFile === false ? 'AIWAF_CONFIG_FILE' : 'AIWAF_CONFIG_FILE=' . $prevFile);
            putenv($prevRate === false ? 'AIWAF_RATE_MAX' : 'AIWAF_RATE_MAX=' . $prevRate);
        }
    }
}
