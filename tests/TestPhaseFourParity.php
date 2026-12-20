<?php

declare(strict_types=1);

use AIWAF\Core\RegexFailure;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\SqlTokenizer;
use AIWAF\Core\Telemetry;
use AIWAF\Core\RedisConnection;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

final class TestPhaseFourParity extends TestCase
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

    public function testPcreFailureIsNotTreatedAsNoMatch(): void
    {
        $previous = ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '1');
        try {
            $this->expectException(RegexFailure::class);
            SqlTokenizer::classify(str_repeat('a', 100) . '!');
        } finally {
            ini_set('pcre.backtrack_limit', (string) $previous);
        }
    }

    public function testInvalidRedisUrlIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        RedisConnection::connect(new RuntimeConfig([
            'rate_limiting' => ['redis_url' => 'http://localhost:6379'],
        ], null, false));
    }

    public function testRateBackendFailureCanFailOpen(): void
    {
        $driver = new ReflectionProperty(\AIWAF\RateLimiter::class, 'driver');
        $driver->setAccessible(true);
        $oldDriver = $driver->getValue();
        $driver->setValue(null);
        $configured = new ReflectionProperty(\AIWAF\AIWAF::class, 'rateLimiterConfigured');
        $configured->setAccessible(true);
        $oldConfigured = $configured->getValue();
        $configured->setValue(false);
        $config = new RuntimeConfig([
            'rate_limiting' => ['backend' => 'redis', 'redis_url' => 'http://localhost:6379', 'failure_mode' => 'open'],
        ], null, false);
        $configure = new ReflectionMethod(\AIWAF\AIWAF::class, 'configureRateLimiter');
        $configure->setAccessible(true);
        try {
            $configure->invoke(null, $config);
            $unavailable = new ReflectionProperty(\AIWAF\AIWAF::class, 'rateLimiterUnavailable');
            $unavailable->setAccessible(true);
            self::assertTrue($unavailable->getValue());
            self::assertFalse(\AIWAF\RateLimiter::hasDriver());
        } finally {
            $driver->setValue($oldDriver);
            $configured->setValue($oldConfigured);
        }
    }
}
