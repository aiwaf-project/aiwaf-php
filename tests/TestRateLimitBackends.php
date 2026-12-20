<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RedisConnection;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\StorageBackend;
use AIWAF\RateLimit\ApcuSlidingDriver;
use AIWAF\RateLimit\InMemoryDriver;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Rate limit backends: Redis URLs, failing open or closed, the memory driver and APCu locking.
 * A block or a 503 calls exit(), so scenarios that can end that way run in a child PHP process.
 */
final class TestRateLimitBackends extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
    }

    protected function tearDown(): void
    {
        // Subfolders too: several tests build app, plugin and public folders here.
        if (is_dir($this->tmpDir)) {
            $items = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($this->tmpDir, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($items as $item) {
                $item->isDir() && !$item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
            }
            @rmdir($this->tmpDir);
        }
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        RequestHistory::setStoragePath(null);
        RequestHistory::reset();
        AIWAF::resetRequestState();
        $_SERVER = array_diff_key($_SERVER, ['HTTP_X_FORWARDED_FOR' => 1]);
    }

    /**
     * Runs $body in a fresh PHP process with a plain GET request in $_SERVER and returns its output:
     * "ALLOWED" when protect() let every request through, otherwise the block response.
     *
     * @param array<string, string> $env
     */
    private function runChild(string $body, array $env = [], array $phpOptions = []): string
    {
        $script = $this->tmpDir . '/child_' . bin2hex(random_bytes(4)) . '.php';
        $autoload = var_export(dirname(__DIR__) . '/vendor/autoload.php', true);
        file_put_contents($script, "<?php\n" . <<<PHP
require {$autoload};
\$_SERVER['REMOTE_ADDR'] = '203.0.113.50';
\$_SERVER['REQUEST_METHOD'] = 'GET';
\$_SERVER['REQUEST_URI'] = '/api/search';
\$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0';
\$_SERVER['HTTP_ACCEPT'] = 'text/html';
\$_SERVER['HTTP_ACCEPT_LANGUAGE'] = 'en';
\$_SERVER['HTTP_ACCEPT_ENCODING'] = 'gzip';
\$_GET = [];
\$_POST = [];
PHP . "\n" . $body . "\necho 'ALLOWED';\n");

        $environment = array_merge(getenv(), [
            'AIWAF_STORAGE_BACKEND' => 'memory',
            'AIWAF_DISABLE_AI' => '1',
            'AIWAF_HONEYPOT_ENABLED' => 'false',
            'AIWAF_LOGGING_MIDDLEWARE_ENABLED' => 'false',
            'AIWAF_RATE_LIMIT_BACKEND' => 'memory',
        ], $env);
        $command = array_merge([PHP_BINARY], $phpOptions, [$script]);
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, dirname(__DIR__), $environment);
        $this->assertIsResource($process);
        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);
        return $output;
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

    public function testMonitorProfileLetsRequestsThroughWhenTheBackendFails(): void
    {
        // APCu is unavailable here (not loaded, or disabled for the CLI), so the backend fails to start.
        $env = ['AIWAF_RATE_LIMIT_BACKEND' => 'apcu'];
        $options = ['-d', 'apc.enable_cli=0'];

        $balanced = $this->runChild("\\AIWAF\\AIWAF::protect();", $env + ['AIWAF_PROFILE' => 'balanced'], $options);
        $this->assertStringContainsString('unavailable', strtolower($balanced), 'Balanced fails closed');
        $this->assertStringNotContainsString('ALLOWED', $balanced);

        $monitor = $this->runChild("\\AIWAF\\AIWAF::protect();", $env + ['AIWAF_PROFILE' => 'monitor'], $options);
        $this->assertSame('ALLOWED', trim($monitor), 'Monitor logs the failure and lets the request through');
    }

    public function testMemoryDriverEvictsIdleKeys(): void
    {
        $now = 0.0;
        $driver = new InMemoryDriver(static function () use (&$now): float {
            return $now;
        });
        $driver->increment('idle', 60);
        $now = 90000.0; // More than a day later.
        for ($i = 0; $i < 1000; $i++) {
            $driver->increment('busy', 60);
        }
        $cache = (new \ReflectionProperty(InMemoryDriver::class, 'cache'));
        $cache->setAccessible(true);
        $keys = array_keys($cache->getValue($driver));
        $this->assertSame(['busy'], $keys);
    }

    public function testMemoryBackendWarningIsInDiagnose(): void
    {
        $warnings = \AIWAF\Core\Telemetry::warnings(new \AIWAF\Core\RuntimeConfig(['rate_limiting' => ['backend' => 'memory']]));
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('per PHP process', $warnings[0]);
        $this->assertSame([], \AIWAF\Core\Telemetry::warnings(new \AIWAF\Core\RuntimeConfig(['rate_limiting' => ['backend' => 'db']])));
    }

    public function testApcuUpdatesWaitForTheLock(): void
    {
        if (!function_exists('apcu_enabled') || !apcu_enabled()) {
            $this->markTestSkipped('APCu is not enabled for the CLI (apc.enable_cli=1)');
        }
        $driver = new ApcuSlidingDriver(null, 'aiwaf:test:' . bin2hex(random_bytes(4)) . ':');
        $key = 'client';
        $this->assertSame(1, $driver->increment($key, 60));

        $prefix = (new \ReflectionProperty(ApcuSlidingDriver::class, 'prefix'));
        $prefix->setAccessible(true);
        $lock = $prefix->getValue($driver) . hash('sha256', $key) . ':lock';
        apcu_add($lock, 1, 30); // Another worker holds the lock.
        try {
            $driver->increment($key, 60);
            $this->fail('An update must not proceed while another worker holds the lock');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('Unable to update', $e->getMessage());
        } finally {
            apcu_delete($lock);
        }
        $this->assertSame(2, $driver->increment($key, 60), 'Counting resumes once the lock is free');
    }
}
