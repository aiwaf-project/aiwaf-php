<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use AIWAF\Frameworks\Symfony\AiwafSubscriber;
use AIWAF\RateLimit\ApcuSlidingDriver;
use AIWAF\RateLimit\InMemoryDriver;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

require_once __DIR__ . '/../vendor/autoload.php';

#[\AIWAF\Attributes\AiwafExempt('review fix test')]
final class ReviewFixExemptController
{
    public function ping(): string
    {
        return 'pong';
    }
}

/**
 * Regression tests for the fixes from the code review of the runtime and framework adapters.
 * A block or a 503 calls exit(), so scenarios that can end that way run in a child PHP process.
 */
class TestReviewFixes extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_review_fixes_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->tmpDir);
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

    public function testRouteOnlyOptionAlsoSkipsHeaderValidation(): void
    {
        $noHeaders = "unset(\$_SERVER['HTTP_ACCEPT'], \$_SERVER['HTTP_ACCEPT_LANGUAGE'], \$_SERVER['HTTP_ACCEPT_ENCODING']);\n"
            . "\$_SERVER['HTTP_USER_AGENT'] = '';\n";
        $env = ['AIWAF_RATE_LIMITING_ENABLED' => 'false'];

        $control = $this->runChild($noHeaders . "\\AIWAF\\AIWAF::protect();", $env);
        $this->assertStringNotContainsString('ALLOWED', $control, 'Without route options a request with no headers is blocked');

        $onlyRate = $this->runChild($noHeaders . "\\AIWAF\\AIWAF::protect(false, null, ['only' => ['rate_limit']]);", $env);
        $this->assertSame('ALLOWED', trim($onlyRate), '#[AiwafOnly([\'rate_limit\'])] must skip header validation');

        $except = $this->runChild($noHeaders . "\\AIWAF\\AIWAF::protect(false, null, ['except' => ['header_validation']]);", $env);
        $this->assertSame('ALLOWED', trim($except), '#[AiwafExcept([\'header_validation\'])] must skip header validation');
    }

    public function testSymfonyRequestListenerRunsAfterRoutingAndTheFirewall(): void
    {
        $events = AiwafSubscriber::getSubscribedEvents();
        $priority = $events['kernel.request'][1];
        $this->assertLessThan(8, $priority, 'Must run after the firewall (8)');
        $this->assertLessThan(32, $priority, 'Must run after RouterListener (32)');
    }

    public function testSymfonyRecordsResponsesUnderTheIpProtectChecked(): void
    {
        putenv('AIWAF_STORAGE_BACKEND=memory');
        $server = [
            'REMOTE_ADDR' => '10.0.0.2',
            'HTTP_X_FORWARDED_FOR' => '198.51.100.5',
            'REQUEST_METHOD' => 'GET',
            'REQUEST_URI' => '/health-controller',
        ];
        $_SERVER = array_merge($_SERVER, $server);
        RequestHistory::setStoragePath($this->tmpDir . '/history.json');

        $kernel = $this->createMock(HttpKernelInterface::class);
        $request = SymfonyRequest::create('/health-controller', 'GET', [], [], [], $server);
        $request->attributes->set('_controller', ReviewFixExemptController::class . '::ping');
        $subscriber = new AiwafSubscriber();
        try {
            $subscriber->onKernelRequest(new RequestEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST));
            $subscriber->onKernelResponse(new ResponseEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST,
                new SymfonyResponse('pong', 404)));
        } finally {
            putenv('AIWAF_STORAGE_BACKEND');
        }

        $now = microtime(true);
        $this->assertCount(1, RequestHistory::get('198.51.100.5', $now, 60.0), 'Recorded under the client AIWAF resolved');
        $this->assertCount(0, RequestHistory::get('10.0.0.2', $now, 60.0), 'Not under the proxy Symfony sees');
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

    public function testRouteRateLimitWinsOverABroaderPathRule(): void
    {
        $env = [
            'AIWAF_RATE_KEY_MODE' => 'ip',
            'AIWAF_PATH_RULES' => json_encode([['PREFIX' => '/api', 'RATE_LIMIT' => ['MAX' => 100]]]),
        ];
        $twice = "\\AIWAF\\AIWAF::protect(false, null, ['rate_limit' => ['max_requests' => 1]]);\n"
            . "\\AIWAF\\AIWAF::protect(false, null, ['rate_limit' => ['max_requests' => 1]]);";
        $output = $this->runChild($twice, $env);
        $this->assertStringContainsString('too_many_requests', $output, 'The route allows 1 request, not the /api rule\'s 100');

        $pathRuleOnly = $this->runChild("\\AIWAF\\AIWAF::protect();\n\\AIWAF\\AIWAF::protect();", $env);
        $this->assertSame('ALLOWED', trim($pathRuleOnly), 'Without a route limit the path rule applies');
    }

    public function testLaravelConfigFileIsRead(): void
    {
        $stub = <<<'PHP'
namespace Illuminate\Foundation { class Application {} }
namespace {
    function app() { return null; }
    function config($key = null) {
        return $key === 'aiwaf' ? [
            'rate_limiting' => ['max_requests' => 20, 'backend' => 'db', 'db_path' => ''],
            'exempt_paths' => ['/only-this'],
            'profile' => null,
        ] : null;
    }
    $config = \AIWAF\Config::toRuntimeConfig();
    echo json_encode([
        'max' => $config->get('rate_limiting.max_requests'),
        'backend' => $config->get('rate_limiting.backend'),
        'db_path_kept' => $config->get('rate_limiting.db_path') !== '',
        'exempt' => $config->get('exempt_paths'),
        'profile' => $config->get('profile'),
    ]), "\n";
}
PHP;
        // The stub needs braced namespaces, so it goes in its own file that the child requires.
        $stubFile = $this->tmpDir . '/laravel_stub.php';
        file_put_contents($stubFile, "<?php\n" . $stub);
        $output = $this->runChild('require ' . var_export($stubFile, true) . ';');
        $decoded = json_decode(strtok($output, "\n"), true);
        $this->assertIsArray($decoded, $output);
        $this->assertSame(20, $decoded['max']);
        $this->assertSame('db', $decoded['backend']);
        $this->assertTrue($decoded['db_path_kept'], 'An empty value keeps AIWAF\'s default');
        $this->assertSame(['/only-this'], $decoded['exempt'], 'Lists replace the default');
        $this->assertSame('balanced', $decoded['profile'], 'A null value keeps the default');

        $file = (string) file_get_contents(dirname(__DIR__) . '/src/Frameworks/Laravel/config/aiwaf.php');
        $this->assertStringNotContainsString("env('AIWAF_RATE_LIMIT_BACKEND', 'file')", $file, "'file' is not a rate backend");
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

    /** @dataProvider proxyHeaderCases */
    public function testProxyHeaderNamesTheHeaderTheProxySets(string $mode, ?string $xff, ?string $realIp, string $expected): void
    {
        $server = ['REMOTE_ADDR' => '10.0.0.1'];
        if ($xff !== null) $server['HTTP_X_FORWARDED_FOR'] = $xff;
        if ($realIp !== null) $server['HTTP_X_REAL_IP'] = $realIp;
        putenv('AIWAF_PROXY_HEADER=' . $mode);
        try {
            $this->assertSame($expected, \AIWAF\Core\TrustedProxy::resolve($server, 'default'));
        } finally {
            putenv('AIWAF_PROXY_HEADER');
        }
    }

    public function proxyHeaderCases(): array
    {
        return [
            // nginx that only sets X-Real-IP passes the client's own X-Forwarded-For through.
            'x-real-ip ignores a client X-Forwarded-For' => ['x-real-ip', '8.8.8.8', '203.0.113.5', '203.0.113.5'],
            'x-real-ip without the header uses the peer' => ['x-real-ip', '8.8.8.8', null, '10.0.0.1'],
            // A proxy that only appends X-Forwarded-For passes a client's X-Real-IP through.
            'x-forwarded-for ignores a client X-Real-IP' => ['x-forwarded-for', null, '8.8.8.8', '10.0.0.1'],
            'x-forwarded-for walks the header' => ['x-forwarded-for', '203.0.113.5', '8.8.8.8', '203.0.113.5'],
            'auto keeps the current behavior' => ['auto', '8.8.8.8', '203.0.113.5', '8.8.8.8'],
            'an unknown value falls back to auto' => ['bogus', null, '203.0.113.5', '203.0.113.5'],
        ];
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
