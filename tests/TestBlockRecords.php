<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\Telemetry;
use AIWAF\Core\TelemetryHook;
use AIWAF\DynamicKeywordManager;
use AIWAF\IPBlocker;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * What a block saves: blocklist entries in monitor mode, request details, and redaction.
 */
final class TestBlockRecords extends TestCase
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
