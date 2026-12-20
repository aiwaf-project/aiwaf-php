<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Reading AIWAF_* settings: .env values in $_ENV and $_SERVER, putenv(), empty values, and hosts without getenv().
 */
final class TestEnvironmentSettings extends TestCase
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

    /** Runs $body in a child with a Laravel app whose config('aiwaf') is $aiwaf; returns its JSON line. */
    private function laravelChild(string $aiwaf, string $body, string $base = ''): array
    {
        $base = $base === '' ? 'sys_get_temp_dir()' : var_export($base, true);
        $stubFile = $this->tmpDir . '/laravel_' . bin2hex(random_bytes(3)) . '.php';
        file_put_contents($stubFile, "<?php\nnamespace {\n"
            . "    \$app = new \\Illuminate\\Foundation\\Application($base);\n"
            . "    \\Illuminate\\Container\\Container::setInstance(\$app);\n"
            . "    \$app->instance('config', new \\Illuminate\\Config\\Repository(['aiwaf' => $aiwaf]));\n"
            . "    \$config = \\AIWAF\\Config::toRuntimeConfig();\n"
            . "    echo json_encode($body), \"\\n\";\n}\n");
        $output = $this->runChild('require ' . var_export($stubFile, true) . ';');
        $decoded = json_decode(strtok($output, "\n"), true);
        $this->assertIsArray($decoded, $output);
        return $decoded;
    }

    public function testDotenvValuesInEnvAndServerAreRead(): void
    {
        // Symfony's Dotenv (5+) fills $_ENV and $_SERVER from .env and doesn't call putenv().
        $dir = $this->tmpDir . '/symfony';
        mkdir($dir);
        $output = $this->runChild(
            "\$_ENV['AIWAF_SQL_INJECTION_MODE'] = 'monitor'; \$_SERVER['AIWAF_SQL_INJECTION_MODE'] = 'monitor';"
            . " \$_ENV['AIWAF_RESOURCE_DIR'] = " . var_export($dir, true) . "; \$_SERVER['AIWAF_RESOURCE_DIR'] = \$_ENV['AIWAF_RESOURCE_DIR'];"
            . " \$_ENV['DO_NOT_TRACK'] = '1'; \$_SERVER['DO_NOT_TRACK'] = '1';"
            . " \$_ENV['AIWAF_PROXY_HEADER'] = 'x-forwarded-for'; putenv('AIWAF_PROXY_HEADER=x-real-ip');"
            . " \\AIWAF\\Core\\TelemetryHook::saveConsent(true, " . var_export($dir . '/consent.json', true) . ");"
            . " \\AIWAF\\Core\\TelemetryHook::setConsentFile(" . var_export($dir . '/consent.json', true) . ");"
            . " echo json_encode(['sql' => \\AIWAF\\Config::toRuntimeConfig()->get('ip_keyword_block.sql_injection_mode'),"
            . " 'resource' => \\AIWAF\\Core\\Paths::resourceDir(), 'consent' => \\AIWAF\\Core\\TelemetryHook::hasConsent(),"
            . " 'proxy' => \\AIWAF\\Core\\Env::get('AIWAF_PROXY_HEADER')]), \"\\n\"; exit;"
        );
        $got = json_decode(strtok($output, "\n"), true);
        $this->assertIsArray($got, $output);
        $this->assertSame('monitor', $got['sql'], 'a setting from .env was ignored');
        $this->assertSame($dir, $got['resource']);
        $this->assertFalse($got['consent'], 'DO_NOT_TRACK from .env was ignored');
        $this->assertSame('x-real-ip', $got['proxy'], 'the process environment should win');
    }

    public function testEmptyValuesCountAsUnset(): void
    {
        // AIWAF_RATE_MAX_REQUESTS= (empty) counts as unset in the settings list and the strict check
        // alike: AIWAF's default, halved by strict, rather than a limit of 0.
        $got = $this->laravelChild("['profile' => 'strict', 'env' => ['AIWAF_RATE_MAX_REQUESTS' => '', 'AIWAF_HEADER_EXEMPT_PATHS' => '', 'AIWAF_PAYLOAD_MAX_BYTES' => '2048']]",
            "['env' => \\AIWAF\\Core\\Env::get('AIWAF_RATE_MAX_REQUESTS'), 'max' => \$config->get('rate_limiting.max_requests'),"
            . " 'header_exempt' => \$config->get('header_validation.exempt_paths')]");
        $this->assertSame('', $got['env']);
        $this->assertSame(10, $got['max'], 'an empty value became a limit');
        // An empty list is still a value: it clears the list, as it does from the process environment.
        $this->assertSame([], $got['header_exempt'], 'a kept empty list was dropped');
    }

    public function testPutenvClearsAVariableTheProcessStartedWith(): void
    {
        $output = $this->runChild("putenv('AIWAF_PROXY_HEADER'); \$_ENV['AIWAF_TRUSTED_PROXIES'] = '10.0.0.1';"
            . " echo json_encode([\\AIWAF\\Core\\Env::get('AIWAF_PROXY_HEADER'), \\AIWAF\\Core\\Env::get('AIWAF_TRUSTED_PROXIES'),"
            . " \$_SERVER['AIWAF_PROXY_HEADER'] ?? null]), \"\\n\"; exit;", ['AIWAF_PROXY_HEADER' => 'x-real-ip']);
        $this->assertSame([false, '10.0.0.1', 'x-real-ip'], json_decode(strtok($output, "\n"), true), $output);
    }

    public function testAutoloadWorksWhereGetenvIsDisabled(): void
    {
        $output = $this->runChild("\$_ENV['AIWAF_PROFILE'] = 'monitor'; echo json_encode(\\AIWAF\\Core\\Env::get('AIWAF_PROFILE')), \"\\n\"; exit;",
            [], ['-d', 'disable_functions=getenv']);
        $this->assertSame('monitor', json_decode(strtok($output, "\n"), true), $output);
    }
}
