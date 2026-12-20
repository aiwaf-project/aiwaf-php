<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Per-route options: only lists and route rate limits.
 * A block calls exit(), so scenarios that can end that way run in a child PHP process.
 */
final class TestRouteOptions extends TestCase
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
}
