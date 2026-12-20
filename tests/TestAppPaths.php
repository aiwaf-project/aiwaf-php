<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Relative file settings resolve against the app's root, never the folder PHP runs in.
 */
final class TestAppPaths extends TestCase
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

    public function testRelativeFileSettingsAreUnderTheAppNotTheCurrentFolder(): void
    {
        // Under PHP-FPM the current folder is public/; AIWAF's files must not land there.
        $base = $this->tmpDir . '/app';
        mkdir($base . '/public', 0777, true);
        $got = $this->laravelChild(
            "['env' => ['AIWAF_RESOURCE_DIR' => 'storage/aiwaf', 'AIWAF_FEATURE_LOG' => 'storage/features.csv',"
            . " 'AIWAF_REQUEST_HISTORY_FILE' => 'storage/history.json', 'AIWAF_MODEL_PATH' => '/abs/model.json']]",
            "(function () { chdir(" . var_export($base . '/public', true) . "); return ["
            . " 'resource' => \\AIWAF\\Core\\Paths::resourceDir(),"
            . " 'features' => \\AIWAF\\Core\\Env::path('AIWAF_FEATURE_LOG'),"
            . " 'history' => \\AIWAF\\Core\\RequestHistory::resolveStoragePath(),"
            . " 'model' => \\AIWAF\\Core\\Env::path('AIWAF_MODEL_PATH'),"
            . " 'unset' => \\AIWAF\\Core\\Env::path('AIWAF_ACCESS_LOG')]; })()",
            $base
        );
        $this->assertSame($base . '/storage/aiwaf', $got['resource']);
        $this->assertSame($base . '/storage/features.csv', $got['features']);
        $this->assertSame($base . '/storage/history.json', $got['history']);
        $this->assertSame('/abs/model.json', $got['model']);
        $this->assertFalse($got['unset']);
    }

    public function testConfigPathsAreUnderTheAppRootOutsideLaravelToo(): void
    {
        // Symfony or plain PHP under PHP-FPM: the current folder is public/.
        $root = dirname(__DIR__);
        $public = $this->tmpDir . '/public';
        mkdir($public);
        $output = $this->runChild("chdir(" . var_export($public, true) . "); \$c = \\AIWAF\\Config::toRuntimeConfig();"
            . " echo json_encode([\$c->get('logging_middleware.log_dir'), \$c->get('storage.data_dir')]), \"\\n\"; exit;",
            ['AIWAF_DATA_DIR' => 'var/aiwaf']);
        $this->assertSame([$root . '/aiwaf_logs', $root . '/var/aiwaf'], json_decode(strtok($output, "\n"), true), $output);
    }

    public function testAPolicyOnlyInTheCurrentFolderIsStillFound(): void
    {
        // A source checkout used from another project: the app root is AIWAF's own folder.
        mkdir($this->tmpDir . '/.aiwaf');
        file_put_contents($this->tmpDir . '/.aiwaf/paths.json', '{"routes": {}}');
        $output = $this->runChild("chdir(" . var_export($this->tmpDir, true) . "); \$c = \\AIWAF\\Config::toRuntimeConfig();"
            . " echo json_encode(realpath(\\AIWAF\\Core\\PathManifest::resolvePath((string) \$c->get('manifest_path', \\AIWAF\\Core\\PathManifest::DEFAULT_MANIFEST_PATH)))), \"\\n\"; exit;");
        $this->assertSame(realpath($this->tmpDir . '/.aiwaf/paths.json'), json_decode(strtok($output, "\n"), true), $output);
    }

    public function testLaravelAccessLogsStayOutOfThePublicFolder(): void
    {
        $base = $this->tmpDir . '/app';
        $got = $this->laravelChild("['logging_middleware' => ['log_dir' => 'aiwaf_logs']]",
            "[\$config->get('logging_middleware.log_dir')]", $base);
        $this->assertSame([$base . '/aiwaf_logs'], $got);
    }
}
