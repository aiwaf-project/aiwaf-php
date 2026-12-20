<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Laravel's config/aiwaf.php: its settings, their types, and config:cache.
 */
final class TestLaravelConfig extends TestCase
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

    public function testLaravelConfigFileIsRead(): void
    {
        $stub = <<<'PHP'
namespace {
    // A real Laravel application with config('aiwaf') set.
    $app = new \Illuminate\Foundation\Application(sys_get_temp_dir());
    $app->instance('config', new \Illuminate\Config\Repository(['aiwaf' => [
        'rate_limiting' => ['max_requests' => 20, 'backend' => 'db', 'db_path' => ''],
        'exempt_paths' => ['/only-this'],
        'profile' => null,
    ]]));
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
        // The child requires it from its own file.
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

    public function testLaravelConfigCarriesTheKeywordSettings(): void
    {
        $configFile = var_export(dirname(__DIR__) . '/src/Frameworks/Laravel/config/aiwaf.php', true);
        $stub = <<<PHP
namespace {
    \$app = new \Illuminate\Foundation\Application(sys_get_temp_dir());
    \Illuminate\Container\Container::setInstance(\$app);
    \$read = function () {
        \$app = \Illuminate\Container\Container::getInstance();
        \$app->instance('config', new \Illuminate\Config\Repository(['aiwaf' => require {$configFile}]));
        // As with config:cache: the values come from the config, not the environment.
        foreach (['AIWAF_ALLOWED_PATH_KEYWORDS', 'AIWAF_EXEMPT_KEYWORDS', 'AIWAF_DYNAMIC_TOP_N', 'AIWAF_KEYWORD_LEARNING_ENABLED'] as \$name) {
            putenv(\$name);
        }
        \$config = \AIWAF\Config::toRuntimeConfig();
        return [
            'allowed' => \$config->get('ip_keyword_block.allowed_path_keywords'),
            'exempt' => \$config->get('ip_keyword_block.exempt_keywords'),
            'top_n' => (int) \$config->get('ip_keyword_block.dynamic_top_n'),
            'learning' => \$config->get('ip_keyword_block.keyword_learning_enabled'),
            'has_malicious' => in_array('.env', (array) \$config->get('ip_keyword_block.malicious_keywords'), true),
        ];
    };
    // Nothing set: AIWAF's defaults, built-in keyword list included.
    \$unset = \$read();
    putenv('AIWAF_ALLOWED_PATH_KEYWORDS=hackathon, quarterly');
    putenv('AIWAF_EXEMPT_KEYWORDS=x');
    putenv('AIWAF_DYNAMIC_TOP_N=3');
    putenv('AIWAF_KEYWORD_LEARNING_ENABLED=false');
    \$set = \$read();
    echo json_encode(['unset' => \$unset, 'set' => \$set]), "\\n";
}
PHP;
        $stubFile = $this->tmpDir . '/laravel_keywords.php';
        file_put_contents($stubFile, "<?php\n" . $stub);
        $output = $this->runChild('require ' . var_export($stubFile, true) . ';');
        $decoded = json_decode(strtok($output, "\n"), true);
        $this->assertIsArray($decoded, $output);
        $this->assertSame(['allowed' => [], 'exempt' => [], 'top_n' => 10, 'learning' => true, 'has_malicious' => true], $decoded['unset']);
        $this->assertSame(['hackathon', 'quarterly'], $decoded['set']['allowed'], 'a comma list from env() is split');
        $this->assertSame(['x'], $decoded['set']['exempt']);
        $this->assertSame(3, $decoded['set']['top_n']);
        $this->assertFalse($decoded['set']['learning']);
        $this->assertTrue($decoded['set']['has_malicious']);
    }

    public function testNestedLaravelListsReplaceRatherThanMergeByIndex(): void
    {
        $stub = <<<'PHP'
namespace {
    putenv('AIWAF_EXEMPT_KEYWORDS=a,b,c');
    $app = new \Illuminate\Foundation\Application(sys_get_temp_dir());
    $app->instance('config', new \Illuminate\Config\Repository(['aiwaf' => [
        'ip_keyword_block' => ['exempt_keywords' => ['x']],
        'input_sources' => ['openapi_path' => null],
    ]]));
    $config = \AIWAF\Config::toRuntimeConfig();
    echo json_encode([$config->get('ip_keyword_block.exempt_keywords'), $config->get('ip_keyword_block.enabled')]), "\n";
}
PHP;
        $stubFile = $this->tmpDir . '/laravel_lists.php';
        file_put_contents($stubFile, "<?php\n" . $stub);
        $output = $this->runChild('require ' . var_export($stubFile, true) . ';');
        $this->assertSame([['x'], true], json_decode(strtok($output, "\n"), true), $output);
    }

    public function testLaravelStringsBecomeTheTypesTheirVariablesGive(): void
    {
        // Laravel's env() turns only true/false into booleans: "off" and "45" stay strings.
        $got = $this->laravelChild(
            "['rate_limiting' => ['enabled' => 'off', 'max_requests' => '45'], 'logging_middleware' => ['enabled' => 'no']]",
            "['rate' => \$config->get('rate_limiting.enabled'), 'max' => \$config->get('rate_limiting.max_requests'),"
            . " 'log' => \$config->get('logging_middleware.enabled'), 'errors' => \$config->validate()]"
        );
        $this->assertFalse($got['rate'], '"off" turned rate limiting on');
        $this->assertFalse($got['log']);
        $this->assertSame(45, $got['max']);
        $this->assertSame([], array_values(array_filter($got['errors'], static fn(string $e): bool => strpos($e, 'max_requests') !== false)));
    }

    public function testSettingsKeptByConfigCacheStillApply(): void
    {
        // config:cache: .env isn't loaded, so only the values the config kept are there.
        $got = $this->laravelChild(
            "['profile' => 'strict', 'rate_limiting' => ['max_requests' => '100'],"
            . " 'env' => ['AIWAF_RATE_MAX_REQUESTS' => '100', 'AIWAF_SQL_INJECTION_MODE' => 'monitor', 'AIWAF_PAYLOAD_MAX_BYTES' => '2048']]",
            "['max' => \$config->get('rate_limiting.max_requests'), 'sql' => \$config->get('ip_keyword_block.sql_injection_mode'),"
            . " 'payload' => \$config->get('ip_keyword_block.payload_max_bytes'), 'flood' => \$config->get('rate_limiting.flood_threshold')]"
        );
        $this->assertSame(100, $got['max'], 'strict halved a limit that was set');
        $this->assertSame('monitor', $got['sql'], 'a setting from .env was lost after config:cache');
        $this->assertSame(2048, $got['payload']);
        $this->assertSame(20, $got['flood'], 'strict still halves limits nobody set');
    }

    public function testLaravelKeepsAiwafVariablesForConfigCache(): void
    {
        $configFile = var_export(dirname(__DIR__) . '/src/Frameworks/Laravel/config/aiwaf.php', true);
        $output = $this->runChild("putenv('AIWAF_SQL_INJECTION_MODE=monitor'); putenv('OTHER_SECRET=x');"
            . " \$app = new \\Illuminate\\Foundation\\Application(sys_get_temp_dir());"
            . " \$values = require $configFile; echo json_encode(\$values['env']), \"\\n\";");
        $env = json_decode(strtok($output, "\n"), true);
        $this->assertIsArray($env, $output);
        $this->assertSame('monitor', $env['AIWAF_SQL_INJECTION_MODE'] ?? null);
        $this->assertArrayNotHasKey('OTHER_SECRET', $env);
    }

    public function testEveryAiwafVariableReadsTheValuesConfigCacheKept(): void
    {
        $dir = $this->tmpDir . '/kept';
        mkdir($dir);
        putenv('AIWAF_PROXY_HEADER=x-real-ip'); // The process environment still wins.
        try {
            $got = $this->laravelChild(
                "['env' => ['AIWAF_RESOURCE_DIR' => " . var_export($dir, true) . ", 'AIWAF_ACCESS_LOG' => " . var_export($dir . '/none.log', true)
                . ", 'DO_NOT_TRACK' => '1', 'AIWAF_PROXY_HEADER' => 'x-forwarded-for', 'AIWAF_SQL_INJECTION_MODE' => 'monitor']]",
                "(function () { (new \\AIWAF\\AIWAF())->detectAndTrain(true); return ["
                . " 'resource' => \\AIWAF\\Core\\Paths::resourceDir(),"
                . " 'training' => \\AIWAF\\AIWAF::getLastTrainingTelemetry()['status'] ?? null,"
                . " 'consent' => \\AIWAF\\Core\\TelemetryHook::hasConsent(),"
                . " 'proxy' => \\AIWAF\\Core\\Env::get('AIWAF_PROXY_HEADER'),"
                . " 'unset' => \\AIWAF\\Core\\Env::get('AIWAF_NOT_A_SETTING'),"
                . " 'runtime' => (new \\AIWAF\\Core\\RuntimeConfig([], null, true))->get('ip_keyword_block.sql_injection_mode')]; })()"
            );
        } finally {
            putenv('AIWAF_PROXY_HEADER');
        }
        $this->assertSame($dir, $got['resource']);
        $this->assertSame('skipped-no-lines', $got['training'], 'training did not see AIWAF_ACCESS_LOG');
        $this->assertFalse($got['consent'], 'DO_NOT_TRACK from .env was ignored');
        $this->assertSame('x-real-ip', $got['proxy']);
        $this->assertFalse($got['unset']);
        $this->assertSame('monitor', $got['runtime'], 'a RuntimeConfig built directly missed the kept values');
    }

    public function testLaravelConfigLoadsWhereGetenvIsDisabled(): void
    {
        $file = dirname(__DIR__) . '/src/Frameworks/Laravel/config/aiwaf.php';
        $output = $this->runChild("function env(\$n, \$d = null) { return \$_ENV[\$n] ?? \$d; } \$_ENV['AIWAF_PROFILE'] = 'monitor';"
            . " \$c = require " . var_export($file, true) . "; echo json_encode(\$c['env']['AIWAF_PROFILE'] ?? null), \"\\n\"; exit;",
            [], ['-d', 'disable_functions=getenv']);
        $this->assertSame('monitor', json_decode(strtok($output, "\n"), true), $output);
    }

    public function testKeptValuesFollowConfigSetAtRuntime(): void
    {
        $got = $this->laravelChild("['env' => ['AIWAF_PROFILE' => 'strict']]",
            "(function () { \$before = \\AIWAF\\Core\\Env::get('AIWAF_PROFILE'); config()->set('aiwaf.env.AIWAF_PROFILE', 'monitor');"
            . " return [\$before, \\AIWAF\\Core\\Env::get('AIWAF_PROFILE')]; })()");
        $this->assertSame(['strict', 'monitor'], $got);
    }
}
