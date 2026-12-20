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

    public function testWordPressPluginsKeepDataInAPrivateUploadsFolder(): void
    {
        // A plugin that bundles AIWAF: its own folder is served and replaced by every update.
        $root = dirname(__DIR__);
        $content = $this->tmpDir . '/wp-content';
        mkdir($content . '/uploads', 0777, true);
        $wordPress = "define('ABSPATH', " . var_export($root . '/', true) . "); define('WP_CONTENT_DIR', " . var_export($content, true) . ");";
        $ask = " echo json_encode([\\AIWAF\\Core\\Paths::appRoot(), \\AIWAF\\Core\\Paths::resourceDir(), \\AIWAF\\Core\\PathManifest::locate('.aiwaf/paths.json')]), \"\\n\"; exit;";
        $first = json_decode(strtok($this->runChild($wordPress . $ask), "\n"), true);
        $this->assertMatchesRegularExpression('#^' . preg_quote($content, '#') . '/uploads/aiwaf-[0-9a-f]{24}$#', (string) $first[0]);
        $this->assertSame($first[0] . '/aiwaf_data', $first[1]);
        // `aiwaf init` writes the route policy where requests read it.
        $this->assertSame($first[0] . '/.aiwaf/paths.json', $first[2]);
        $this->assertStringContainsString('Require all denied', (string) file_get_contents($first[0] . '/.htaccess'));
        $this->assertFileExists($first[0] . '/index.php');
        // Every later process uses the same folder.
        $this->assertSame($first, json_decode(strtok($this->runChild($wordPress . $ask), "\n"), true));
        $this->assertCount(1, glob($content . '/uploads/aiwaf-*'));

        // WordPress elsewhere: the app root is left alone.
        $output = $this->runChild("define('ABSPATH', " . var_export($this->tmpDir . '/elsewhere/', true) . ");"
            . " echo json_encode(\\AIWAF\\Core\\Paths::appRoot()), \"\\n\"; exit;");
        $this->assertSame($root, json_decode(strtok($output, "\n"), true), $output);
    }

    public function testAnUnwritableUploadsFolderIsReportedNotServed(): void
    {
        $root = dirname(__DIR__);
        $content = $this->tmpDir . '/locked';
        mkdir($content . '/uploads', 0777, true);
        chmod($content . '/uploads', 0555);
        try {
            $output = $this->runChild("define('ABSPATH', " . var_export($root . '/', true) . "); define('WP_CONTENT_DIR', " . var_export($content, true) . ");"
                . " ini_set('error_log', " . var_export($this->tmpDir . '/php.log', true) . ");"
                . " echo json_encode(\\AIWAF\\Core\\Paths::appRoot()), \"\\n\"; exit;");
            $this->assertSame($content . '/uploads/aiwaf', json_decode(strtok($output, "\n"), true), $output);
            $this->assertStringContainsString('Cannot create a data folder', (string) @file_get_contents($this->tmpDir . '/php.log'));
        } finally {
            chmod($content . '/uploads', 0777);
        }
    }

    public function testWordPressPluginsAreFoundWithoutWordPressLoaded(): void
    {
        // `aiwaf init` and other commands don't load WordPress, so ABSPATH isn't defined there.
        $this->assertFalse(defined('ABSPATH'));
        $find = new \ReflectionMethod(\AIWAF\Core\Paths::class, 'wordPressContentDir');
        $find->setAccessible(true);
        $tree = function (string $site, string $wordPress, string $content, string $plugin): string {
            foreach ([$wordPress, $content . '/plugins/' . $plugin, $content . '/themes'] as $dir) {
                @mkdir($this->tmpDir . '/' . $site . '/' . $dir, 0777, true);
            }
            touch($this->tmpDir . '/' . $site . '/' . $wordPress . '/wp-load.php');
            return $this->tmpDir . '/' . $site . '/' . $content;
        };
        $standard = $tree('standard', '.', 'wp-content', 'shop');
        $this->assertSame(realpath($standard), $find->invoke(null, $standard . '/plugins/shop'));
        $bedrock = $tree('bedrock', 'web/wp', 'web/app', 'shop');
        $this->assertSame(realpath($bedrock), $find->invoke(null, $bedrock . '/plugins/shop'));
        // The project folder above Bedrock's web/ isn't served.
        $this->assertNull($find->invoke(null, $this->tmpDir . '/bedrock'));
        // Another CMS with plugins/ and themes/ folders is not WordPress.
        @mkdir($this->tmpDir . '/grav/user/plugins/shop', 0777, true);
        @mkdir($this->tmpDir . '/grav/user/themes', 0777, true);
        $this->assertNull($find->invoke(null, $this->tmpDir . '/grav/user/plugins/shop'));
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

    public function testAutoloadWorksWhereGetenvIsDisabled(): void
    {
        $output = $this->runChild("\$_ENV['AIWAF_PROFILE'] = 'monitor'; echo json_encode(\\AIWAF\\Core\\Env::get('AIWAF_PROFILE')), \"\\n\"; exit;",
            [], ['-d', 'disable_functions=getenv']);
        $this->assertSame('monitor', json_decode(strtok($output, "\n"), true), $output);
    }

    public function testLaravelAccessLogsStayOutOfThePublicFolder(): void
    {
        $base = $this->tmpDir . '/app';
        $got = $this->laravelChild("['logging_middleware' => ['log_dir' => 'aiwaf_logs']]",
            "[\$config->get('logging_middleware.log_dir')]", $base);
        $this->assertSame([$base . '/aiwaf_logs'], $got);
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
