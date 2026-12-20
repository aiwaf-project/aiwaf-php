<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RouteAttributeResolver;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\TelemetryHook;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

final class OneLineDocblockController
{
    /** @aiwaf-require rate_limit */
    public function show(): void {}

    /**
     * @aiwaf-only rate_limit, honeypot */
    public function list(): void {}

    /** @aiwaf-except uuid-tamper */
    public function edit(): void {}
}

/**
 * Route attributes and docblock tags that choose which checks run.
 */
final class TestRouteAttributes extends TestCase
{
    private string $tmpDir;

    /** @var array<string, mixed> */
    private array $serverBackup;

    /** @var array<string, mixed> */
    private array $getBackup;

    /** @var array<string, mixed> */
    private array $postBackup;

    private const ENV = [
        'AIWAF_RESOURCE_DIR', 'AIWAF_RECORD_INPUTS', 'AIWAF_RECORDED_INPUTS_PATH', 'AIWAF_STORAGE_BACKEND',
        'AIWAF_DATA_DIR', 'AIWAF_PROFILE', 'AIWAF_MODEL_PATH', 'AIWAF_LOGGING_MIDDLEWARE_ENABLED',
        'AIWAF_HEADER_VALIDATION_ENABLED', 'AIWAF_RATE_LIMITING_ENABLED', 'AIWAF_HONEYPOT_ENABLED',
        'AIWAF_UUID_TAMPER_ENABLED', 'AIWAF_AI_ANOMALY_ENABLED', 'AIWAF_IP_KEYWORD_BLOCK_ENABLED',
        'AIWAF_HONEYPOT_FIELD_NAME', 'AIWAF_TELEMETRY_ENABLED', 'AIWAF_TELEMETRY_ENDPOINT',
    ];

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
        $this->serverBackup = $_SERVER;
        $this->getBackup = $_GET;
        $this->postBackup = $_POST;
        StorageBackend::setOverride(null);
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        AIWAF::resetRequestState();
    }

    protected function tearDown(): void
    {
        foreach (self::ENV as $name) {
            putenv($name);
        }
        StorageBackend::setOverride(null);
        StorageBackend::setActiveConfig(null);
        StorageBackend::resetMemory();
        AIWAF::resetRequestState();
        TelemetryHook::reset();
        $_SERVER = $this->serverBackup;
        $_GET = $this->getBackup;
        $_POST = $this->postBackup;
        exec('rm -rf ' . escapeshellarg($this->tmpDir));
    }

    /**
     * Runs $code in a child PHP process (protect() exits when it blocks) and returns its output.
     */
    private function child(string $code, string $env = '', bool $request = true): string
    {
        $script = $this->tmpDir . '/child_' . bin2hex(random_bytes(3)) . '.php';
        $prelude = $request
            ? "\$_SERVER['REMOTE_ADDR'] = '198.51.100.61'; \$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0'; \$_SERVER['HTTP_ACCEPT'] = 'text/html';\n"
            : '';
        $autoload = var_export(dirname(__DIR__) . '/vendor/autoload.php', true);
        $body = $request ? $prelude . $code : $code;
        // Namespaced child code must open with its namespace, so the autoloader goes inside it.
        if (strpos($code, 'namespace ') === 0) {
            $body = preg_replace('/namespace \{ /', "namespace { require $autoload; ", $code, 1);
            file_put_contents($script, "<?php\n" . $body);
        } else {
            file_put_contents($script, "<?php\nrequire $autoload;\n" . $body);
        }
        exec('AIWAF_STORAGE_BACKEND=memory AIWAF_DISABLE_AI=1 AIWAF_RATE_LIMITING_ENABLED=false AIWAF_LOGGING_MIDDLEWARE_ENABLED=false '
            . $env . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1', $out);
        return implode("\n", $out);
    }

    public function testRequireOnAnExemptRouteRunsOnlyTheNamedChecks(): void
    {
        $out = $this->child(
            "\$_SERVER['REQUEST_METHOD'] = 'GET'; \$_SERVER['REQUEST_URI'] = '/orders/create/';\n"
            . "\\AIWAF\\AIWAF::protect(false, ['POST'], ['exempt' => true, 'require' => ['rate_limit']]);\n"
            . "echo 'ALLOWED';\n",
            'AIWAF_HONEYPOT_ENABLED=false AIWAF_HEADER_VALIDATION_ENABLED=false'
        );
        $this->assertStringContainsString('ALLOWED', $out, 'Method validation is not named, so it must stay off on an exempt route.');

        $out = $this->child(
            "\$_SERVER['REQUEST_METHOD'] = 'GET'; \$_SERVER['REQUEST_URI'] = '/orders/create/';\n"
            . "\\AIWAF\\AIWAF::protect(false, ['POST'], []);\n"
            . "echo 'ALLOWED';\n",
            'AIWAF_HONEYPOT_ENABLED=false AIWAF_HEADER_VALIDATION_ENABLED=false'
        );
        $this->assertStringNotContainsString('ALLOWED', $out, 'Control: without the exemption the GET is rejected.');
    }

    public function testOneLineDocblockTagsDoNotIncludeTheCommentEnd(): void
    {
        $resolve = static fn (string $method): array
            => RouteAttributeResolver::resolveController(OneLineDocblockController::class . '::' . $method);

        $this->assertSame(['rate_limit'], $resolve('show')['require']);
        $this->assertSame(['rate_limit', 'honeypot'], $resolve('list')['only']);
        $this->assertSame(['uuid_tamper'], $resolve('edit')['except']);
    }
}
