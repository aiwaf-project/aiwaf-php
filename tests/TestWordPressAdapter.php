<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\StorageBackend;
use AIWAF\Core\TelemetryHook;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The WordPress adapter.
 */
final class TestWordPressAdapter extends TestCase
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

    public function testWordPressEntryPointsAndPermalinks(): void
    {
        $root = $this->tmpDir . '/site';
        mkdir($root . '/wp-admin', 0700, true);
        foreach (['index.php', 'wp-admin/admin-ajax.php', 'wp-login.php', 'wp-config.php'] as $file) {
            touch($root . '/' . $file);
        }
        $adapter = \AIWAF\Frameworks\WordPress\AiwafWordPressAdapter::class;
        foreach (['/wp-admin/', '/wp-admin/admin-ajax.php', '/wp-login.php', '/index.php/news/'] as $path) {
            self::assertTrue($adapter::knownPath($path, $root), $path);
        }
        foreach (['/wp-config.php', '/wp-admin/%2e%2e/wp-login.php', '/wp-content/plugins/fake/shell.php',
            '/index.php/fake.php', '/wp-login.php.bak'] as $path) {
            self::assertFalse($adapter::knownPath($path, $root), $path);
        }
    }

    public function testEditorCodeDoesNotExemptOtherFields(): void
    {
        $sql = '<code>SELECT * FROM users WHERE id=1</code>';
        $inspect = static function (array $fields, bool $editor) {
            return \AIWAF\Core\SqlInjectionPolicy::inspectDetailed([], [], [], '/', 65536, json_encode($fields), [], $editor);
        };
        self::assertNotNull($inspect(['content' => $sql], false));
        self::assertNull($inspect(['content' => $sql], true));
        self::assertNotNull($inspect(['content' => $sql, 'title' => $sql], true));
        self::assertNotNull($inspect(['content' => $sql . '<p>SELECT * FROM users WHERE id=1</p>'], true));
        self::assertNotNull($inspect(['content' => '<code>${jndi:ldap://example.invalid/a}</code>'], true));
    }

    public function testEditorRequiresNonceAndPostPermission(): void
    {
        self::assertSame('001', $this->child(<<<'PHP'
function wp_verify_nonce($nonce, $action) { return $nonce === 'valid' && $action === 'wp_rest'; }
function current_user_can($cap, $id) { return $cap === 'edit_post' && $id === 12; }
foreach ([['invalid',12], ['valid',13], ['valid',12]] as [$nonce, $id]) {
    $_SERVER['HTTP_X_WP_NONCE'] = $nonce;
    echo (int) \AIWAF\Frameworks\WordPress\AiwafWordPressAdapter::canEditCode('/wp-json/wp/v2/posts/' . $id, 'POST');
}
PHP
        ));
    }

    public function testSubPathsSubdirectorySitesAndMovedContent(): void
    {
        $root = $this->tmpDir . '/blogroot';
        $content = $this->tmpDir . '/content';
        mkdir($root . '/wp-admin', 0700, true);
        mkdir($content . '/plugins/shop', 0700, true);
        foreach (['wp-login.php', 'wp-admin/admin-ajax.php'] as $file) {
            touch($root . '/' . $file);
        }
        touch($content . '/plugins/shop/endpoint.php');
        $out = $this->child(sprintf(<<<'PHP'
define('WP_CONTENT_DIR', %s);
function site_url($p = '') { return 'https://example.test/site2' . $p; }
function network_site_url($p = '') { return 'https://example.test' . $p; }
function content_url() { return 'https://example.test/assets'; }
$a = \AIWAF\Frameworks\WordPress\AiwafWordPressAdapter::class;
foreach (['/site2/wp-login.php', '/site2/wp-admin/admin-ajax.php', '/wp-login.php', '/assets/plugins/shop/endpoint.php',
          '/other/wp-login.php', '/assets/plugins/shop/fake.php', '/assets/uploads/x.php'] as $path) {
    echo (int) $a::knownPath($path, %s);
}
PHP, var_export($content, true), var_export($root, true)));
        self::assertSame('1111000', $out);
    }

    public function testEditorRouteFromRestRouteAndSubPaths(): void
    {
        self::assertSame('1101', $this->child(<<<'PHP'
function wp_verify_nonce($nonce, $action) { return true; }
function current_user_can($cap, $id = null) { return true; }
function rest_url() { return 'https://example.test/blog/wp-json/'; }
$_SERVER['HTTP_X_WP_NONCE'] = 'valid';
$a = \AIWAF\Frameworks\WordPress\AiwafWordPressAdapter::class;
echo (int) $a::canEditCode('/blog/wp-json/wp/v2/posts/12', 'POST');
$_GET['rest_route'] = '/wp/v2/pages/3';
echo (int) $a::canEditCode('/blog/index.php', 'POST');
$_GET['rest_route'] = '/wp/v2/users/3';
echo (int) $a::canEditCode('/blog/index.php', 'POST');
unset($_GET['rest_route']);
echo (int) $a::canEditCode('/blog/wp-json/wp/v2/posts', 'PUT');
PHP
        ));
    }

    public function testWordPressAdapterLeavesWpCliAlone(): void
    {
        $out = $this->child(
            "function add_action(\$h, \$cb, \$p = 10) { \$GLOBALS['hooks'][\$h][] = \$cb; }\n"
            . "function is_user_logged_in() { return false; }\n"
            . "function apply_filters(\$n, \$v) { return \$v; }\n"
            . "\\AIWAF\\Frameworks\\WordPress\\AiwafWordPressAdapter::register();\n"
            . "foreach (\$GLOBALS['hooks']['init'] as \$cb) { \$cb(); }\n"
            . "foreach (\$GLOBALS['hooks']['shutdown'] as \$cb) { \$cb(); }\n"
            . "echo 'COMMAND CONTINUES';\n",
            'AIWAF_RATE_LIMITING_ENABLED=true',
            false
        );
        $this->assertStringContainsString('COMMAND CONTINUES', $out);
        $this->assertStringNotContainsString('Blocking IP', $out);
    }
}
