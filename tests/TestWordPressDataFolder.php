<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Where a WordPress plugin or theme that bundles AIWAF keeps its data.
 */
final class TestWordPressDataFolder extends TestCase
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

    public function testWordPressDataFoldersAreMarkedAndKeptApart(): void
    {
        $make = new \ReflectionMethod(\AIWAF\Core\Paths::class, 'wordPressDataRoot');
        $make->setAccessible(true);
        $content = $this->tmpDir . '/wp-content';
        mkdir($content . '/uploads/aiwaf-000-made-by-someone-else', 0777, true);
        mkdir($this->tmpDir . '/shop');
        mkdir($this->tmpDir . '/forms');
        $shop = $make->invoke(null, $content, $this->tmpDir . '/shop');
        // A folder without AIWAF's mark is never taken, even when it sorts first.
        $this->assertNotSame($content . '/uploads/aiwaf-000-made-by-someone-else', $shop);
        $this->assertSame($shop, $make->invoke(null, $content, $this->tmpDir . '/shop'));
        // Each plugin keeps its own data.
        $this->assertNotSame($shop, $make->invoke(null, $content, $this->tmpDir . '/forms'));
        foreach (['.htaccess', 'web.config', 'index.php'] as $file) {
            $this->assertFileExists($shop . '/' . $file);
        }
        // uploads/ gets an index.php, so a listing doesn't show the folder's name.
        $this->assertFileExists($content . '/uploads/index.php');
        exec('rm -rf ' . escapeshellarg($content));
    }

    public function testADataFolderIsStillFoundAfterTheSiteMoves(): void
    {
        $make = new \ReflectionMethod(\AIWAF\Core\Paths::class, 'wordPressDataRoot');
        $make->setAccessible(true);
        mkdir($this->tmpDir . '/staging/wp-content/plugins/shop', 0777, true);
        $before = $make->invoke(null, $this->tmpDir . '/staging/wp-content', $this->tmpDir . '/staging/wp-content/plugins/shop');
        file_put_contents($before . '/blocklist.json', '{"203.0.113.7":true}');

        // Migrated to another folder: the same data folder, with its blocklist, is used.
        rename($this->tmpDir . '/staging', $this->tmpDir . '/html');
        $after = $make->invoke(null, $this->tmpDir . '/html/wp-content', $this->tmpDir . '/html/wp-content/plugins/shop');
        $this->assertSame(basename($before), basename($after));
        $this->assertFileExists($after . '/blocklist.json');
        // Another plugin on the same site still gets its own.
        mkdir($this->tmpDir . '/html/wp-content/plugins/forms');
        $this->assertNotSame($after, $make->invoke(null, $this->tmpDir . '/html/wp-content', $this->tmpDir . '/html/wp-content/plugins/forms'));

        // Composer at the site root, beside wp-content: found again after a move too, and kept
        // apart from the plugins'.
        $site = $make->invoke(null, $this->tmpDir . '/html/wp-content', $this->tmpDir . '/html');
        $this->assertNotSame($after, $site);
        rename($this->tmpDir . '/html', $this->tmpDir . '/live');
        $moved = $make->invoke(null, $this->tmpDir . '/live/wp-content', $this->tmpDir . '/live');
        $this->assertSame(basename($site), basename($moved));
        $this->assertSame(basename($after), basename($make->invoke(null, $this->tmpDir . '/live/wp-content', $this->tmpDir . '/live/wp-content/plugins/shop')));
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
}
