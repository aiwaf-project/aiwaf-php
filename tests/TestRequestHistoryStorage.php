<?php

use AIWAF\AIWAF;
use AIWAF\Config;
use AIWAF\Core\PrivateDir;
use AIWAF\Core\RequestHistory;
use AIWAF\Logger;
use PHPUnit\Framework\TestCase;

class TestRequestHistoryStorage extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aiwaf_hist_test_' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        RequestHistory::setStoragePath($this->dir . '/history.json');
    }

    protected function tearDown(): void
    {
        RequestHistory::reset();
        RequestHistory::setStoragePath(null);
        foreach (glob($this->dir . '/*') ?: [] as $file) @unlink($file);
        @rmdir($this->dir);
        putenv('AIWAF_FEATURE_LOG');
        putenv('AIWAF_STORAGE_BACKEND');
    }

    public function testEachIpHasItsOwnFile(): void
    {
        $now = microtime(true);
        RequestHistory::record('198.51.100.1', '/a', 200, 0.01, $now);
        RequestHistory::record('198.51.100.1', '/b', 404, 0.01, $now);
        RequestHistory::record('198.51.100.2', '/c', 200, 0.01, $now);
        $this->assertCount(2, glob($this->dir . '/history.json.*[0-9a-f]'));
        $this->assertSame(['/a', '/b'], array_column(RequestHistory::get('198.51.100.1', $now), 1));
        $this->assertSame(['/c'], array_column(RequestHistory::get('198.51.100.2', $now), 1));
        $this->assertSame([], RequestHistory::get('198.51.100.3', $now));
    }

    public function testConcurrentRequestsFromOneIpKeepEveryEntry(): void
    {
        $script = $this->dir . '/child.php';
        file_put_contents($script, "<?php\nrequire " . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ";\n"
            . "\\AIWAF\\Core\\RequestHistory::setStoragePath(" . var_export($this->dir . '/history.json', true) . ");\n"
            . "for (\$i = 0; \$i < 20; \$i++) \\AIWAF\\Core\\RequestHistory::record('198.51.100.9', '/p' . \$i, 200, 0.01);\n");
        $procs = [];
        for ($i = 0; $i < 4; $i++) {
            $procs[] = proc_open([PHP_BINARY, $script], [], $pipes);
        }
        foreach ($procs as $proc) proc_close($proc);
        $this->assertCount(80, RequestHistory::get('198.51.100.9'));
    }

    public function testFilesOfIdleIpsAreRemoved(): void
    {
        $now = microtime(true);
        RequestHistory::record('198.51.100.1', '/old', 200, 0.01, $now);
        RequestHistory::record('198.51.100.2', '/new', 200, 0.01, $now);
        [$idle] = glob($this->dir . '/history.json.' . sha1('198.51.100.1'));
        touch($idle, (int) $now - 120);

        // The sweep ran on the first record; the next record runs it once the window has passed.
        touch($this->dir . '/history.json.swept', (int) $now - 120);
        RequestHistory::record('198.51.100.2', '/new', 200, 0.01, $now);
        $this->assertFileDoesNotExist($idle);
        $this->assertFileExists($this->dir . '/history.json.' . sha1('198.51.100.2'));
        $this->assertCount(2, RequestHistory::get('198.51.100.2', $now));
    }

    public function testByDefaultHistoryIsInAFolderOnlyThisUserCanChange(): void
    {
        RequestHistory::setStoragePath(null);
        putenv('AIWAF_STORAGE_BACKEND=file');
        $base = RequestHistory::resolveStoragePath(Config::toRuntimeConfig());
        $folder = PrivateDir::path('history');
        $this->assertSame($folder, dirname((string) $base));
        $this->assertSame('700', substr(sprintf('%o', fileperms($folder)), -3));

        // If others could write to it, the history stays in memory instead.
        chmod($folder, 0770);
        try {
            $this->assertNull(RequestHistory::resolveStoragePath(Config::toRuntimeConfig()));
        } finally {
            chmod($folder, 0700);
        }
    }

    public function testOnWindowsPrivateFoldersAreUsableDespiteTheirModes(): void
    {
        chmod($this->dir, 0777);
        try {
            $this->assertFalse(PrivateDir::isSafe($this->dir), 'On POSIX a folder others can write to is refused.');
            PrivateDir::$windows = true;
            $this->assertTrue(PrivateDir::isSafe($this->dir), 'Windows reports every folder as 0777.');
            $this->assertTrue(PrivateDir::ownedAndClosed($this->dir));
        } finally {
            PrivateDir::$windows = null;
            chmod($this->dir, 0755);
        }
    }

    public function testTheFeatureLogUsesTheStoredHistory(): void
    {
        RequestHistory::setStoragePath(null);
        putenv('AIWAF_STORAGE_BACKEND=file');
        $config = Config::toRuntimeConfig();
        $ip = '198.51.100.' . random_int(100, 250);
        $base = (string) RequestHistory::resolveStoragePath($config);
        $features = $this->dir . '/features.csv';
        $server = $_SERVER;
        try {
            $now = microtime(true);
            for ($i = 0; $i < 3; $i++) {
                RequestHistory::record($ip, '/p' . $i, 200, 0.01, $now, 60.0, $config);
            }
            $_SERVER['REMOTE_ADDR'] = $ip;
            $_SERVER['REQUEST_URI'] = '/page';
            Logger::setLogFile($features);
            Logger::logRequest(200, 0.01);
            $row = str_getcsv(trim((string) file_get_contents($features)), ',', '"', '\\');
            $this->assertSame(4.0, (float) $row[4], 'burst_count counts the 3 stored requests and this one.');
        } finally {
            $_SERVER = $server;
            @unlink($base . '.' . sha1($ip));
        }
    }

    public function testTheOldSharedHistoryFileIsRemoved(): void
    {
        $base = $this->dir . '/0123456789ab';
        RequestHistory::setStoragePath($base);
        $old = rtrim(sys_get_temp_dir(), '/') . '/aiwaf_request_history_0123456789ab.json';
        file_put_contents($old, '{}');
        try {
            RequestHistory::record('198.51.100.1', '/a', 200, 0.01);
            $this->assertFileDoesNotExist($old);
        } finally {
            @unlink($old);
        }
    }

    public function testCopiesAreOnlyPrunedWhenTheirModelCanBeSeen(): void
    {
        $script = $this->dir . '/see.php';
        file_put_contents($script, "<?php\nrequire " . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ";\n"
            . "\$m = new ReflectionMethod(\\AIWAF\\Core\\ModelCache::class, 'canSee'); \$m->setAccessible(true);\n"
            . "foreach ([" . var_export($this->dir . '/m.json', true) . ", '/srv/other-site/m.json', 'resources/m.json'] as \$p)"
            . " echo \$m->invoke(null, \$p) ? 'y' : 'n';\n");
        $basedir = dirname(__DIR__) . PATH_SEPARATOR . $this->dir;
        $out = shell_exec(escapeshellarg(PHP_BINARY) . ' -d open_basedir=' . escapeshellarg($basedir) . ' ' . escapeshellarg($script) . ' 2>&1');
        $this->assertSame('ynn', $out, 'Inside open_basedir: yes; another site\'s folder or a relative path: no.');
    }

    public function testAPassedLogLineCountIsRememberedUntilTheLogIsRotatedOrTruncated(): void
    {
        $log = $this->dir . '/features.csv';
        putenv('AIWAF_FEATURE_LOG=' . $log);
        $check = new ReflectionMethod(AIWAF::class, 'hasMinimumAiLogLines');
        $check->setAccessible(true);
        $required = 5 + random_int(0, 1000000); // A key of its own, so earlier runs don't count.

        file_put_contents($log, str_repeat("1,2,3\n", $required - 1));
        $this->assertFalse($check->invoke(null, $required));
        file_put_contents($log, "1,2,3\n", FILE_APPEND);
        $this->assertTrue($check->invoke(null, $required));

        // Same file, as long and no lines: only the remembered count says yes.
        $size = filesize($log);
        $handle = fopen($log, 'r+');
        fwrite($handle, str_repeat("\n", $size));
        fclose($handle);
        $this->assertTrue($check->invoke(null, $required));

        // Truncated: counted again.
        file_put_contents($log, "1,2,3\n");
        $this->assertFalse($check->invoke(null, $required));

        // Rotated (a new file of the same size): counted again.
        file_put_contents($log, str_repeat("1,2,3\n", $required));
        $this->assertTrue($check->invoke(null, $required));
        file_put_contents($log . '.new', str_repeat("\n", $size));
        rename($log . '.new', $log);
        $this->assertFalse($check->invoke(null, $required));

        @unlink(PrivateDir::path('state') . '/loglines-' . substr(hash('sha256', $log . '|' . $required), 0, 16));
    }

    public function testFailedWriteKeepsThePreviousEntries(): void
    {
        stream_wrapper_register('aiwaffull', FullDiskStream::class);
        try {
            RequestHistory::setStoragePath('aiwaffull://hist/base');
            $now = microtime(true);
            RequestHistory::record('198.51.100.9', '/a', 200, 0.01, $now - 2);
            RequestHistory::record('198.51.100.9', '/b', 200, 0.01, $now - 1);
            $this->assertCount(2, RequestHistory::get('198.51.100.9', $now));

            // The disk fills: the next write stops after a few bytes.
            FullDiskStream::$full = true;
            RequestHistory::record('198.51.100.9', '/c', 200, 0.01, $now);
            $this->assertTrue(FullDiskStream::$failed, 'the write did not fail');
            $paths = array_map(static fn(array $e): string => $e[1], RequestHistory::get('198.51.100.9', $now));
            $this->assertSame(['/a', '/b'], $paths);
        } finally {
            stream_wrapper_unregister('aiwaffull');
            FullDiskStream::$files = [];
            FullDiskStream::$full = false;
            FullDiskStream::$failed = false;
        }
    }
}

/**
 * An in-memory filesystem whose disk can fill up: while $full, a write stores only its first few
 * bytes and reports that, and later writes store nothing. Truncating after that frees the space.
 */
class FullDiskStream
{
    /** @var array<string, string> */
    public static array $files = [];
    public static bool $full = false;
    public static bool $failed = false;
    /** @var resource|null */
    public $context;
    private string $path = '';
    private int $pos = 0;
    private bool $wroteSome = false;

    public function stream_open(string $path, string $mode): bool
    {
        $this->path = $path;
        if (!isset(self::$files[$path])) {
            if ($mode[0] === 'r') return false;
            self::$files[$path] = '';
        }
        if ($mode[0] === 'w') self::$files[$path] = '';
        $this->pos = 0;
        return true;
    }

    public function stream_read(int $count): string
    {
        $chunk = (string) substr(self::$files[$this->path], $this->pos, $count);
        $this->pos += strlen($chunk);
        return $chunk;
    }

    public function stream_write(string $data): int
    {
        if (self::$full) {
            self::$failed = true;
            if ($this->wroteSome) return 0;
            $this->wroteSome = true;
            $data = substr($data, 0, 5);
        }
        $file = self::$files[$this->path];
        self::$files[$this->path] = substr($file, 0, $this->pos) . $data . (string) substr($file, $this->pos + strlen($data));
        $this->pos += strlen($data);
        return strlen($data);
    }

    public function stream_truncate(int $size): bool
    {
        self::$files[$this->path] = substr(str_pad(self::$files[$this->path], $size, "\0"), 0, $size);
        if ($size === 0 && self::$failed) {
            // Truncating the half-written file gives back what the earlier entries used.
            self::$full = false;
        }
        return true;
    }

    public function stream_eof(): bool { return $this->pos >= strlen(self::$files[$this->path]); }
    public function stream_tell(): int { return $this->pos; }
    public function stream_seek(int $offset, int $whence = SEEK_SET): bool
    {
        $this->pos = $whence === SEEK_SET ? $offset : ($whence === SEEK_CUR ? $this->pos + $offset : strlen(self::$files[$this->path]) + $offset);
        return true;
    }
    public function stream_flush(): bool { return true; }
    public function stream_lock(int $operation): bool { return true; }
    public function stream_stat(): array { return ['size' => strlen(self::$files[$this->path]), 'mode' => 0100600]; }
    public function stream_metadata(string $path, int $option, $value): bool { return true; }
    public function url_stat(string $path, int $flags)
    {
        if (isset(self::$files[$path])) return ['size' => strlen(self::$files[$path]), 'mode' => 0100600, 'mtime' => time()];
        return $path === 'aiwaffull://hist' ? ['mode' => 040700] : false;
    }
    public function mkdir(string $path, int $mode, int $options): bool { return true; }
    public function unlink(string $path): bool { unset(self::$files[$path]); return true; }
}
