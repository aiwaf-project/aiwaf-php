<?php

declare(strict_types=1);

use AIWAF\Core\PolicyCsvStorage;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The file and CSV stores when several PHP workers change them at once, and when a write fails.
 */
final class TestConcurrentStorage extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
    }

    protected function tearDown(): void
    {
        @chmod($this->tmpDir, 0777);
        exec('rm -rf ' . escapeshellarg($this->tmpDir));
    }

    /** Runs $code in $workers PHP processes at once, each with $worker set to its number. */
    private function runWorkers(int $workers, string $code): void
    {
        $prelude = 'require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ';'
            . '$dir = ' . var_export($this->tmpDir, true) . ';';
        $processes = [];
        for ($i = 0; $i < $workers; $i++) {
            $processes[] = proc_open(
                [PHP_BINARY, '-r', $prelude . '$worker = ' . $i . ';' . $code],
                [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes
            );
            $outputs[] = $pipes;
        }
        foreach ($processes as $i => $process) {
            $out = stream_get_contents($outputs[$i][1]) . stream_get_contents($outputs[$i][2]);
            $this->assertSame(0, proc_close($process), $out);
        }
    }

    public function testTheFileStoreKeepsEveryChangeMadeAtOnce(): void
    {
        $this->runWorkers(8, '$store = new AIWAF\Core\StorageBackend("file", ["file_path" => $dir . "/store.json"]);'
            . 'for ($n = 0; $n < 15; $n++) { $store->addKeyword("w{$worker}k{$n}"); $store->blockIp("198.51.100." . ($worker * 15 + $n), "test"); }');
        $store = new StorageBackend('file', ['file_path' => $this->tmpDir . '/store.json']);
        $this->assertCount(120, $store->readKeywords());
        $this->assertTrue($store->isBlocked('198.51.100.0'));
        $this->assertTrue($store->isBlocked('198.51.100.119'));
        $data = json_decode((string) file_get_contents($this->tmpDir . '/store.json'), true);
        $this->assertCount(120, $data['blacklist']);
        $this->assertSame([], glob($this->tmpDir . '/store.json.tmp.*'), 'no temporary files left behind');
    }

    public function testTheDefaultFileLayoutKeepsEveryChangeMadeAtOnce(): void
    {
        // The default: blocks and keywords in files of their own.
        $options = '["blocked_ips_path" => $dir . "/blocked_ips.json", "keyword_store_path" => $dir . "/keywords.json"]';
        $this->runWorkers(8, '$store = new AIWAF\Core\StorageBackend("file", ' . $options . ');'
            . 'for ($n = 0; $n < 15; $n++) { $store->addKeyword("w{$worker}k{$n}"); $store->blockIp("198.51.100." . ($worker * 15 + $n), "test"); }');
        $store = new StorageBackend('file', ['blocked_ips_path' => $this->tmpDir . '/blocked_ips.json', 'keyword_store_path' => $this->tmpDir . '/keywords.json']);
        $this->assertCount(120, $store->readKeywords());
        $this->assertCount(120, json_decode((string) file_get_contents($this->tmpDir . '/blocked_ips.json'), true));
        $this->assertSame([], glob($this->tmpDir . '/*.tmp.*'), 'no temporary files left behind');
    }

    public function testTheCsvStoreKeepsEveryChangeMadeAtOnce(): void
    {
        $this->runWorkers(8, '$store = new AIWAF\Core\PolicyCsvStorage($dir . "/csv");'
            . 'for ($n = 0; $n < 10; $n++) { $store->blockIp("203.0.113." . ($worker * 10 + $n), "test"); $store->updateExemption("add", "192.0.2." . ($worker * 10 + $n)); }');
        $store = new PolicyCsvStorage($this->tmpDir . '/csv');
        $this->assertCount(80, $store->readBlocklistEntries());
        $this->assertCount(80, $store->readAllowlist());
    }

    public function testAWriteThatFailsLeavesTheStoreAsItWas(): void
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('root can write to a read-only folder');
        }
        $path = $this->tmpDir . '/store.json';
        $store = new StorageBackend('file', ['file_path' => $path]);
        $store->addKeyword('kept');
        $before = file_get_contents($path);
        // A folder the store can't write a new file to, as on a full disk.
        chmod($this->tmpDir, 0555);
        $logged = ini_set('error_log', '/dev/null');
        try {
            $store->addKeyword('lost');
        } finally {
            ini_set('error_log', (string) $logged);
            chmod($this->tmpDir, 0777);
        }
        $this->assertSame($before, file_get_contents($path));
        $this->assertSame([], glob($path . '.tmp.*'));
    }
}
