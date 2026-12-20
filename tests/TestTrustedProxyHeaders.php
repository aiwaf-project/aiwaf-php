<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The client address from the header a trusted proxy sets.
 */
final class TestTrustedProxyHeaders extends TestCase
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
}
