<?php
// Exercises the request path without the framework dev dependencies, as an installed package
// runs it. CI runs it on every PHP version composer.json allows.
declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use AIWAF\AIWAF;
use AIWAF\Core\Paths;
use AIWAF\Core\SqlInjectionPolicy;
use AIWAF\IPBlocker;

$dir = sys_get_temp_dir() . '/aiwaf_smoke_' . bin2hex(random_bytes(4));
putenv('AIWAF_RESOURCE_DIR=' . $dir);
// Removed however the script ends.
register_shutdown_function(static function () use ($dir): void {
    if (!is_dir($dir)) {
        return;
    }
    $items = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($items as $item) {
        $item->isDir() && !$item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
    }
    @rmdir($dir);
});
putenv('AIWAF_STORAGE_BACKEND=memory');
putenv('AIWAF_DISABLE_AI=1');
putenv('AIWAF_PROFILE=monitor');

$failures = [];
$check = static function (bool $ok, string $what) use (&$failures): void {
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n";
    if (!$ok) {
        $failures[] = $what;
    }
};

$check(Paths::resourceDir() === $dir, 'AIWAF_RESOURCE_DIR sets the runtime folder');

$_SERVER = [
    'REMOTE_ADDR' => '203.0.113.9', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/search?q=1%27%20OR%20%271%27%3D%271',
    'QUERY_STRING' => 'q=1%27%20OR%20%271%27%3D%271', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_ACCEPT' => 'text/html',
];
$_GET = ['q' => "1' OR '1'='1"];
$found = SqlInjectionPolicy::inspectDetailed($_SERVER, $_GET, [], '/search', 65536, null);
$check(($found['rule'] ?? '') !== '', 'SQL injection is detected');

AIWAF::protect(); // Monitor profile: logs what it would block and returns.
AIWAF::recordResponse(200, 0.01);
$check(true, 'protect() and recordResponse() run in monitor mode');

IPBlocker::blockIp('198.51.100.1', 'smoke');
$check(IPBlocker::isBlocked('198.51.100.1'), 'the blocklist records an address');

echo $failures === [] ? "Runtime smoke passed on PHP " . PHP_VERSION . "\n" : "Runtime smoke FAILED\n";
exit($failures === [] ? 0 : 1);
