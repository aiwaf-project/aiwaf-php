<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\RequestHistory;
use AIWAF\Core\StorageBackend;
use AIWAF\Frameworks\Symfony\AiwafSubscriber;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

require_once __DIR__ . '/../vendor/autoload.php';

#[\AIWAF\Attributes\AiwafExempt('subscriber test')]
final class ExemptPingController
{
    public function ping(): string
    {
        return 'pong';
    }
}

/**
 * The Symfony request and response listeners.
 */
final class TestSymfonySubscriber extends TestCase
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
        $request->attributes->set('_controller', ExemptPingController::class . '::ping');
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

    public function testAWorkerRequestIsCheckedFromTheRequestObjectWithoutExit(): void
    {
        putenv('AIWAF_STORAGE_BACKEND=memory');
        // A worker's own globals say nothing about the request it is handling.
        $saved = [$_SERVER, $_GET, $_POST];
        $_GET = [];
        $_POST = [];
        $kernel = $this->createMock(HttpKernelInterface::class);
        $server = ['REMOTE_ADDR' => '203.0.113.71', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_ACCEPT' => 'text/html'];
        try {
            $request = SymfonyRequest::create('/search', 'GET', ['q' => "1' UNION SELECT password FROM users --"], [], [], $server);
            $event = new RequestEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST);
            (new AiwafSubscriber())->onKernelRequest($event);
            $this->assertNotNull($event->getResponse(), 'the injection in the request object is refused');
            $this->assertSame(403, $event->getResponse()->getStatusCode());
            $this->assertSame([$saved[0], [], []], [$_SERVER, $_GET, $_POST], 'globals restored');
            $this->assertNull(\AIWAF\Core\BlockResponses::setInterceptor(null), 'interceptor restored');

            // The body, under the CLI where php://input holds nothing.
            $request = SymfonyRequest::create('/api/search', 'POST', [], [], [], $server + ['CONTENT_TYPE' => 'application/json'],
                '{"q":"1\' UNION SELECT password FROM users --"}');
            $event = new RequestEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST);
            (new AiwafSubscriber())->onKernelRequest($event);
            $this->assertSame(403, $event->getResponse() ? $event->getResponse()->getStatusCode() : 200);

            $request = SymfonyRequest::create('/search', 'GET', ['q' => 'shoes'], [], [], $server);
            $event = new RequestEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST);
            (new AiwafSubscriber())->onKernelRequest($event);
            $this->assertNull($event->getResponse());
        } finally {
            [$_SERVER, $_GET, $_POST] = $saved;
            putenv('AIWAF_STORAGE_BACKEND');
        }
    }
}
