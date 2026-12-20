<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\BlockResponses;
use AIWAF\Core\StorageBackend;
use AIWAF\Frameworks\Laravel\AiwafMiddleware;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The Laravel middleware under a long-running worker (Octane), where PHP's globals don't
 * describe the request and exit() would end the worker.
 */
final class TestLaravelMiddleware extends TestCase
{
    protected function tearDown(): void
    {
        putenv('AIWAF_STORAGE_BACKEND');
        StorageBackend::resetMemory();
        AIWAF::resetRequestState();
    }

    public function testTheRequestObjectIsCheckedAndABlockIsAResponse(): void
    {
        putenv('AIWAF_STORAGE_BACKEND=memory');
        $saved = [$_SERVER, $_GET, $_POST];
        $_GET = [];
        $_POST = [];
        $server = ['REMOTE_ADDR' => '203.0.113.72', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_ACCEPT' => 'text/html'];
        $calls = 0;
        $next = static function () use (&$calls): Response {
            $calls++;
            return new Response('ok');
        };
        try {
            $request = Request::create('/search', 'GET', ['q' => "1' UNION SELECT password FROM users --"], [], [], $server);
            $response = (new AiwafMiddleware())->handle($request, $next);
            $this->assertSame(403, $response->getStatusCode());
            $this->assertSame('blocked', json_decode((string) $response->getContent(), true)['error'] ?? null);
            $this->assertSame(0, $calls, 'the app never ran');
            $this->assertSame([$saved[0], [], []], [$_SERVER, $_GET, $_POST], 'globals restored');
            $this->assertNull(BlockResponses::setInterceptor(null), 'interceptor restored');

            $request = Request::create('/search', 'GET', ['q' => 'shoes'], [], [], $server);
            $this->assertSame(200, (new AiwafMiddleware())->handle($request, $next)->getStatusCode());
            $this->assertSame(1, $calls);
        } finally {
            [$_SERVER, $_GET, $_POST] = $saved;
        }
    }
}
