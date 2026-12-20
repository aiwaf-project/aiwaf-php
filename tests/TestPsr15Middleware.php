<?php

declare(strict_types=1);

use AIWAF\Core\BlockResponses;
use AIWAF\Core\MultipartPolicy;
use AIWAF\Frameworks\Psr15\AiwafMiddleware;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\PumpStream;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\ServerRequest;
use GuzzleHttp\Psr7\UploadedFile;
use GuzzleHttp\Psr7\Utils as Psr7Utils;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Message\UriInterface;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The PSR-15 middleware: blocks become PSR-7 responses, and the request's address, body and uploads are passed to the checks as PHP-FPM would.
 */
final class TestPsr15Middleware extends TestCase
{
    /** @var array<string, string|false> */
    private array $savedEnv = [];

    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/aiwaf_test_' . bin2hex(random_bytes(4));
        mkdir($this->tmpDir, 0777, true);
    }

    protected function tearDown(): void
    {
        foreach ($this->savedEnv as $name => $value) {
            putenv($value === false ? $name : $name . '=' . $value);
        }
        exec('rm -rf ' . escapeshellarg($this->tmpDir));
    }

    private function env(string $name, ?string $value): void
    {
        if (!array_key_exists($name, $this->savedEnv)) {
            $this->savedEnv[$name] = getenv($name);
        }
        putenv($value === null ? $name : $name . '=' . $value);
    }

    private static function call(string $method, ...$args)
    {
        $reflection = new ReflectionMethod(AiwafMiddleware::class, $method);
        $reflection->setAccessible(true);
        return $reflection->isStatic() ? $reflection->invokeArgs(null, $args) : $reflection->invokeArgs($args[0], array_slice($args, 1));
    }

    /** A handler that keeps the request it was given. */
    private function handler(?ServerRequestInterface &$seen): object
    {
        return new class($seen) {
            /** @var ServerRequestInterface|null */
            private $seen;

            public function __construct(?ServerRequestInterface &$seen)
            {
                $this->seen = &$seen;
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->seen = $request;
                return new Response(200, [], 'ok');
            }
        };
    }

    private static function request(string $method, string $ip, $body = '', array $headers = []): ServerRequest
    {
        return new ServerRequest($method, 'https://example.test/orders', $headers + [
            'User-Agent' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36',
            'Accept' => 'text/html,application/json',
            'Accept-Language' => 'en-US,en;q=0.9',
            'Accept-Encoding' => 'gzip, deflate',
        ], $body, '1.1', ['REMOTE_ADDR' => $ip]);
    }

    public function testARequestWithoutAClientAddressIsNotTreatedAsLocalhost(): void
    {
        // A worker's own $_SERVER has no client address either.
        $request = new ServerRequest('GET', 'https://example.test/');
        $server = self::call('buildServer', $request, '/', 'GET', '', ['SCRIPT_NAME' => 'worker.php']);
        $this->assertArrayNotHasKey('REMOTE_ADDR', $server);
    }

    public function testANonSeekableBodyReachesTheHandlerWhole(): void
    {
        $factory = new HttpFactory();
        $middleware = new AiwafMiddleware($factory, $factory);
        $body = '{"name":"' . str_repeat('a', 200) . '"}';
        $pump = static function () use ($body) {
            static $sent = false;
            if ($sent) {
                return false;
            }
            $sent = true;
            return $body;
        };
        $request = self::request('POST', '127.0.0.1', new PumpStream($pump), ['Content-Type' => 'application/json']);
        $this->assertFalse($request->getBody()->isSeekable());
        $seen = null;
        $response = $middleware->process($request, $this->handler($seen));
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame($body, (string) $seen->getBody());
    }

    public function testOnlyTheBytesTheChecksNeedAreRead(): void
    {
        $chunks = str_split(str_repeat('x', 100), 7);
        $request = self::request('POST', '127.0.0.1', new PumpStream(static function () use (&$chunks) {
            return $chunks === [] ? false : array_shift($chunks);
        }));
        [$read, $passed] = self::call('readBody', $request, 11);
        $this->assertSame(str_repeat('x', 11), $read);
        // The rest is still in the original stream, read only when the app asks for it.
        $this->assertGreaterThan(10, count($chunks));
        $this->assertInstanceOf(\AIWAF\Frameworks\Psr15\PrefixedStream::class, $passed->getBody());
        $this->assertSame(str_repeat('x', 100), (string) $passed->getBody());

        // Seekable: read in part, then rewound for the handler.
        $seekable = self::request('POST', '127.0.0.1', str_repeat('y', 50));
        [$read, $passed] = self::call('readBody', $seekable, 11);
        $this->assertSame(str_repeat('y', 11), $read);
        $this->assertSame(str_repeat('y', 50), $passed->getBody()->getContents());
    }

    public function testAPartlyReadBodyKeepsItsSizeAndDetachesWhole(): void
    {
        $make = static function (): ServerRequest {
            $chunks = str_split(str_repeat('a', 40) . str_repeat('b', 60), 9);
            return self::request('POST', '127.0.0.1', new PumpStream(static function () use (&$chunks) {
                return $chunks === [] ? false : array_shift($chunks);
            }, ['size' => 100]));
        };
        [, $passed] = self::call('readBody', $make(), 41);
        // The original stream's size already counts the bytes AIWAF read.
        $this->assertSame(100, $passed->getBody()->getSize());

        [, $passed] = self::call('readBody', $make(), 41);
        $resource = $passed->getBody()->detach();
        $this->assertIsResource($resource);
        $this->assertSame(str_repeat('a', 40) . str_repeat('b', 60), stream_get_contents($resource));
        fclose($resource);
    }

    public function testDetachingRefusesToHandOnACutBody(): void
    {
        $chunks = str_split(str_repeat('c', 100), 10);
        $rest = new PumpStream(static function () use (&$chunks) {
            return $chunks === [] ? false : array_shift($chunks);
        });
        $stream = new \AIWAF\Frameworks\Psr15\PrefixedStream('', $rest);
        $writeAll = new \ReflectionMethod(\AIWAF\Frameworks\Psr15\PrefixedStream::class, 'writeAll');
        $writeAll->setAccessible(true);
        // A resource that takes no writes, as a full disk would.
        $full = fopen('php://memory', 'rb');
        try {
            $writeAll->invoke(null, $full, 'data');
            $this->fail('A short write should throw.');
        } catch (RuntimeException $e) {
            $this->assertStringContainsString('temp folder may be full', $e->getMessage());
        }
        $copy = $stream->detach();
        $this->assertSame(str_repeat('c', 100), stream_get_contents($copy));
        fclose($copy);
    }

    public function testABodyThatCannotBeReadHereIsPassedOnUninspected(): void
    {
        // Like ReactPHP's streaming body: readable, but read() throws.
        $streaming = new class (Psr7Utils::streamFor('')) implements \Psr\Http\Message\StreamInterface {
            use \GuzzleHttp\Psr7\StreamDecoratorTrait;
            public function isSeekable(): bool { return false; }
            public function eof(): bool { return false; }
            public function read($length): string { throw new \BadMethodCallException('Not supported'); }
        };
        $request = self::request('POST', '203.0.113.81', $streaming, ['Content-Type' => 'application/json']);
        [$read, $passed] = self::call('readBody', $request, 11);
        $this->assertNull($read);
        $this->assertSame($streaming, $passed->getBody());

        $factory = new HttpFactory();
        $response = (new AiwafMiddleware($factory, $factory))->process($request, $this->handler($seen));
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
        $this->assertSame($streaming, $seen->getBody());
    }

    public function testANonIpPeerIsTreatedAsAnUnknownClient(): void
    {
        $this->env('AIWAF_STORAGE_BACKEND', 'memory');
        \AIWAF\Core\StorageBackend::resetMemory();
        try {
            $factory = new HttpFactory();
            $socket = static function (string $path): ServerRequest {
                return new ServerRequest('GET', 'https://example.test' . $path, [
                    'User-Agent' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36',
                    'Accept' => 'text/html', 'Accept-Language' => 'en-US', 'Accept-Encoding' => 'gzip',
                ], '', '1.1', ['REMOTE_ADDR' => 'unix:/run/app.sock']);
            };
            $response = (new AiwafMiddleware($factory, $factory))->process($socket('/.env'), $this->handler($seen));
            $this->assertSame(403, $response->getStatusCode());
            $this->assertFalse(\AIWAF\IPBlocker::isBlocked('unix:/run/app.sock'));
            $response = (new AiwafMiddleware($factory, $factory))->process($socket('/search'), $this->handler($seen));
            $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
        } finally {
            \AIWAF\Core\StorageBackend::resetMemory();
        }
    }

    public function testALargeStreamedBodyIsNeverHeldInMemory(): void
    {
        // 64 MB, streamed: the checks read a little over the 1 MB limit and refuse it.
        $sent = 0;
        $chunk = str_repeat('z', 1 << 20);
        $body = new PumpStream(static function () use (&$sent, $chunk) {
            if ($sent >= 64) {
                return false;
            }
            $sent++;
            return $chunk;
        });
        $request = self::request('POST', '203.0.113.79', $body, ['Content-Type' => 'application/octet-stream']);
        $factory = new HttpFactory();
        $before = memory_get_usage();
        $response = (new AiwafMiddleware($factory, $factory))->process($request, $this->handler($seen));
        $this->assertSame(413, $response->getStatusCode(), (string) $response->getBody());
        $this->assertLessThan(8, $sent, 'chunks pulled from the client');
        $this->assertLessThan(16 << 20, memory_get_usage() - $before);
    }

    public function testGlobalsAndUploadCopiesAreRestoredWhenAResolverThrows(): void
    {
        $server = $_SERVER;
        $before = glob(sys_get_temp_dir() . '/aiwaf_upload_*') ?: [];
        $factory = new HttpFactory();
        $middleware = new AiwafMiddleware($factory, $factory, null, static function (): array {
            throw new RuntimeException('no such route');
        });
        $request = self::request('POST', '203.0.113.80', '', ['Authorization' => 'Bearer secret-token'])
            ->withUploadedFiles(['a' => new UploadedFile(Psr7Utils::streamFor('hello'), 5, UPLOAD_ERR_OK, 'a.txt', 'text/plain')]);
        try {
            $middleware->process($request, $this->handler($seen));
            $this->fail('The resolver\'s exception should reach the app.');
        } catch (RuntimeException $e) {
            $this->assertSame('no such route', $e->getMessage());
        }
        $this->assertSame($server, $_SERVER);
        $this->assertArrayNotHasKey('HTTP_AUTHORIZATION', $_SERVER);
        $this->assertSame([], $_FILES);
        $this->assertSame($before, glob(sys_get_temp_dir() . '/aiwaf_upload_*') ?: []);
    }

    public function testWithoutAClientAddressContentChecksRunButNobodyIsBlocklisted(): void
    {
        $this->env('AIWAF_STORAGE_BACKEND', 'memory');
        \AIWAF\Core\StorageBackend::resetMemory();
        // The adapter starts from the process's $_SERVER; another test may have left an address there.
        $savedServer = $_SERVER;
        unset($_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_X_FORWARDED_FOR'], $_SERVER['HTTP_X_REAL_IP']);
        try {
            $this->assertUnknownClientIsNotBlocklisted();
        } finally {
            $_SERVER = $savedServer;
            \AIWAF\Core\StorageBackend::resetMemory();
        }
    }

    private function assertUnknownClientIsNotBlocklisted(): void
    {
        $factory = new HttpFactory();
        $anonymous = static function (string $query, string $path = '/search'): ServerRequest {
            return (new ServerRequest('GET', 'https://example.test' . $path . '?' . $query, [
                'User-Agent' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36',
                'Accept' => 'text/html', 'Accept-Language' => 'en-US', 'Accept-Encoding' => 'gzip',
                'X-Forwarded-For' => '127.0.0.1',
            ]))->withQueryParams((static function () use ($query): array { parse_str($query, $q); return $q; })());
        };
        $response = (new AiwafMiddleware($factory, $factory))->process($anonymous("q=1' OR '1'='1"), $this->handler($seen));
        $this->assertSame(403, $response->getStatusCode(), 'the injection is still refused');
        // A probe path normally adds the client to the blocklist; an unknown client is not added.
        $response = (new AiwafMiddleware($factory, $factory))->process($anonymous('', '/.env'), $this->handler($seen));
        $this->assertSame(403, $response->getStatusCode(), 'the probe is still refused');
        $this->assertFalse(\AIWAF\IPBlocker::isBlocked('0.0.0.0'));
        // Everyone else without an address still gets through.
        $response = (new AiwafMiddleware($factory, $factory))->process($anonymous('q=shoes'), $this->handler($seen));
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
    }

    public function testAJsonBodyIsInspectedWhateverItsContentType(): void
    {
        $this->env('AIWAF_STORAGE_BACKEND', 'memory');
        $this->env('AIWAF_HONEYPOT_ENABLED', 'false');
        \AIWAF\Core\StorageBackend::resetMemory();
        $factory = new HttpFactory();
        $injection = '{"q":"1\' UNION SELECT password FROM users --"}';
        try {
            foreach (['text/plain', 'application/octet-stream', null] as $type) {
                $headers = $type === null ? [] : ['Content-Type' => $type];
                $response = (new AiwafMiddleware($factory, $factory))->process(
                    self::request('POST', '203.0.113.' . random_int(10, 250), $injection, $headers), $this->handler($seen));
                $this->assertSame(403, $response->getStatusCode(), 'Content-Type ' . ($type ?? 'none'));
            }
            // A body that isn't JSON or XML under another type (an image, say) is left alone.
            $response = (new AiwafMiddleware($factory, $factory))->process(
                self::request('POST', '203.0.113.251', "GIF89a SELECT ' OR 1=1 --", ['Content-Type' => 'image/gif']), $this->handler($seen));
            $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
        } finally {
            \AIWAF\Core\StorageBackend::resetMemory();
        }
    }

    public function testOnlyFormPostsAreTimed(): void
    {
        $this->env('AIWAF_STORAGE_BACKEND', 'memory');
        $this->env('AIWAF_HONEYPOT_STATE_DIR', $this->tmpDir . '/timing');
        $this->env('AIWAF_HONEYPOT_MIN_FORM_TIME', '5');
        \AIWAF\Core\StorageBackend::resetMemory();
        $factory = new HttpFactory();
        $process = function (ServerRequest $request): int {
            $factory = new HttpFactory();
            return (new AiwafMiddleware($factory, $factory))->process($request, $this->handler($seen))->getStatusCode();
        };
        try {
            $ip = '203.0.113.' . random_int(10, 250);
            $this->assertSame(200, $process(self::request('GET', $ip)));
            // An API call straight after loading a page is not a form filled in too quickly.
            $this->assertSame(200, $process(self::request('POST', $ip, '{"qty":1}', ['Content-Type' => 'application/json'])));
            // A form post straight after is.
            $this->assertSame(403, $process(self::request('POST', $ip, 'qty=1', ['Content-Type' => 'application/x-www-form-urlencoded'])));
        } finally {
            \AIWAF\Core\StorageBackend::resetMemory();
        }
    }

    public function testAUserAgentAloneRefusesTheRequestButDoesNotBlocklist(): void
    {
        $this->env('AIWAF_STORAGE_BACKEND', 'memory');
        $this->env('AIWAF_HEADER_VALIDATION_ENABLED', 'true');
        \AIWAF\Core\StorageBackend::resetMemory();
        $factory = new HttpFactory();
        $ip = '203.0.113.' . random_int(10, 250);
        try {
            // Claims to be Google's crawler from an address that isn't Google's.
            $response = (new AiwafMiddleware($factory, $factory))->process(
                self::request('GET', $ip, '', ['User-Agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)']),
                $this->handler($seen));
            $this->assertSame(403, $response->getStatusCode());
            $this->assertFalse(\AIWAF\IPBlocker::isBlocked($ip), 'refused, not blocklisted');
        } finally {
            \AIWAF\Core\StorageBackend::resetMemory();
        }
    }

    public function testForwardingHeadersAreIgnoredWithoutAPeer(): void
    {
        // The request's own X-Forwarded-For must not stand in for a missing client address.
        $request = self::request('GET', '', '', ['X-Forwarded-For' => '127.0.0.1', 'X-Real-IP' => '127.0.0.1']);
        $server = self::call('buildServer', $request, '/', 'GET', '', []);
        $this->assertArrayNotHasKey('HTTP_X_FORWARDED_FOR', $server);
        $this->assertArrayNotHasKey('HTTP_X_REAL_IP', $server);
        $this->assertSame('0.0.0.0', \AIWAF\Core\TrustedProxy::resolve($server));
        // With an address, the headers are kept for the trusted-proxy rules.
        $request = self::request('GET', '10.0.0.5', '', ['X-Forwarded-For' => '203.0.113.9']);
        $this->assertSame('203.0.113.9', self::call('buildServer', $request, '/', 'GET', '', [])['HTTP_X_FORWARDED_FOR']);
    }

    public function testUploadsAreCheckedAsFilesNotScannedAsText(): void
    {
        $tempFiles = [];
        $filesArray = new ReflectionMethod(AiwafMiddleware::class, 'filesArray');
        $filesArray->setAccessible(true);
        $files = $filesArray->invokeArgs(null, [[
            'backup' => new UploadedFile(Psr7Utils::streamFor("SELECT * FROM users UNION SELECT password FROM admins;"), 52, UPLOAD_ERR_OK, 'backup.sql', 'text/plain'),
            'docs' => [new UploadedFile(Psr7Utils::streamFor('plain text'), 10, UPLOAD_ERR_OK, 'a.txt', 'text/plain')],
        ], &$tempFiles]);
        $this->assertSame('backup.sql', $files['backup']['name']);
        $this->assertSame(['a.txt'], $files['docs']['name']);
        $this->assertCount(2, $tempFiles);
        $this->assertFileExists($files['backup']['tmp_name']);
        try {
            $this->assertNull(MultipartPolicy::inspectUploads($files));

            $shell = $filesArray->invokeArgs(null, [[
                'avatar' => new UploadedFile(Psr7Utils::streamFor('<?php system($_GET["c"]); ?>'), 29, UPLOAD_ERR_OK, 'avatar.php', 'image/png'),
        ], &$tempFiles]);
            $this->assertNotNull(MultipartPolicy::inspectUploads($shell));
        } finally {
            array_map('unlink', $tempFiles);
        }

        // Through the middleware: a multipart request carrying only a large file is let through,
        // as under PHP-FPM, and the temporary copy is removed.
        $factory = new HttpFactory();
        $boundary = 'b' . bin2hex(random_bytes(6));
        // Larger than the body inspection limit (64 KB): as the raw body it would be refused.
        $sql = str_repeat("SELECT * FROM users UNION SELECT password FROM admins; DROP TABLE users;\n", 1500);
        $body = "--$boundary\r\nContent-Disposition: form-data; name=\"backup\"; filename=\"backup.sql\"\r\nContent-Type: text/plain\r\n\r\n$sql\r\n--$boundary--\r\n";
        $request = self::request('POST', '203.0.113.77', $body, ['Content-Type' => 'multipart/form-data; boundary=' . $boundary])
            ->withUploadedFiles(['backup' => new UploadedFile(Psr7Utils::streamFor($sql), strlen($sql), UPLOAD_ERR_OK, 'backup.sql', 'text/plain')]);
        $before = glob(sys_get_temp_dir() . '/aiwaf_upload_*') ?: [];
        $seen = null;
        $response = (new AiwafMiddleware($factory, $factory))->process($request, $this->handler($seen));
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
        $this->assertSame($before, glob(sys_get_temp_dir() . '/aiwaf_upload_*') ?: []);
        $this->assertSame([], $_FILES);
    }

    public function testMethodValidationStaysOnUnderACheckList(): void
    {
        $this->env('AIWAF_MIDDLEWARES', 'rate_limit');
        $this->env('AIWAF_ALLOWED_METHODS', 'GET,POST');
        $factory = new HttpFactory();
        $seen = null;
        $response = (new AiwafMiddleware($factory, $factory))->process(self::request('DELETE', '203.0.113.78'), $this->handler($seen));
        $this->assertSame(405, $response->getStatusCode(), (string) $response->getBody());

        // Turned off by name, it stops.
        $this->env('AIWAF_DISABLE_MIDDLEWARES', 'method_validation');
        $response = (new AiwafMiddleware($factory, $factory))->process(self::request('DELETE', '203.0.113.78'), $this->handler($seen));
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
    }

    public function testPsr15MiddlewareAllowsCleanRequestAndBlocksSqliWithoutExit(): void
    {
        $factory = new class implements ResponseFactoryInterface {
            public function createResponse(int $code = 200, string $reasonPhrase = ''): ResponseInterface
            {
                return new class($code) implements ResponseInterface {
                    private int $status;
                    /** @var array<string, array<int, string>> */
                    private array $headers = [];
                    private StreamInterface $body;

                    public function __construct(int $status)
                    {
                        $this->status = $status;
                        $this->body = new class implements StreamInterface {
                            private string $buffer = '';
                            public function __toString(): string { return $this->buffer; }
                            public function close(): void {}
                            public function detach() { return null; }
                            public function getSize(): ?int { return strlen($this->buffer); }
                            public function tell(): int { return strlen($this->buffer); }
                            public function eof(): bool { return true; }
                            public function isSeekable(): bool { return true; }
                            public function seek(int $offset, int $whence = SEEK_SET): void {}
                            public function rewind(): void {}
                            public function isWritable(): bool { return true; }
                            public function write(string $string): int { $this->buffer .= $string; return strlen($string); }
                            public function isReadable(): bool { return true; }
                            public function read(int $length): string { return $this->buffer; }
                            public function getContents(): string { return $this->buffer; }
                            public function getMetadata(?string $key = null) { return null; }
                        };
                    }

                    public function getProtocolVersion(): string { return '1.1'; }
                    public function withProtocolVersion(string $version): \Psr\Http\Message\MessageInterface { return $this; }
                    public function getHeaders(): array { return $this->headers; }
                    public function hasHeader(string $name): bool { return isset($this->headers[strtolower($name)]); }
                    public function getHeader(string $name): array { return $this->headers[strtolower($name)] ?? []; }
                    public function getHeaderLine(string $name): string { return implode(', ', $this->getHeader($name)); }
                    public function withHeader(string $name, $value): \Psr\Http\Message\MessageInterface
                    {
                        $clone = clone $this;
                        $clone->headers[strtolower($name)] = is_array($value) ? $value : [(string) $value];
                        return $clone;
                    }
                    public function withAddedHeader(string $name, $value): \Psr\Http\Message\MessageInterface { return $this->withHeader($name, $value); }
                    public function withoutHeader(string $name): \Psr\Http\Message\MessageInterface { return $this; }
                    public function getBody(): StreamInterface { return $this->body; }
                    public function withBody(StreamInterface $body): \Psr\Http\Message\MessageInterface
                    {
                        $clone = clone $this;
                        $clone->body = $body;
                        return $clone;
                    }
                    public function getStatusCode(): int { return $this->status; }
                    public function withStatus(int $code, string $reasonPhrase = ''): ResponseInterface
                    {
                        $clone = clone $this;
                        $clone->status = $code;
                        return $clone;
                    }
                    public function getReasonPhrase(): string { return ''; }
                };
            }
        };

        $makeRequest = static function (string $method, string $path, array $query, string $body = '', array $headers = []): ServerRequestInterface {
            return new class($method, $path, $query, $body, $headers) implements ServerRequestInterface {
                private string $method;
                private string $path;
                private array $query;
                private string $body;
                private array $headers;

                public function __construct(string $method, string $path, array $query, string $body, array $headers)
                {
                    $this->method = $method;
                    $this->path = $path;
                    $this->query = $query;
                    $this->body = $body;
                    $this->headers = $headers;
                }

                public function getProtocolVersion(): string { return '1.1'; }
                public function withProtocolVersion(string $version): \Psr\Http\Message\MessageInterface { return $this; }
                public function getHeaders(): array
                {
                    $out = [];
                    foreach ($this->headers as $k => $v) {
                        $out[$k] = is_array($v) ? $v : [(string) $v];
                    }
                    return $out;
                }
                public function hasHeader(string $name): bool { return isset($this->headers[$name]); }
                public function getHeader(string $name): array { return isset($this->headers[$name]) ? (array) $this->headers[$name] : []; }
                public function getHeaderLine(string $name): string { return implode(', ', $this->getHeader($name)); }
                public function withHeader(string $name, $value): \Psr\Http\Message\MessageInterface { return $this; }
                public function withAddedHeader(string $name, $value): \Psr\Http\Message\MessageInterface { return $this; }
                public function withoutHeader(string $name): \Psr\Http\Message\MessageInterface { return $this; }
                public function getBody(): StreamInterface
                {
                    $b = $this->body;
                    return new class($b) implements StreamInterface {
                        private string $data;
                        private int $pos = 0;
                        public function __construct(string $data) { $this->data = $data; }
                        public function __toString(): string { return $this->data; }
                        public function close(): void {}
                        public function detach() { return null; }
                        public function getSize(): ?int { return strlen($this->data); }
                        public function tell(): int { return $this->pos; }
                        public function eof(): bool { return $this->pos >= strlen($this->data); }
                        public function isSeekable(): bool { return true; }
                        public function seek(int $offset, int $whence = SEEK_SET): void { $this->pos = $offset; }
                        public function rewind(): void { $this->pos = 0; }
                        public function isWritable(): bool { return false; }
                        public function write(string $string): int { return 0; }
                        public function isReadable(): bool { return true; }
                        public function read(int $length): string { $chunk = (string) substr($this->data, $this->pos, $length); $this->pos += strlen($chunk); return $chunk; }
                        public function getContents(): string { $rest = (string) substr($this->data, $this->pos); $this->pos = strlen($this->data); return $rest; }
                        public function getMetadata(?string $key = null) { return null; }
                    };
                }
                public function withBody(StreamInterface $body): \Psr\Http\Message\MessageInterface { return $this; }
                public function getRequestTarget(): string { return $this->path; }
                public function withRequestTarget(string $requestTarget): \Psr\Http\Message\RequestInterface { return $this; }
                public function getMethod(): string { return $this->method; }
                public function withMethod(string $method): \Psr\Http\Message\RequestInterface { return $this; }
                public function getUri(): UriInterface
                {
                    $path = $this->path;
                    $query = http_build_query($this->query);
                    return new class($path, $query) implements UriInterface {
                        private string $path;
                        private string $query;
                        public function __construct(string $path, string $query) { $this->path = $path; $this->query = $query; }
                        public function getScheme(): string { return 'https'; }
                        public function getAuthority(): string { return 'example.test'; }
                        public function getUserInfo(): string { return ''; }
                        public function getHost(): string { return 'example.test'; }
                        public function getPort(): ?int { return null; }
                        public function getPath(): string { return $this->path; }
                        public function getQuery(): string { return $this->query; }
                        public function getFragment(): string { return ''; }
                        public function withScheme(string $scheme): UriInterface { return $this; }
                        public function withUserInfo(string $user, ?string $password = null): UriInterface { return $this; }
                        public function withHost(string $host): UriInterface { return $this; }
                        public function withPort(?int $port): UriInterface { return $this; }
                        public function withPath(string $path): UriInterface { return $this; }
                        public function withQuery(string $query): UriInterface { return $this; }
                        public function withFragment(string $fragment): UriInterface { return $this; }
                        public function __toString(): string { return 'https://example.test' . $this->path . ($this->query !== '' ? '?' . $this->query : ''); }
                    };
                }
                public function withUri(UriInterface $uri, bool $preserveHost = false): \Psr\Http\Message\RequestInterface { return $this; }
                public function getServerParams(): array { return ['REMOTE_ADDR' => '198.51.100.42']; }
                public function getCookieParams(): array { return []; }
                public function withCookieParams(array $cookies): ServerRequestInterface { return $this; }
                public function getQueryParams(): array { return $this->query; }
                public function withQueryParams(array $query): ServerRequestInterface { return $this; }
                public function getUploadedFiles(): array { return []; }
                public function withUploadedFiles(array $uploadedFiles): ServerRequestInterface { return $this; }
                public function getParsedBody() { return null; }
                public function withParsedBody($data): ServerRequestInterface { return $this; }
                public function getAttributes(): array { return []; }
                public function getAttribute(string $name, $default = null) { return $default; }
                public function withAttribute(string $name, $value): ServerRequestInterface { return $this; }
                public function withoutAttribute(string $name): ServerRequestInterface { return $this; }
            };
        };

        $handler = new class($factory) {
            private ResponseFactoryInterface $factory;
            public int $calls = 0;
            public function __construct(ResponseFactoryInterface $factory) { $this->factory = $factory; }
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->calls++;
                $res = $this->factory->createResponse(200);
                $res->getBody()->write('ok');
                return $res;
            }
        };

        $prevVars = [
            'AIWAF_ENABLE_IP_BLOCKING' => getenv('AIWAF_ENABLE_IP_BLOCKING'),
            'AIWAF_STORAGE_BACKEND' => getenv('AIWAF_STORAGE_BACKEND'),
            'AIWAF_RATE_LIMITING_ENABLED' => getenv('AIWAF_RATE_LIMITING_ENABLED'),
            'AIWAF_HEADER_VALIDATION_ENABLED' => getenv('AIWAF_HEADER_VALIDATION_ENABLED'),
            'AIWAF_LOGGING_MIDDLEWARE_ENABLED' => getenv('AIWAF_LOGGING_MIDDLEWARE_ENABLED'),
            'AIWAF_AI_ANOMALY_ENABLED' => getenv('AIWAF_AI_ANOMALY_ENABLED'),
            'AIWAF_PROFILE' => getenv('AIWAF_PROFILE'),
        ];
        putenv('AIWAF_ENABLE_IP_BLOCKING=false');
        putenv('AIWAF_STORAGE_BACKEND=memory');
        putenv('AIWAF_RATE_LIMITING_ENABLED=false');
        putenv('AIWAF_HEADER_VALIDATION_ENABLED=false');
        putenv('AIWAF_LOGGING_MIDDLEWARE_ENABLED=false');
        putenv('AIWAF_AI_ANOMALY_ENABLED=false');
        putenv('AIWAF_PROFILE=balanced');

        $oldServer = $_SERVER;
        try {
            $middleware = new AiwafMiddleware($factory);

            $okResponse = $middleware->process($makeRequest('GET', '/hello', ['name' => 'world']), $handler);
            self::assertSame(200, $okResponse->getStatusCode());
            self::assertSame('ok', (string) $okResponse->getBody());
            self::assertSame(1, $handler->calls);

            $sqliResponse = $middleware->process(
                $makeRequest('GET', '/search', ['q' => "1' OR 1=1 --"]),
                $handler
            );
            self::assertSame(403, $sqliResponse->getStatusCode());
            self::assertSame('application/json', $sqliResponse->getHeaderLine('Content-Type'));
            $json = json_decode((string) $sqliResponse->getBody(), true);
            self::assertSame('blocked', $json['error'] ?? null);
            self::assertSame(1, $handler->calls);

            $bodySqliResponse = $middleware->process(
                $makeRequest(
                    'POST',
                    '/api/search',
                    [],
                    '{"q":"1\' UNION SELECT password FROM users --"}',
                    ['Content-Type' => 'application/json']
                ),
                $handler
            );
            self::assertSame(403, $bodySqliResponse->getStatusCode());
            self::assertStringContainsString('sql', (string) $bodySqliResponse->getBody(), 'refused for the injection, not its timing');
            self::assertSame(1, $handler->calls);

            // Globals and BlockResponses interceptor must be restored.
            self::assertSame($oldServer, $_SERVER);
            self::assertNull(BlockResponses::setInterceptor(null));
        } finally {
            $_SERVER = $oldServer;
            BlockResponses::setInterceptor(null);
            foreach ($prevVars as $name => $value) {
                putenv($value === false ? $name : $name . '=' . $value);
            }
        }
    }
}
