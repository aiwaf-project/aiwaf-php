<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestHttpAdapterParity extends TestCase
{
    private $process;
    private string $log;
    private int $port;

    protected function setUp(): void
    {
        if (getenv('AIWAF_TEST_HTTP') !== '1') {
            $this->markTestSkipped('Set AIWAF_TEST_HTTP=1 to run local HTTP adapter tests.');
        }
        $this->port = random_int(20000, 45000);
        $this->log = tempnam(sys_get_temp_dir(), 'aiwaf_http_');
        $router = __DIR__ . '/../examples/sandbox/http-parity/router.php';
        $environment = array_merge(getenv(), [
            'AIWAF_PROFILE' => 'balanced',
            'AIWAF_HEADER_VALIDATION_ENABLED' => 'false',
            'AIWAF_IP_KEYWORD_BLOCK_ENABLED' => 'false',
            'AIWAF_RATE_LIMITING_ENABLED' => 'false',
            'AIWAF_HONEYPOT_ENABLED' => 'false',
            'AIWAF_UUID_TAMPER_ENABLED' => 'false',
            'AIWAF_AI_ANOMALY_ENABLED' => 'false',
            'AIWAF_GEO_BLOCK_ENABLED' => 'false',
            'AIWAF_SQL_INJECTION_MODE' => 'off',
            'AIWAF_MAX_BODY_BYTES' => '32',
        ]);
        $this->process = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $this->port, $router],
            [0 => ['pipe', 'r'], 1 => ['file', $this->log, 'a'], 2 => ['file', $this->log, 'a']],
            $pipes, dirname(__DIR__), $environment);
        if (!is_resource($this->process)) $this->fail('Could not start PHP HTTP server');
        fclose($pipes[0]);
        for ($i = 0; $i < 50; $i++) {
            $connection = @stream_socket_client('tcp://127.0.0.1:' . $this->port, $code, $error, 0.1);
            if (is_resource($connection)) {
                fclose($connection);
                return;
            }
            usleep(20000);
        }
        $this->fail('PHP HTTP server did not start: ' . file_get_contents($this->log));
    }

    protected function tearDown(): void
    {
        if (is_resource($this->process)) {
            proc_terminate($this->process);
            proc_close($this->process);
        }
        if (isset($this->log)) @unlink($this->log);
    }

    public function testAdaptersPreserveAllowedJsonBodyAndRejectOversizedBody(): void
    {
        foreach (['plain', 'laravel', 'symfony'] as $adapter) {
            [$status, $response] = $this->post('/' . $adapter, '{"ok":true}');
            $this->assertSame(200, $status, $adapter . ': ' . $response);
            $this->assertSame('{"ok":true}', json_decode($response, true)['body'] ?? null);
            [$status] = $this->post('/' . $adapter, str_repeat('x', 33));
            $this->assertSame(413, $status, $adapter);
        }
    }

    public function testChunkedBodyWithoutContentLengthIsBounded(): void
    {
        [$status, $response] = $this->chunked('/plain', '{"ok":true}');
        $this->assertSame(200, $status, $response);
        $this->assertSame('{"ok":true}', json_decode($response, true)['body'] ?? null);
        [$status] = $this->chunked('/plain', str_repeat('x', 33));
        $this->assertSame(413, $status);
    }

    public function testAdaptersBlockSqlInjectionInQuery(): void
    {
        foreach (['plain', 'laravel', 'symfony'] as $adapter) {
            [$status, $response] = $this->post('/' . $adapter . '/inspect?id=1%20OR%201%3D1', '{"ok":true}');
            $this->assertSame(403, $status, $adapter . ': ' . $response);
        }
    }

    public function testAdaptersEnforceManifestInputSchema(): void
    {
        foreach (['plain', 'laravel', 'symfony'] as $adapter) {
            [$status] = $this->post('/' . $adapter . '/schema', '{"quantity":"abc"}');
            $this->assertSame(403, $status, $adapter . ' type mismatch');
            [$status] = $this->post('/' . $adapter . '/schema', '{"extra":"x"}');
            $this->assertSame(403, $status, $adapter . ' unexpected name');
            [$status, $response] = $this->post('/' . $adapter . '/schema', '{"quantity":2}');
            $this->assertSame(200, $status, $adapter . ': ' . $response);
        }
    }

    public function testAdaptersInspectMultipartUploads(): void
    {
        foreach (['plain', 'laravel', 'symfony'] as $adapter) {
            [$status] = $this->postMultipart('/' . $adapter . '/inspect', 'shell.php', 'PNG bytes');
            $this->assertSame(403, $status, $adapter . ' script filename');
            [$status] = $this->postMultipart('/' . $adapter . '/inspect', 'photo.jpg',
                "<?php system(\$_GET['c']); ?>");
            $this->assertSame(403, $status, $adapter . ' file content');
            [$status] = $this->postMultipart('/' . $adapter . '/inspect', 'photo.jpg', 'ordinary photo');
            $this->assertSame(200, $status, $adapter . ' ordinary upload');
        }
    }

    private function post(string $path, string $body): array
    {
        $context = stream_context_create(['http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/json\r\nConnection: close",
            'content' => $body,
            'ignore_errors' => true,
        ]]);
        $response = file_get_contents('http://127.0.0.1:' . $this->port . $path, false, $context);
        $statusLine = $http_response_header[0] ?? '';
        preg_match('/\s(\d{3})\s/', $statusLine, $matches);
        return [(int) ($matches[1] ?? 0), (string) $response];
    }

    private function postMultipart(string $path, string $filename, string $content): array
    {
        $body = "--testBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\""
            . $filename . "\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            . $content . "\r\n--testBoundary--\r\n";
        $context = stream_context_create(['http' => [
            'method' => 'POST',
            'header' => "Content-Type: multipart/form-data; boundary=testBoundary\r\nConnection: close",
            'content' => $body,
            'ignore_errors' => true,
        ]]);
        $response = file_get_contents('http://127.0.0.1:' . $this->port . $path, false, $context);
        $statusLine = $http_response_header[0] ?? '';
        preg_match('/\s(\d{3})\s/', $statusLine, $matches);
        return [(int) ($matches[1] ?? 0), (string) $response];
    }

    private function chunked(string $path, string $body): array
    {
        $socket = stream_socket_client('tcp://127.0.0.1:' . $this->port, $code, $error, 2);
        $request = "POST $path HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            . dechex(strlen($body)) . "\r\n" . $body . "\r\n0\r\n\r\n";
        fwrite($socket, $request);
        stream_set_timeout($socket, 3);
        $response = stream_get_contents($socket);
        fclose($socket);
        [$head, $content] = array_pad(explode("\r\n\r\n", (string) $response, 2), 2, '');
        preg_match('/^HTTP\/\S+\s+(\d{3})/', $head, $matches);
        return [(int) ($matches[1] ?? 0), $content];
    }
}
