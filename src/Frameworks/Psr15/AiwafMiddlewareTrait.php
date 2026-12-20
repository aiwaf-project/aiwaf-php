<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Psr15;

use AIWAF\AIWAF;
use AIWAF\Core\BlockResponses;
use AIWAF\Core\RouteAttributeResolver;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * Shared implementation for AiwafMiddleware (PSR-15).
 * Feeds PSR-7 requests through the same AIWAF::protect() pipeline used by
 * Laravel, Symfony and plain PHP apps, and converts denials into PSR-7 JSON
 * responses without calling exit().
 */
trait AiwafMiddlewareTrait
{
    private ResponseFactoryInterface $responseFactory;
    private ?StreamFactoryInterface $streamFactory;
    /** @var callable|null */
    private $authResolver;
    /** @var callable|null */
    private $routeResolver;

    /**
     * @param callable|null $authResolver  Optional fn(ServerRequestInterface): bool
     * @param callable|null $routeResolver Optional fn(ServerRequestInterface): array{methods?: array<int, string>|null, controller?: mixed, matched_route?: array<string, mixed>|null}
     */
    public function __construct(
        ResponseFactoryInterface $responseFactory,
        ?StreamFactoryInterface $streamFactory = null,
        ?callable $authResolver = null,
        ?callable $routeResolver = null
    ) {
        $this->responseFactory = $responseFactory;
        $this->streamFactory = $streamFactory;
        $this->authResolver = $authResolver;
        $this->routeResolver = $routeResolver;
    }

    /**
     * @param object $handler PSR-15 RequestHandlerInterface (typed as object so this file loads cleanly when psr/http-server-handler is absent)
     */
    public function process(ServerRequestInterface $request, $handler): ResponseInterface
    {
        $start = microtime(true);
        $oldServer = $_SERVER;
        $oldGet = $_GET;
        $oldPost = $_POST;
        $oldCookie = $_COOKIE;
        $oldFiles = $_FILES;
        $tempFiles = [];

        $uri = $request->getUri();
        $path = $uri->getPath() !== '' ? $uri->getPath() : '/';
        $method = strtoupper($request->getMethod());
        $query = $uri->getQuery();
        $previousInterceptor = null;
        $interceptorSet = false;

        // Everything that replaces the globals or makes temporary files is inside the try, so the
        // finally block restores and removes them even when a resolver or an upload throws. In a
        // long-running worker, a request's headers would otherwise carry over to the next one.
        try {
            $_SERVER = self::buildServer($request, $path, $method, $query, $oldServer);
            $_GET = $request->getQueryParams();
            $parsedBody = $request->getParsedBody();
            $_POST = is_array($parsedBody) ? $parsedBody : [];
            $_COOKIE = $request->getCookieParams();
            // Uploads are checked by name and first bytes, as under PHP-FPM, not scanned as body text.
            $_FILES = self::filesArray($request->getUploadedFiles(), $tempFiles);

            $routeMethods = null;
            $routeOptions = [];
            if ($this->routeResolver !== null) {
                $resolved = ($this->routeResolver)($request);
                if (is_array($resolved)) {
                    if (isset($resolved['methods']) && is_array($resolved['methods'])) {
                        $routeMethods = array_values(array_map('strtoupper', array_map('strval', $resolved['methods'])));
                    }
                    if (isset($resolved['controller'])) {
                        $routeOptions = RouteAttributeResolver::resolveController($resolved['controller']);
                    }
                    if (isset($resolved['matched_route']) && is_array($resolved['matched_route'])) {
                        $routeOptions['matched_route'] = $resolved['matched_route'];
                    }
                }
            }

            [$rawBody, $request] = self::readBody($request, self::bodyReadLimit());
            if ($rawBody !== null) {
                $routeOptions['raw_body'] = $rawBody;
            }

            $authenticated = $this->authResolver !== null ? (bool) ($this->authResolver)($request) : false;

            $previousInterceptor = BlockResponses::setInterceptor(static function (array $payload, int $status): void {
                throw new BlockedRequestException($payload, $status);
            });
            $interceptorSet = true;

            AIWAF::beginRequest([
                'start_time' => $start,
                'path' => $path,
                'method' => $method,
            ]);
            AIWAF::protect($authenticated, $routeMethods, $routeOptions);
        } catch (BlockedRequestException $blocked) {
            $response = $this->jsonResponse($blocked->payload, $blocked->statusCode);
            AIWAF::recordResponse($blocked->statusCode, microtime(true) - $start, null, $path, null, $response->getBody()->getSize() ?? 0);
            return $response;
        } finally {
            if ($interceptorSet) {
                BlockResponses::setInterceptor($previousInterceptor);
            }
            $_SERVER = $oldServer;
            $_GET = $oldGet;
            $_POST = $oldPost;
            $_COOKIE = $oldCookie;
            $_FILES = $oldFiles;
            foreach ($tempFiles as $tempFile) {
                @unlink($tempFile);
            }
        }

        /** @var ResponseInterface $response */
        $response = $handler->handle($request);
        $elapsed = max(0.0, microtime(true) - $start);
        $bytes = $response->getBody()->getSize() ?? 0;

        $_SERVER = self::buildServer($request, $path, $method, $query, $oldServer);
        try {
            AIWAF::recordResponse($response->getStatusCode(), $elapsed, null, $path, null, $bytes);
        } finally {
            $_SERVER = $oldServer;
        }

        return $response;
    }

    /**
     * @param array<string, mixed> $baseServer
     * @return array<string, mixed>
     */
    private static function buildServer(
        ServerRequestInterface $request,
        string $path,
        string $method,
        string $query,
        array $baseServer
    ): array {
        $server = array_merge($baseServer, $request->getServerParams());
        $server['REQUEST_METHOD'] = $method;
        $server['REQUEST_URI'] = $query !== '' ? $path . '?' . $query : $path;
        $server['QUERY_STRING'] = $query;
        $server['PATH_INFO'] = $path;
        $protocol = $request->getProtocolVersion();
        if ($protocol !== '') {
            $server['SERVER_PROTOCOL'] = 'HTTP/' . $protocol;
        }
        $host = $request->getUri()->getHost();
        if ($host !== '' && !isset($server['HTTP_HOST'])) {
            $port = $request->getUri()->getPort();
            $server['HTTP_HOST'] = $port !== null ? $host . ':' . $port : $host;
        }

        foreach ($request->getHeaders() as $name => $values) {
            $normalized = strtoupper(str_replace('-', '_', (string) $name));
            $value = implode(', ', $values);
            if ($normalized === 'CONTENT_TYPE' || $normalized === 'CONTENT_LENGTH') {
                $server[$normalized] = $value;
            } else {
                $server['HTTP_' . $normalized] = $value;
            }
        }

        // No made-up address: 127.0.0.1 is exempt by default, so every request would pass. And no
        // forwarding headers either: without a peer to check against the trusted proxies, they are
        // whatever the client wrote. AIWAF then treats the client as unknown and skips the blocklist
        // and per-address limits, but still runs the content checks.
        if (trim((string) ($server['REMOTE_ADDR'] ?? '')) === '') {
            unset($server['REMOTE_ADDR'], $server['HTTP_X_FORWARDED_FOR'], $server['HTTP_X_REAL_IP'],
                $server['HTTP_CF_CONNECTING_IP'], $server['HTTP_TRUE_CLIENT_IP']);
            static $warned = false;
            if (!$warned) {
                $warned = true;
                \AIWAF\Utils::log('AIWAF PSR-15: the request has no REMOTE_ADDR server param, so forwarding headers are ignored and address-based checks are skipped; pass the client address in the PSR-7 server params.');
            }
        }

        return $server;
    }

    /** Bytes AIWAF may need from the body: one past the larger of the size and inspection limits. */
    private static function bodyReadLimit(): int
    {
        $config = \AIWAF\Config::toRuntimeConfig();
        $limit = max(
            0,
            (int) $config->get('security.max_body_bytes', 1048576),
            (int) $config->get('ip_keyword_block.payload_max_bytes', 65536)
        );
        return $limit > 0 ? $limit + 1 : 0;
    }

    /**
     * Reads at most $limit bytes, leaving the body whole for the handler: a seekable stream is
     * rewound; a non-seekable one is handed on as a PrefixedStream, the bytes read and then the
     * rest of the original, so a large streamed body is never held in memory.
     *
     * @return array{0: ?string, 1: ServerRequestInterface}
     */
    private static function readBody(ServerRequestInterface $request, int $limit): array
    {
        if ($limit <= 0) {
            return [null, $request];
        }
        $stream = $request->getBody();
        $seekable = $stream->isSeekable();
        // Some bodies can't be read here at all: ReactPHP's streaming bodies arrive asynchronously
        // and throw from read(). Those are passed on uninspected rather than failing the request.
        if (!$stream->isReadable()) {
            self::warnUnreadableBody();
            return [null, $request];
        }
        if ($seekable) {
            $stream->rewind();
        }
        $buffer = '';
        try {
            while (strlen($buffer) < $limit && !$stream->eof()) {
                $chunk = $stream->read($limit - strlen($buffer));
                if ($chunk === '') {
                    break;
                }
                $buffer .= $chunk;
            }
        } catch (\BadMethodCallException | \RuntimeException $e) {
            if ($buffer !== '') {
                // Part of the body is gone already: refuse rather than hand the app a cut body.
                throw $e;
            }
            self::warnUnreadableBody();
            return [null, $request];
        }
        if ($seekable) {
            $stream->rewind();
        } else {
            $request = $request->withBody(new PrefixedStream($buffer, $stream));
        }
        return [$buffer, $request];
    }

    private static function warnUnreadableBody(): void
    {
        static $warned = false;
        if (!$warned) {
            $warned = true;
            \AIWAF\Utils::log('AIWAF PSR-15: a request body could not be read synchronously (for example a streaming body), so it was not inspected.');
        }
    }

    /**
     * $_FILES as PHP builds it, from PSR-7 uploaded files. An upload that isn't a file on disk
     * gets a temporary file with its first bytes, removed after the checks.
     *
     * @param array<mixed> $uploaded
     * @param array<int, string> $tempFiles
     * @return array<string, array<string, mixed>>
     */
    private static function filesArray(array $uploaded, array &$tempFiles): array
    {
        $files = [];
        foreach ($uploaded as $field => $value) {
            $entry = self::fileEntry($value, $tempFiles);
            if ($entry !== null) {
                $files[(string) $field] = $entry;
            }
        }
        return $files;
    }

    /**
     * @param mixed $value
     * @param array<int, string> $tempFiles
     * @return array<string, mixed>|null
     */
    private static function fileEntry($value, array &$tempFiles): ?array
    {
        if ($value instanceof \Psr\Http\Message\UploadedFileInterface) {
            $error = $value->getError();
            $temp = '';
            if ($error === UPLOAD_ERR_OK) {
                $stream = $value->getStream();
                $uri = $stream->getMetadata('uri');
                if (is_string($uri) && is_file($uri)) {
                    $temp = $uri;
                } else {
                    $temp = (string) tempnam(sys_get_temp_dir(), 'aiwaf_upload_');
                    $tempFiles[] = $temp;
                    if ($stream->isSeekable()) {
                        $stream->rewind();
                    }
                    @file_put_contents($temp, $stream->read(16384));
                    if ($stream->isSeekable()) {
                        $stream->rewind();
                    }
                }
            }
            return ['name' => (string) $value->getClientFilename(), 'type' => (string) $value->getClientMediaType(),
                'tmp_name' => $temp, 'error' => $error, 'size' => (int) $value->getSize()];
        }
        if (!is_array($value)) {
            return null;
        }
        // Nested fields: each key holds an array, as PHP lays out name[], tmp_name[] and so on.
        $entry = ['name' => [], 'type' => [], 'tmp_name' => [], 'error' => [], 'size' => []];
        foreach ($value as $key => $item) {
            $child = self::fileEntry($item, $tempFiles);
            if ($child === null) {
                continue;
            }
            foreach ($entry as $part => $_) {
                $entry[$part][$key] = $child[$part];
            }
        }
        return $entry['name'] === [] ? null : $entry;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function jsonResponse(array $payload, int $status): ResponseInterface
    {
        $encoded = json_encode($payload);
        $bodyText = $encoded !== false ? $encoded : '{"error":"blocked"}';
        $response = $this->responseFactory->createResponse($status)
            ->withHeader('Content-Type', 'application/json');
        if ($this->streamFactory !== null) {
            return $response->withBody($this->streamFactory->createStream($bodyText));
        }
        $body = $response->getBody();
        if ($body->isWritable()) {
            $body->write($bodyText);
        }
        return $response;
    }
}
