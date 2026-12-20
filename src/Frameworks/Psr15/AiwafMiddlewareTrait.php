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

        $uri = $request->getUri();
        $path = $uri->getPath() !== '' ? $uri->getPath() : '/';
        $method = strtoupper($request->getMethod());
        $query = $uri->getQuery();

        $_SERVER = self::buildServer($request, $path, $method, $query, $oldServer);
        $_GET = $request->getQueryParams();
        $parsedBody = $request->getParsedBody();
        $_POST = is_array($parsedBody) ? $parsedBody : [];
        $_COOKIE = $request->getCookieParams();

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

        $bodyStream = $request->getBody();
        $rawBody = (string) $bodyStream;
        if ($bodyStream->isSeekable()) {
            $bodyStream->rewind();
        }
        $routeOptions['raw_body'] = $rawBody;

        $authenticated = $this->authResolver !== null ? (bool) ($this->authResolver)($request) : false;

        $previousInterceptor = BlockResponses::setInterceptor(static function (array $payload, int $status): void {
            throw new BlockedRequestException($payload, $status);
        });

        try {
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
            BlockResponses::setInterceptor($previousInterceptor);
            $_SERVER = $oldServer;
            $_GET = $oldGet;
            $_POST = $oldPost;
            $_COOKIE = $oldCookie;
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
        if (!isset($server['REMOTE_ADDR'])) {
            $server['REMOTE_ADDR'] = '127.0.0.1';
        }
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

        return $server;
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
