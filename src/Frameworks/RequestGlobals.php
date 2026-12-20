<?php

declare(strict_types=1);

namespace AIWAF\Frameworks;

use AIWAF\Core\BlockResponses;
use AIWAF\Frameworks\Psr15\BlockedRequestException;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;

/**
 * Runs AIWAF against a Symfony or Laravel request object rather than PHP's superglobals.
 *
 * Long-running workers (Laravel Octane on Swoole or RoadRunner, Symfony Runtime workers,
 * FrankenPHP worker mode) don't fill $_SERVER, $_GET, $_POST, $_COOKIE and php://input for each
 * request, and exit() would end the worker. So the globals are set from the request for the
 * duration of the call and restored afterwards, and a block throws instead of exiting.
 */
final class RequestGlobals
{
    /**
     * Runs $check with the globals set from $request. Returns [payload, status] when AIWAF
     * blocked the request, or null when it passed.
     *
     * @param callable(array<string, mixed>): void $check receives the raw body option to pass on
     * @return array{0: array<string, mixed>, 1: int}|null
     */
    public static function protect(Request $request, callable $check): ?array
    {
        $previous = BlockResponses::setInterceptor(static function (array $payload, int $status): void {
            throw new BlockedRequestException($payload, $status);
        });
        try {
            return self::with($request, static function () use ($request, $check): ?array {
                try {
                    $check(self::rawBodyOption($request));
                } catch (BlockedRequestException $blocked) {
                    return [$blocked->payload, $blocked->statusCode];
                }
                return null;
            });
        } finally {
            BlockResponses::setInterceptor($previous);
        }
    }

    /**
     * Runs $callback with the globals set from $request, restoring them afterwards.
     *
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    public static function with(Request $request, callable $callback)
    {
        $saved = [$_SERVER, $_GET, $_POST, $_COOKIE, $_FILES];
        try {
            $server = $request->server->all();
            foreach ($request->headers->all() as $name => $values) {
                $key = strtoupper(str_replace('-', '_', (string) $name));
                $value = implode(', ', array_map('strval', (array) $values));
                if ($key === 'CONTENT_TYPE' || $key === 'CONTENT_LENGTH') {
                    $server[$key] = $value;
                } else {
                    $server['HTTP_' . $key] = $value;
                }
            }
            $_SERVER = $server;
            $_GET = $request->query->all();
            // Laravel points the request bag at the query string on GET and HEAD (getInputSource()),
            // where PHP's $_POST is empty.
            $_POST = in_array($request->getRealMethod(), ['GET', 'HEAD'], true) ? [] : $request->request->all();
            $_COOKIE = $request->cookies->all();
            $_FILES = self::files($request->files->all());
            return $callback();
        } finally {
            [$_SERVER, $_GET, $_POST, $_COOKIE, $_FILES] = $saved;
        }
    }

    /**
     * Under the CLI SAPI (Octane on Swoole or RoadRunner, tests) php://input holds nothing, so the
     * body comes from the request object, which those servers have already read into memory.
     * Elsewhere AIWAF reads php://input itself, only as far as its limits need.
     *
     * @return array<string, mixed>
     */
    private static function rawBodyOption(Request $request): array
    {
        if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
            return [];
        }
        $content = $request->getContent();
        return is_string($content) ? ['raw_body' => $content] : [];
    }

    /**
     * $_FILES as PHP lays it out, from the request's uploaded files.
     *
     * @param array<mixed> $files
     * @return array<string, array<string, mixed>>
     */
    private static function files(array $files): array
    {
        $result = [];
        foreach ($files as $field => $value) {
            $entry = self::fileEntry($value);
            if ($entry !== null) {
                $result[(string) $field] = $entry;
            }
        }
        return $result;
    }

    /**
     * @param mixed $value
     * @return array<string, mixed>|null
     */
    private static function fileEntry($value): ?array
    {
        if ($value instanceof UploadedFile) {
            return [
                'name' => (string) $value->getClientOriginalName(),
                'type' => (string) $value->getClientMimeType(),
                'tmp_name' => (string) $value->getPathname(),
                'error' => (int) $value->getError(),
                'size' => (int) ($value->getSize() ?: 0),
            ];
        }
        if (!is_array($value)) {
            return null;
        }
        $entry = ['name' => [], 'type' => [], 'tmp_name' => [], 'error' => [], 'size' => []];
        foreach ($value as $key => $item) {
            $child = self::fileEntry($item);
            if ($child === null) {
                continue;
            }
            foreach ($entry as $part => $_) {
                $entry[$part][$key] = $child[$part];
            }
        }
        return $entry['name'] === [] ? null : $entry;
    }
}
