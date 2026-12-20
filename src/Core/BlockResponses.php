<?php

namespace AIWAF\Core;

final class BlockResponses
{
    /** @var callable|null Optional interceptor used by non-SAPI adapters (e.g. PSR-15) instead of echo + exit. */
    private static $interceptor = null;

    /**
     * @return callable|null Previous interceptor.
     */
    public static function setInterceptor(?callable $interceptor): ?callable
    {
        $previous = self::$interceptor;
        self::$interceptor = $interceptor;
        return $previous;
    }

    public static function blockedPayload(?string $message = null): array
    {
        $payload = ["error" => "blocked"];
        if ($message !== null && $message !== '') {
            $payload["message"] = $message;
        }
        return $payload;
    }

    public static function blockedResponse(?string $message = null, int $statusCode = 403): array
    {
        return [self::blockedPayload($message), $statusCode ?: 403];
    }

    public static function throttleResponse(): array
    {
        return [["error" => "too_many_requests"], 429];
    }

    public static function unavailableResponse(): array
    {
        return [["error" => "temporarily_unavailable"], 503];
    }

    public static function pageExpiredResponse(): array
    {
        return [['error' => 'page_expired', 'message' => 'Page has expired. Please reload and try again.', 'reload_required' => true], 409];
    }

    /**
     * Send standard WAF JSON response and exit (or invoke the active interceptor).
     */
    public static function sendBlockedResponse(?string $message = null, int $statusCode = 403): void
    {
        self::dispatch(self::blockedPayload($message), $statusCode);
    }

    public static function sendThrottleResponse(): void
    {
        self::dispatch(["error" => "too_many_requests"], 429);
    }

    public static function sendUnavailableResponse(): void
    {
        [$payload, $status] = self::unavailableResponse();
        self::dispatch($payload, $status);
    }

    public static function sendPageExpiredResponse(): void
    {
        [$payload, $status] = self::pageExpiredResponse();
        self::dispatch($payload, $status);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function dispatch(array $payload, int $status): void
    {
        if (self::$interceptor !== null) {
            (self::$interceptor)($payload, $status);
            return;
        }
        http_response_code($status);
        header('Content-Type: application/json');
        echo json_encode($payload);
        exit;
    }
}
