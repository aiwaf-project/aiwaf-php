<?php

namespace AIWAF\Core;

final class BlockResponses
{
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

    /**
     * Send standard WAF JSON response and exit.
     */
    public static function sendBlockedResponse(?string $message = null, int $statusCode = 403): void
    {
        http_response_code($statusCode);
        header('Content-Type: application/json');
        echo json_encode(self::blockedPayload($message));
        exit;
    }

    public static function sendThrottleResponse(): void
    {
        http_response_code(429);
        header('Content-Type: application/json');
        echo json_encode(["error" => "too_many_requests"]);
        exit;
    }
}
