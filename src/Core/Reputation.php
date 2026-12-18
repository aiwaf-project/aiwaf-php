<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * IP reputation and progressive temporary block policy ported from aiwaf.core.reputation.
 */
final class Reputation
{
    public const REASON_WEIGHTS = [
        'scanner' => 20,
        'scan' => 20,
        'sqli' => 40,
        'sql injection' => 40,
        'sql_' => 40,
        'rce' => 40,
        'xss' => 30,
        'bruteforce' => 25,
        'brute force' => 25,
        'flood' => 25,
        'rate limit' => 20,
        'honeypot' => 30,
        'uuid' => 25,
        'header' => 15,
        'geo' => 20,
        'keyword' => 20,
    ];

    public const DEFAULT_REASON_WEIGHT = 10;
    public const BLOCK_THRESHOLD = 60;
    public const LONG_BLOCK_THRESHOLD = 80;
    public const FIRST_BLOCK_SECONDS = 900;     // 15 minutes
    public const SECOND_BLOCK_SECONDS = 3600;   // 1 hour
    public const REPEATED_BLOCK_SECONDS = 86400; // 24 hours

    public static function normalizeReason(?string $reason): string
    {
        $value = trim((string) ($reason ?? 'unknown'));
        return $value !== '' ? $value : 'unknown';
    }

    public static function reasonWeight(?string $reason): int
    {
        $normalized = strtolower(self::normalizeReason($reason));
        foreach (self::REASON_WEIGHTS as $token => $weight) {
            if (strpos($normalized, $token) !== false) {
                return $weight;
            }
        }
        return self::DEFAULT_REASON_WEIGHT;
    }

    public static function progressiveDuration(int $score, int $offenses): ?int
    {
        if ($score < self::BLOCK_THRESHOLD) {
            return null;
        }
        if ($score >= self::LONG_BLOCK_THRESHOLD || $offenses >= 3) {
            return self::REPEATED_BLOCK_SECONDS;
        }
        if ($offenses === 2) {
            return self::SECOND_BLOCK_SECONDS;
        }
        return self::FIRST_BLOCK_SECONDS;
    }

    /**
     * @param array<string, mixed>|null $existing
     * @return array{score:int, offenses:int, reasons:array<int, string>, should_block:bool, duration:?int, expires_at:?float}
     */
    public static function evaluate(?array $existing, ?string $reason, ?float $now = null): array
    {
        $currentTime = $now !== null ? $now : microtime(true);
        $existing = $existing ?? [];
        $previousScore = (int) ($existing['score'] ?? 0);
        $previousOffenses = (int) ($existing['offenses'] ?? 0);
        $previousReasons = $existing['reasons'] ?? ($existing['reason'] ?? []);
        if (is_string($previousReasons)) {
            $previousReasons = [$previousReasons];
        }
        if (!is_array($previousReasons)) {
            $previousReasons = [];
        }

        $reasons = self::uniqueReasons(array_merge($previousReasons, [self::normalizeReason($reason)]));
        $offenses = $previousOffenses + 1;
        $score = min(100, $previousScore + self::reasonWeight($reason));
        $shouldBlock = $score >= self::BLOCK_THRESHOLD;
        $duration = self::progressiveDuration($score, $offenses);
        $expiresAt = $duration !== null ? $currentTime + $duration : null;

        return [
            'score' => $score,
            'offenses' => $offenses,
            'reasons' => $reasons,
            'should_block' => $shouldBlock,
            'duration' => $duration,
            'expires_at' => $expiresAt,
        ];
    }

    /**
     * @param array<string, mixed> $decision
     */
    public static function formatBlockReason(array $decision): string
    {
        $reasons = $decision['reasons'] ?? [];
        $joined = is_array($reasons) ? implode(', ', $reasons) : (string) $reasons;
        $score = (int) ($decision['score'] ?? 0);
        $offenses = (int) ($decision['offenses'] ?? 0);
        return $joined . '; score=' . $score . '; offenses=' . $offenses;
    }

    /**
     * @param array<int, mixed> $values
     * @return array<int, string>
     */
    private static function uniqueReasons(array $values): array
    {
        $seen = [];
        $result = [];
        foreach ($values as $value) {
            $reason = self::normalizeReason(is_scalar($value) ? (string) $value : 'unknown');
            $key = strtolower($reason);
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;
            $result[] = $reason;
        }
        return $result;
    }
}
