<?php

declare(strict_types=1);

namespace AIWAF\Core;

final class UuidTamper
{
    private const UUID_REGEX = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';

    /** @var array<string, array<int, array{0:float, 1:int}>> */
    private static array $scoreState = [];

    public static function isValidUuid($value): bool
    {
        if ($value === null || (!is_string($value) && !is_numeric($value))) {
            return false;
        }
        $text = trim((string) $value);
        if (strlen($text) !== 36) {
            return false;
        }
        return RegexGuard::match(self::UUID_REGEX, $text) === 1;
    }

    public static function isMalformedUuid($value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (!is_string($value) && !is_numeric($value)) {
            return true;
        }
        if (trim((string) $value) === '') {
            return false;
        }
        return !self::isValidUuid($value);
    }

    /**
     * @return array{enabled:bool, window_seconds:int, block_threshold:int, malformed_weight:int, not_found_weight:int, success_decay:int}
     */
    public static function getUuidScoreDefaults(): array
    {
        return [
            'enabled' => true,
            'window_seconds' => 60,
            'block_threshold' => 5,
            'malformed_weight' => 5,
            'not_found_weight' => 1,
            'success_decay' => 2,
        ];
    }

    /**
     * Record a UUID security signal for $subject and return ['score' => int, 'blocked' => bool].
     *
     * Supported signals: 'malformed', 'not_found', 'success'.
     *
     * @param array<string, mixed> $config
     * @return array{score:int, blocked:bool}
     */
    public static function recordUuidSignal(
        string $subject,
        string $signal,
        ?float $now = null,
        array $config = []
    ): array {
        $cfg = array_merge(self::getUuidScoreDefaults(), $config);
        if (!((bool) ($cfg['enabled'] ?? true))) {
            return ['score' => 0, 'blocked' => false];
        }

        $weightMap = [
            'malformed' => (int) ($cfg['malformed_weight'] ?? 5),
            'not_found' => (int) ($cfg['not_found_weight'] ?? 1),
            'success' => -((int) ($cfg['success_decay'] ?? 2)),
        ];
        $delta = $weightMap[$signal] ?? 0;
        if ($delta === 0) {
            return ['score' => 0, 'blocked' => false];
        }

        $ts = $now !== null ? $now : microtime(true);
        $window = max(1, (int) ($cfg['window_seconds'] ?? 60));
        $threshold = max(1, (int) ($cfg['block_threshold'] ?? 5));
        $key = $subject !== '' ? $subject : 'unknown';

        $cutoff = $ts - $window;
        $events = array_values(array_filter(
            self::$scoreState[$key] ?? [],
            static function (array $event) use ($cutoff): bool {
                return $event[0] >= $cutoff;
            }
        ));
        $events[] = [$ts, $delta];
        self::$scoreState[$key] = $events;

        $score = 0;
        foreach ($events as $event) {
            $score += $event[1];
        }

        return [
            'score' => $score,
            'blocked' => $score >= $threshold,
        ];
    }

    public static function clearUuidScoreState(?string $subject = null): void
    {
        if ($subject === null) {
            self::$scoreState = [];
            return;
        }
        unset(self::$scoreState[$subject]);
    }
}
