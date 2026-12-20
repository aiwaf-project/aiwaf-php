<?php

declare(strict_types=1);

namespace AIWAF\Core;

/** Makes PCRE engine failures distinct from a regular no-match result. */
final class RegexGuard
{
    public static function match(string $pattern, string $subject, ?array &$matches = null, int $flags = 0, int $offset = 0): int
    {
        $result = @preg_match($pattern, $subject, $matches, $flags, $offset);
        if ($result === false) {
            throw self::failure();
        }
        return $result;
    }

    public static function matchAll(string $pattern, string $subject, ?array &$matches = null, int $flags = PREG_PATTERN_ORDER, int $offset = 0): int
    {
        $result = @preg_match_all($pattern, $subject, $matches, $flags, $offset);
        if ($result === false) {
            throw self::failure();
        }
        return $result;
    }

    public static function replace(string $pattern, string $replacement, string $subject): string
    {
        $result = @preg_replace($pattern, $replacement, $subject);
        if ($result === null) {
            throw self::failure();
        }
        return $result;
    }

    private static function failure(): RegexFailure
    {
        return new RegexFailure('PCRE inspection failed (' . preg_last_error_msg() . ')');
    }
}
