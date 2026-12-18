<?php
namespace AIWAF\Core;

final class PathRulePolicy
{
    public static function bestRule(string $path, array $rules): ?array
    {
        $best = null;
        $bestLength = -1;
        $normalized = Exemptions::normalizePath($path, false);
        foreach ($rules as $rule) {
            if (!is_array($rule)) continue;
            $prefix = $rule['PREFIX'] ?? $rule['prefix'] ?? null;
            $pattern = $prefix ?? $rule['PATH'] ?? $rule['path'] ?? null;
            if (!is_string($pattern) || $pattern === '') continue;
            if ($prefix !== null) {
                $match = Exemptions::normalizePath($pattern, true);
                $matches = $normalized === rtrim($match, '/') || strpos($normalized, $match) === 0;
            } else {
                $matches = Exemptions::isPathExempt($path, [$pattern], true, true);
            }
            if ($matches && strlen($pattern) > $bestLength) {
                $best = $rule;
                $bestLength = strlen($pattern);
            }
        }
        return $best;
    }

    public static function rateOverrides(string $path, array $rules): array
    {
        $rule = self::bestRule($path, $rules);
        if ($rule === null) return [];
        $value = $rule['RATE_LIMIT'] ?? $rule['rate_limit'] ?? [];
        return is_array($value) ? $value : [];
    }
}
