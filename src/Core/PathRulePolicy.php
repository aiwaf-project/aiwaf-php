<?php
namespace AIWAF\Core;

final class PathRulePolicy
{
    /**
     * The longest rule matching $path. A rule for a route template (a generated rule such as
     * /orders/{id}) matches that route: the template the framework matched when $template is
     * given, otherwise any path of the template's shape.
     */
    public static function bestRule(string $path, array $rules, ?string $template = null): ?array
    {
        $best = null;
        $bestLength = -1;
        $normalized = Exemptions::normalizePath($path, false);
        foreach ($rules as $rule) {
            if (!is_array($rule)) continue;
            $prefix = $rule['PREFIX'] ?? $rule['prefix'] ?? null;
            $pattern = $prefix ?? $rule['PATH'] ?? $rule['path'] ?? null;
            if (!is_string($pattern) || $pattern === '') continue;
            if (preg_match('/\{[^}]+\}/', $pattern) === 1) {
                $matches = $template !== null
                    ? RouteRisks::templateKey($pattern) === RouteRisks::templateKey($template)
                    : preg_match(RouteRisks::compileRoute(Exemptions::normalizePath($pattern, false))['pattern'], $normalized) === 1;
            } elseif ($prefix !== null) {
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

    /** Generated limits apply only where they're stricter than the global limit (the default). */
    public const MANIFEST_LIMITS_TIGHTEN = 'tighten';
    /** Generated limits replace the global limit on their routes, looser or not. */
    public const MANIFEST_LIMITS_REPLACE = 'replace';
    /** Generated limits are ignored; only the global limit and hand-written rules apply. */
    public const MANIFEST_LIMITS_OFF = 'off';
    public const MANIFEST_LIMIT_MODES = [self::MANIFEST_LIMITS_TIGHTEN, self::MANIFEST_LIMITS_REPLACE, self::MANIFEST_LIMITS_OFF];

    /**
     * The rate limit for $path as [max requests, window seconds, flood threshold].
     *
     * Precedence, most specific first: the route's own #[AiwafRateLimit] (applied by the caller),
     * then a hand-written path rule, then a limit `init` generated into the manifest, then the
     * global limit. A generated limit is a suggestion, so by default ($manifestMode "tighten") it
     * is used only when it allows fewer requests per second than the global limit; it never
     * loosens a limit you set. "replace" uses it as is, "off" ignores it.
     *
     * @return array{0: int, 1: int, 2: int}
     */
    public static function rateLimit(string $path, array $rules, int $max, int $window, int $flood, string $manifestMode = self::MANIFEST_LIMITS_TIGHTEN, ?string $template = null): array
    {
        // A rule you wrote wins over a generated one, even when the generated prefix is longer.
        $written = $generated = [];
        foreach ($rules as $rule) {
            if (is_array($rule) && self::rateValue($rule) !== []) {
                if (self::isGenerated($rule)) {
                    $generated[] = $rule;
                } else {
                    $written[] = $rule;
                }
            }
        }
        $rule = self::bestRule($path, $written, $template);
        if ($rule !== null) {
            return self::limitsOf(self::rateValue($rule), $max, $window, $flood);
        }
        $rule = self::bestRule($path, $generated, $template);
        if ($rule === null) {
            return [$max, $window, $flood];
        }
        $mode = in_array($manifestMode, self::MANIFEST_LIMIT_MODES, true) ? $manifestMode : self::MANIFEST_LIMITS_TIGHTEN;
        if ($mode === self::MANIFEST_LIMITS_OFF) {
            return [$max, $window, $flood];
        }
        [$ruleMax, $ruleWindow, $ruleFlood] = self::limitsOf(self::rateValue($rule), $max, $window, $flood);
        // ruleMax / ruleWindow < max / window, without dividing.
        if ($mode === self::MANIFEST_LIMITS_TIGHTEN && $ruleMax * $window >= $max * $ruleWindow) {
            return [$max, $window, $flood];
        }
        return [$ruleMax, $ruleWindow, $ruleFlood];
    }

    /** @return array<string, mixed> */
    private static function rateValue(array $rule): array
    {
        $value = $rule['RATE_LIMIT'] ?? $rule['rate_limit'] ?? [];
        return is_array($value) ? $value : [];
    }

    /**
     * A rule's limits, filled in from the global ones. The flood threshold is counted over the
     * same window as the limit, so without its own FLOOD it is scaled to the rule's window (40
     * per 10 seconds becomes 240 per minute) and kept above the rule's limit; otherwise a longer
     * window would turn ordinary use into a flood block.
     *
     * @return array{0: int, 1: int, 2: int}
     */
    private static function limitsOf(array $value, int $max, int $window, int $flood): array
    {
        $ruleMax = max(1, (int) ($value['MAX'] ?? $value['max'] ?? $max));
        $ruleWindow = max(1, (int) ($value['WINDOW'] ?? $value['window'] ?? $window));
        $ownFlood = $value['FLOOD'] ?? $value['flood'] ?? null;
        if ($ownFlood !== null) {
            return [$ruleMax, $ruleWindow, max(2, (int) $ownFlood)];
        }
        $scaled = (int) ceil($flood * $ruleWindow / max(1, $window));
        return [$ruleMax, $ruleWindow, max(2, $scaled, $ruleMax + 1)];
    }

    /** Whether $rule came from the generated route manifest rather than path_rules you wrote. */
    public static function isGenerated(array $rule): bool
    {
        return ($rule['SOURCE'] ?? $rule['source'] ?? null) === 'manifest';
    }

    public static function rateOverrides(string $path, array $rules): array
    {
        $rule = self::bestRule($path, $rules);
        if ($rule === null) return [];
        $value = $rule['RATE_LIMIT'] ?? $rule['rate_limit'] ?? [];
        return is_array($value) ? $value : [];
    }
}
