<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Route-aware IP/keyword decision engine ported from aiwaf.core.ip_keyword.
 */
final class KeywordPolicy
{
    public const INHERENTLY_MALICIOUS_PATTERNS = [
        'hack',
        'exploit',
        'attack',
        'malicious',
        'evil',
        'backdoor',
        'inject',
        'xss',
    ];

    public const VERY_STRONG_ATTACK_PATTERNS = [
        'union+select',
        'drop+table',
        '<script',
        'javascript:',
        'onload=',
        'onerror=',
        '${',
        '{{',
        'eval(',
    ];

    public const PROBE_PATH_PATTERNS = [
        '~(^|/)\.(?:env|git|htaccess|htpasswd)(/|$)~i',
        '~\.(?:php|asp|aspx|jsp|cgi|bak|sql)(/|$)~i',
        '~xmlrpc\.php~i',
    ];

    /**
     * @return array<int, string>
     */
    public static function extractPathSegments(string $path): array
    {
        $value = ltrim(strtolower($path), '/');
        $parts = preg_split('/\W+/', $value, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($parts)) {
            return [];
        }
        $segments = [];
        foreach ($parts as $seg) {
            if (strlen($seg) > 3) {
                $segments[] = $seg;
            }
        }
        return $segments;
    }

    /**
     * @param array<string, mixed> $params
     * @return array{block_reason:?string, learned_keywords:array<int, string>, segments:array<int, string>}
     */
    public static function evaluate(array $params): array
    {
        $path = (string) ($params['path'] ?? '');
        $queryKeys = array_map('strval', (array) ($params['query_keys'] ?? []));
        $pathExists = (bool) ($params['path_exists'] ?? false);
        $learningEnabled = (bool) ($params['keyword_learning_enabled'] ?? false);
        $staticKeywords = array_map('strtolower', array_map('strval', (array) ($params['static_keywords'] ?? [])));
        $dynamicKeywords = array_map('strtolower', array_map('strval', (array) ($params['dynamic_keywords'] ?? [])));
        $legitimateSet = array_flip(array_map('strtolower', array_map('strval', (array) ($params['legitimate_keywords'] ?? []))));
        $exemptSet = array_flip(array_map('strtolower', array_map('strval', (array) ($params['exempt_keywords'] ?? []))));
        $safePrefixes = array_values(array_filter(array_map('strtolower', array_map('strval', (array) ($params['safe_prefixes'] ?? []))), static function (string $p): bool {
            return $p !== '';
        }));
        $maliciousSet = array_flip(array_map('strtolower', array_map('strval', (array) ($params['malicious_keywords'] ?? []))));
        $isMaliciousContext = $params['is_malicious_context'] ?? static function (string $seg): bool {
            return false;
        };

        $rawPath = strtolower($path);
        $normalizedPath = ltrim($rawPath, '/');
        $segments = self::extractPathSegments($rawPath);
        $learnedKeywords = [];

        if ($learningEnabled && !$pathExists) {
            foreach ($segments as $seg) {
                if (!isset($legitimateSet[$seg]) && !isset($exemptSet[$seg]) && (bool) $isMaliciousContext($seg)) {
                    $learnedKeywords[] = $seg;
                }
            }
        }

        if (!$pathExists) {
            foreach (self::PROBE_PATH_PATTERNS as $pattern) {
                if (RegexGuard::match($pattern, $rawPath) === 1) {
                    return [
                        'block_reason' => 'Keyword block: Inherently suspicious: probe path',
                        'learned_keywords' => $learnedKeywords,
                        'segments' => $segments,
                    ];
                }
            }
        }

        $allKw = array_unique(array_merge($staticKeywords, $dynamicKeywords));
        $suspiciousKw = [];
        $startsSafe = false;
        foreach ($safePrefixes as $prefix) {
            if (strpos($normalizedPath, $prefix) === 0) {
                $startsSafe = true;
                break;
            }
        }
        foreach ($allKw as $kw) {
            if ($kw === '' || isset($exemptSet[$kw])) {
                continue;
            }
            if (isset($legitimateSet[$kw]) && $pathExists && !((bool) $isMaliciousContext($kw))) {
                continue;
            }
            if ($startsSafe) {
                continue;
            }
            $suspiciousKw[$kw] = true;
        }

        foreach ($segments as $seg) {
            $isSuspicious = false;
            $blockReason = '';
            if (isset($suspiciousKw[$seg])) {
                $isSuspicious = true;
                $blockReason = 'Learned keyword: ' . $seg;
            } elseif (!$pathExists && !isset($legitimateSet[$seg])) {
                $inherent = false;
                foreach (self::INHERENTLY_MALICIOUS_PATTERNS as $pat) {
                    if (strpos($seg, $pat) !== false) {
                        $inherent = true;
                        break;
                    }
                }
                if ($inherent || (bool) $isMaliciousContext($seg)) {
                    $isSuspicious = true;
                    $blockReason = 'Inherently suspicious: ' . $seg;
                }
            }

            if (!$isSuspicious) {
                continue;
            }

            if ($pathExists) {
                $malCount = 0;
                foreach ($segments as $s) {
                    if (isset($maliciousSet[$s])) {
                        $malCount++;
                    }
                }
                $hasCmdParam = false;
                foreach (['cmd', 'exec', 'system'] as $p) {
                    if (in_array($p, $queryKeys, true)) {
                        $hasCmdParam = true;
                        break;
                    }
                }
                $signals = (strpos($rawPath, '../') !== false ? 1 : 0)
                    + (strpos($rawPath, '..\\') !== false ? 1 : 0)
                    + ($hasCmdParam ? 1 : 0)
                    + (substr_count($rawPath, '%') > 5 ? 1 : 0)
                    + ($malCount > 2 ? 1 : 0);

                $veryStrong = $signals >= 2;
                if (!$veryStrong) {
                    foreach (self::VERY_STRONG_ATTACK_PATTERNS as $pat) {
                        if (strpos($rawPath, $pat) !== false) {
                            $veryStrong = true;
                            break;
                        }
                    }
                }
                if (!$veryStrong) {
                    continue;
                }
            }

            if ((bool) $isMaliciousContext($seg) || !$pathExists) {
                return [
                    'block_reason' => 'Keyword block: ' . $blockReason,
                    'learned_keywords' => $learnedKeywords,
                    'segments' => $segments,
                ];
            }
        }

        return [
            'block_reason' => null,
            'learned_keywords' => $learnedKeywords,
            'segments' => $segments,
        ];
    }
}
