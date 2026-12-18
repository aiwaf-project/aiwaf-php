<?php

declare(strict_types=1);

namespace AIWAF\Core;

final class GeoPolicy
{
    /**
     * @param string|array<int, string>|null $value
     * @return array<int, string>
     */
    public static function normalizeCountryList($value): array
    {
        if ($value === null || $value === '' || $value === []) {
            return [];
        }
        $values = is_array($value) ? $value : [$value];
        $normalized = [];
        foreach ($values as $item) {
            if (!is_scalar($item)) {
                continue;
            }
            $code = strtoupper(trim((string) $item));
            if ($code !== '') {
                $normalized[$code] = true;
            }
        }
        return array_keys($normalized);
    }

    /**
     * @param string|array<int, string>|null $allowCountries
     * @param string|array<int, string>|null $blockCountries
     * @param string|array<int, string>|null $dynamicBlocked
     * @return array{should_block:bool, country:string, reason:string}
     */
    public static function evaluate(
        string $country,
        $allowCountries = [],
        $blockCountries = [],
        $dynamicBlocked = []
    ): array {
        $normalizedCountry = strtoupper(trim($country));
        if ($normalizedCountry === '') {
            return ['should_block' => false, 'country' => '', 'reason' => ''];
        }

        $allow = self::normalizeCountryList($allowCountries);
        $block = self::normalizeCountryList($blockCountries);
        $dynamic = self::normalizeCountryList($dynamicBlocked);

        if ($allow !== []) {
            $blocked = !in_array($normalizedCountry, $allow, true);
        } else {
            $blocked = in_array($normalizedCountry, $block, true) || in_array($normalizedCountry, $dynamic, true);
        }

        return [
            'should_block' => $blocked,
            'country' => $normalizedCountry,
            'reason' => $blocked ? 'Geo blocked: ' . $normalizedCountry : '',
        ];
    }
}
