<?php

namespace AIWAF\Core;

class MiddlewarePlan
{
    const AUTO_SENTINELS = ['all', 'auto', 'aiwaf.all'];

    public static function isAutoSelection(?array $requested): bool
    {
        if ($requested === null) {
            return false;
        }
        foreach ($requested as $item) {
            if (in_array(strtolower(trim((string)$item)), self::AUTO_SENTINELS, true)) {
                return true;
            }
        }
        return false;
    }

    public static function shouldEnableLogging(?string $accessLog): bool
    {
        return empty(trim((string)$accessLog));
    }

    public static function shouldEnableGeo(
        bool $geoEnabledFlag,
        ?array $staticBlockCountries,
        ?array $dynamicBlockCountries
    ): bool {
        if ($geoEnabledFlag) {
            return true;
        }
        if (!empty($staticBlockCountries)) {
            foreach ($staticBlockCountries as $c) {
                if (!empty(trim((string)$c))) return true;
            }
        }
        if (!empty($dynamicBlockCountries)) {
            foreach ($dynamicBlockCountries as $c) {
                if (!empty(trim((string)$c))) return true;
            }
        }
        return false;
    }

    public static function shouldEnableUuidTamper(?bool $hasUuidRoutes): bool
    {
        if ($hasUuidRoutes === null) {
            return true;
        }
        return $hasUuidRoutes;
    }

    public static function planEnabledMiddlewares(
        array $orderedAvailable,
        ?array $requested,
        ?array $disabled,
        ?string $accessLog,
        bool $geoEnabledFlag,
        ?array $staticBlockCountries,
        ?array $dynamicBlockCountries,
        ?bool $hasUuidRoutes = null
    ): array {
        $disabledSet = [];
        if ($disabled !== null) {
            foreach ($disabled as $d) {
                $disabledSet[] = (string)$d;
            }
        }
        
        $allSet = $orderedAvailable;
        $enabled = [];

        if ($requested === null) {
            $enabled = $allSet;
        } elseif (self::isAutoSelection($requested)) {
            $enabled = $allSet;
            
            if (!self::shouldEnableLogging($accessLog)) {
                $enabled = array_diff($enabled, ['logging', 'logging_middleware']);
            }
            if (in_array('geo_block', $enabled) && !self::shouldEnableGeo($geoEnabledFlag, $staticBlockCountries, $dynamicBlockCountries)) {
                $enabled = array_diff($enabled, ['geo_block']);
            }
            if (in_array('uuid_tamper', $enabled) && !self::shouldEnableUuidTamper($hasUuidRoutes)) {
                $enabled = array_diff($enabled, ['uuid_tamper']);
            }
        } else {
            foreach ($requested as $name) {
                if (in_array($name, $allSet)) {
                    $enabled[] = $name;
                }
            }
        }

        $finalEnabled = [];
        foreach ($enabled as $name) {
            if (!in_array($name, $disabledSet) && in_array($name, $allSet)) {
                $finalEnabled[] = $name;
            }
        }
        
        return array_values(array_unique($finalEnabled));
    }
}
