<?php

namespace AIWAF\Core;

use AIWAF\Config;

/**
 * Policy export/import bundle helpers for allowlist, blocklist, keywords, geo, and path exemptions.
 */
final class PolicyBundle
{
    /**
     * @return array<string, mixed>
     */
    public static function export(?RuntimeConfig $config = null): array
    {
        $cfg = $config ?? Config::toRuntimeConfig();
        $store = StorageBackend::resolve($cfg);
        $dataDir = (string) $cfg->get('storage.data_dir', StorageSchema::DEFAULT_DATA_DIR);
        $pathExemptions = is_dir($dataDir) ? (new PolicyCsvStorage($dataDir))->readPathExemptions() : [];

        return [
            'schema_version' => 1,
            'exported_at' => gmdate('c'),
            'storage_backend' => $store->getBackendName(),
            'allowlist' => $store->readAllowlist(),
            'blocklist' => $store->allEntries(),
            'keywords' => $store->readKeywordCounts(),
            'geo_blocked_countries' => $store->readGeoBlockedCountries(),
            'path_exemptions' => $pathExemptions,
        ];
    }

    /**
     * @param array<string, mixed> $bundle
     * @return array<string, int>
     */
    public static function import(array $bundle, ?RuntimeConfig $config = null): array
    {
        $cfg = $config ?? Config::toRuntimeConfig();
        $store = StorageBackend::resolve($cfg);
        $dataDir = (string) $cfg->get('storage.data_dir', StorageSchema::DEFAULT_DATA_DIR);

        $counts = [
            'allowlist' => 0,
            'blocklist' => 0,
            'keywords' => 0,
            'geo_blocked_countries' => 0,
            'path_exemptions' => 0,
        ];

        foreach ((array) ($bundle['allowlist'] ?? []) as $ip) {
            if (is_string($ip) && $ip !== '' && $store->updateExemption('add', $ip)) {
                $counts['allowlist']++;
            }
        }

        $now = time();
        foreach ((array) ($bundle['blocklist'] ?? []) as $entry) {
            if (!is_array($entry) || empty($entry['ip'])) {
                continue;
            }
            $remaining = self::remainingSeconds($entry, $now);
            if ($remaining === 0) {
                continue; // Expired since the export.
            }
            $store->blockIp(
                (string) $entry['ip'],
                (string) ($entry['reason'] ?? 'Imported block'),
                $remaining,
                is_array($entry['extended_request_info'] ?? null) ? $entry['extended_request_info'] : null,
                false
            );
            $counts['blocklist']++;
        }

        foreach ((array) ($bundle['keywords'] ?? []) as $k => $v) {
            $kw = is_int($k) ? (string) $v : (string) $k;
            $cnt = is_int($k) ? 1 : max(1, (int) $v);
            if ($kw !== '') {
                $store->addKeyword($kw, $cnt);
                $counts['keywords']++;
            }
        }

        foreach ((array) ($bundle['geo_blocked_countries'] ?? []) as $cc) {
            if (is_string($cc) && trim($cc) !== '') {
                $store->updateCountry($cc, false);
                $counts['geo_blocked_countries']++;
            }
        }

        if (!empty($bundle['path_exemptions']) && is_array($bundle['path_exemptions'])) {
            $csv = new PolicyCsvStorage($dataDir);
            foreach ($bundle['path_exemptions'] as $path => $reason) {
                if (is_string($path) && $path !== '' && $csv->updatePathExemption($path, (string) $reason)) {
                    $counts['path_exemptions']++;
                }
            }
        }

        return $counts;
    }

    /**
     * Seconds left on an exported block: null when permanent, 0 when it has already expired.
     *
     * @param array<string, mixed> $entry
     */
    private static function remainingSeconds(array $entry, int $now): ?int
    {
        $expiresAt = $entry['expires_at'] ?? null;
        if ($expiresAt === null || $expiresAt === '') {
            $duration = $entry['duration'] ?? null;
            $blockedAt = $entry['blocked_at'] ?? ($entry['timestamp'] ?? null);
            if (!empty($entry['permanent']) || !is_numeric($duration) || (float) $duration <= 0 || !is_numeric($blockedAt)) {
                return null;
            }
            $expiresAt = (float) $blockedAt + (float) $duration;
        }
        if (!is_numeric($expiresAt)) {
            return null;
        }
        $left = (int) ceil((float) $expiresAt - $now);
        return $left > 0 ? $left : 0;
    }
}
