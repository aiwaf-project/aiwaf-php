<?php

namespace AIWAF\Core;

/**
 * Helpers for inspecting and migrating legacy blocklist records to current reputation schema.
 * Mirrors Python's aiwaf.core.blocklist_migration.
 */
final class BlocklistMigration
{
    /**
     * @param mixed $reason
     * @return array<string, mixed>
     */
    public static function legacyMetadata($reason = null, ?float $now = null): array
    {
        $ts = $now ?? (float) time();
        $detail = trim((string) ($reason ?? 'legacy block'));
        if ($detail === '') {
            $detail = 'legacy block';
        }

        return [
            'reason' => $detail,
            'reputation_reason' => 'legacy_blocklist',
            'reasons' => ['legacy_blocklist', $detail],
            'score' => 100,
            'offenses' => 1,
            'blocked_at' => $ts,
            'expires_at' => null,
            'duration' => null,
            'permanent' => true,
        ];
    }

    /**
     * Inspect legacy entries in CSV directory (entries without reputation metadata).
     *
     * @return array<int, array<string, mixed>>
     */
    public static function listLegacyCsvEntries(string $dataDir): array
    {
        if (!is_dir($dataDir)) {
            return [];
        }
        $csv = new PolicyCsvStorage($dataDir);
        $blocks = $csv->readBlocklistEntries();
        $legacy = [];
        foreach ($blocks as $entry) {
            if (!self::hasReputationMetadata($entry)) {
                $legacy[] = $entry;
            }
        }
        return $legacy;
    }

    /**
     * Upgrade CSV blocklist.csv entries lacking reputation metadata.
     *
     * @return array{total:int, legacy:int, migrated:int}
     */
    public static function migrateCsvDirectory(string $dataDir, ?float $now = null): array
    {
        $csv = new PolicyCsvStorage($dataDir);
        $blocks = $csv->readBlocklistEntries();
        $total = count($blocks);
        $legacy = 0;
        $migrated = 0;
        $ts = $now ?? (float) time();

        foreach ($blocks as $ip => $entry) {
            if (!self::hasReputationMetadata($entry)) {
                $legacy++;
                $meta = self::legacyMetadata($entry['reason'] ?? null, $ts);
                $info = is_array($entry['extended_request_info'] ?? null) ? $entry['extended_request_info'] : [];
                $info['reputation'] = $meta;
                // 0 is permanent in the CSV store; null would apply a new progressive duration.
                $csv->blockIp((string) $ip, (string) $meta['reason'], $info, 0);
                $migrated++;
            }
        }

        return ['total' => $total, 'legacy' => $legacy, 'migrated' => $migrated];
    }

    /**
     * Remove legacy (un-upgraded) entries from CSV blocklist.csv.
     */
    public static function clearLegacyCsvEntries(string $dataDir): int
    {
        if (!is_dir($dataDir)) {
            return 0;
        }
        $csv = new PolicyCsvStorage($dataDir);
        $legacy = self::listLegacyCsvEntries($dataDir);
        $removed = 0;
        foreach ($legacy as $entry) {
            $ip = (string) ($entry['ip'] ?? '');
            if ($ip !== '' && $csv->unblockIp($ip)) {
                $removed++;
            }
        }
        return $removed;
    }

    /**
     * Migrate legacy JSON blocklist file (blocked_ips.json) or StorageBackend records in place.
     *
     * @return array{total:int, migrated:int}
     */
    public static function migrateStorage(StorageBackend $backend, ?float $now = null): array
    {
        $entries = $backend->allEntries();
        $migrated = 0;
        $ts = $now ?? (float) time();

        foreach ($entries as $entry) {
            $ip = (string) ($entry['ip'] ?? '');
            if ($ip === '' || self::hasReputationMetadata($entry)) {
                continue;
            }
            $meta = self::legacyMetadata($entry['reason'] ?? null, $ts);
            $info = is_array($entry['extended_request_info'] ?? null) ? $entry['extended_request_info'] : [];
            $info['reputation'] = $meta;
            $backend->blockIp($ip, $meta['reason'], null, $info, false);
            $migrated++;
        }

        return ['total' => count($entries), 'migrated' => $migrated];
    }

    private static function hasReputationMetadata(array $entry): bool
    {
        $rr = trim((string) ($entry['reputation_reason'] ?? ''));
        if ($rr !== '' && $rr[0] !== '[' && $rr[0] !== '{') {
            return true;
        }
        $info = $entry['extended_request_info'] ?? null;
        if (is_array($info) && (!empty($info['reputation']['reputation_reason']) || !empty($info['reputation_reason']))) {
            return true;
        }
        return false;
    }
}
