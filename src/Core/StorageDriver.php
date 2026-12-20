<?php

namespace AIWAF\Core;

/**
 * Storage supplied by the host application, for one it already has a connection to (WordPress's
 * $wpdb, say). Register it with StorageBackend::useDriver(); while it is registered, the
 * blocklist, learned keywords, exempt addresses and blocked countries are kept there instead of
 * in the storage.backend AIWAF would otherwise use.
 *
 * A driver only stores and returns values. Block expiry, repeat offences and keyword counting
 * stay in AIWAF: a block entry is an array to save as given and return unchanged (as JSON, say),
 * and an expired entry is removed through deleteBlock().
 */
interface StorageDriver
{
    /**
     * The block entry saved for $ip, exactly as putBlock() was given it, or null.
     *
     * @return array<string, mixed>|null
     */
    public function getBlock(string $ip): ?array;

    /**
     * Saves $entry for $entry['ip'], replacing any entry for that address.
     *
     * @param array<string, mixed> $entry
     */
    public function putBlock(array $entry): void;

    public function deleteBlock(string $ip): void;

    /**
     * Every saved block entry, expired ones included.
     *
     * @return array<int, array<string, mixed>>
     */
    public function allBlocks(): array;

    /**
     * Learned keywords and how often each was seen.
     *
     * @return array<string, int>
     */
    public function keywordCounts(): array;

    /** Adds $count to the keyword's count, saving it with $count if it's new. */
    public function addKeyword(string $keyword, int $count): void;

    public function removeKeyword(string $keyword): void;

    public function clearKeywords(): void;

    /**
     * Exempt addresses and networks.
     *
     * @return array<int, string>
     */
    public function allowlist(): array;

    /** Adds $value unless it's already there. */
    public function addAllowlist(string $value): void;

    public function removeAllowlist(string $value): void;

    /**
     * Blocked countries, as upper-case ISO codes.
     *
     * @return array<int, string>
     */
    public function geoCountries(): array;

    /** Adds $code unless it's already there. */
    public function addGeoCountry(string $code): void;

    public function removeGeoCountry(string $code): void;
}
