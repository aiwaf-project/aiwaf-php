<?php
namespace AIWAF;

use AIWAF\Core\StorageBackend;

class IPBlocker
{
    public static function blockIp(
        string $ip,
        string $reason = 'Runtime block',
        ?int $duration = null,
        ?array $extendedRequestInfo = null,
        bool $useReputation = false,
        int $permanentThreshold = 5
    ): void {
        StorageBackend::resolve()->blockIp(
            $ip,
            $reason,
            $duration,
            $extendedRequestInfo,
            $useReputation,
            $permanentThreshold
        );
        Utils::log("Blocking IP: $ip");
    }

    public static function blockTemporaryIp(string $ip, string $reason = 'Temporary block', int $durationSeconds = 3600): void
    {
        self::blockIp($ip, $reason, max(1, $durationSeconds));
    }

    public static function blockPermanentIp(string $ip, string $reason = 'Permanent block'): void
    {
        self::blockIp($ip, $reason, null);
    }

    public static function getBlockedIps(): array
    {
        return StorageBackend::resolve()->allBlockedIps();
    }

    public static function isBlocked(string $ip): bool
    {
        return StorageBackend::resolve()->isBlocked($ip);
    }

    public static function unblockIp(string $ip): void
    {
        StorageBackend::resolve()->unblockIp($ip);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function getBlockedEntries(): array
    {
        return StorageBackend::resolve()->allEntries();
    }

    /**
     * @return array<string, mixed>|null
     */
    public static function getBlockedInfo(string $ip): ?array
    {
        return StorageBackend::resolve()->getBlock($ip);
    }
}
