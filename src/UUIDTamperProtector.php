<?php
namespace AIWAF;

use AIWAF\Core\UuidTamper;

class UUIDTamperProtector
{
    public static function isSuspicious(string $path): bool
    {
        if (preg_match('/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12})/', $path, $matches)) {
            return false;
        }
        return true;
    }

    public static function isValidUuid($value): bool
    {
        return UuidTamper::isValidUuid($value);
    }

    public static function isMalformedUuid($value): bool
    {
        return UuidTamper::isMalformedUuid($value);
    }

    /**
     * @param array<string, mixed> $config
     * @return array{score:int, blocked:bool}
     */
    public static function recordSignal(string $subject, string $signal, ?float $now = null, array $config = []): array
    {
        return UuidTamper::recordUuidSignal($subject, $signal, $now, $config);
    }
}
