<?php
namespace AIWAF\Core;

final class BodySizePolicy
{
    /** @param resource $stream */
    public static function exceeds($stream, int $maxBytes): bool
    {
        if (!is_resource($stream)) throw new \InvalidArgumentException('Body stream is unavailable');
        $remaining = max(1, $maxBytes) + 1;
        while ($remaining > 0 && !feof($stream)) {
            $chunk = fread($stream, min(8192, $remaining));
            if ($chunk === false) throw new \RuntimeException('Cannot read request body');
            if ($chunk === '') break;
            $remaining -= strlen($chunk);
        }
        return $remaining === 0;
    }
}
