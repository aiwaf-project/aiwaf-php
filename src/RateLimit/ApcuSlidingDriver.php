<?php

declare(strict_types=1);

namespace AIWAF\RateLimit;

/**
 * Sliding-window rate limit driver backed by APCu with CAS retry loop.
 */
final class ApcuSlidingDriver implements DriverInterface
{
    /** @var callable */
    private $clock;
    private string $prefix;

    public function __construct(?callable $clock = null, string $prefix = 'aiwaf:rl:')
    {
        $this->clock = $clock ?: static function (): float {
            return microtime(true);
        };
        $this->prefix = $prefix;
    }

    public function increment(string $ip, int $periodSeconds): int
    {
        $window = max(1, $periodSeconds);
        $now = (float) ($this->clock)();
        $cutoff = $now - $window;
        $key = $this->prefix . hash('sha256', $ip);

        // apcu_store overwrites, so hold a short lock (apcu_add is atomic) around the
        // read-modify-write; otherwise concurrent workers overwrite each other's timestamps.
        $lock = $key . ':lock';
        for ($attempt = 0; $attempt < 200; $attempt++) {
            if (!apcu_add($lock, 1, 2)) {
                usleep(500);
                continue;
            }
            try {
                $ok = false;
                $raw = apcu_fetch($key, $ok);
                $timestamps = [];
                if ($ok && is_string($raw)) {
                    $decoded = json_decode($raw, true);
                    if (is_array($decoded)) {
                        foreach ($decoded as $ts) {
                            if (is_numeric($ts) && (float) $ts > $cutoff) {
                                $timestamps[] = (float) $ts;
                            }
                        }
                    }
                }
                $timestamps[] = $now;
                $payload = json_encode($timestamps);
                if ($payload === false) {
                    throw new \RuntimeException('Failed to encode APCu sliding window');
                }
                if (!apcu_store($key, $payload, $window)) {
                    throw new \RuntimeException('Unable to update APCu rate limit window');
                }
                return count($timestamps);
            } finally {
                apcu_delete($lock);
            }
        }

        throw new \RuntimeException('Unable to update APCu rate limit window');
    }
}
