<?php
namespace AIWAF\RateLimit;

class InMemoryDriver implements DriverInterface
{
    private array $cache = [];
    private $clock;
    private int $calls = 0;
    /** Sweep keys with no recent requests this often, so long-running workers don't grow without bound. */
    private const SWEEP_EVERY = 1000;

    public function __construct(?callable $clock = null)
    {
        $this->clock = $clock ?: static function (): float { return microtime(true); };
    }

    public function increment(string $ip, int $periodSeconds): int
    {
        $now = ($this->clock)();
        $cutoff = $now - max(1, $periodSeconds);
        $timestamps = $this->cache[$ip] ?? [];
        $timestamps = array_values(array_filter($timestamps, static function ($time) use ($cutoff): bool {
            return $time > $cutoff;
        }));
        $timestamps[] = $now;
        $this->cache[$ip] = $timestamps;
        if (++$this->calls % self::SWEEP_EVERY === 0) {
            foreach ($this->cache as $key => $times) {
                if ($times === [] || end($times) <= $now - 86400) { // Windows are at most a day.
                    unset($this->cache[$key]);
                }
            }
        }
        return count($timestamps);
    }
}
