<?php
namespace AIWAF\RateLimit;

final class RedisSlidingDriver implements DriverInterface
{
    private $redis;
    private $clock;

    private const SCRIPT = <<<'LUA'
local key = KEYS[1]
local cutoff = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local member = ARGV[3]
local ttl = tonumber(ARGV[4])
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
redis.call('ZADD', key, now, member)
local count = redis.call('ZCARD', key)
redis.call('EXPIRE', key, ttl)
return count
LUA;

    public function __construct($redis, ?callable $clock = null)
    {
        $this->redis = $redis;
        $this->clock = $clock ?: static function (): float { return microtime(true); };
    }

    public function increment(string $key, int $periodSeconds): int
    {
        $window = max(1, $periodSeconds);
        $now = ($this->clock)();
        $redisKey = 'aiwaf:rate:' . hash('sha256', $key);
        $member = sprintf('%.6F:', $now) . bin2hex(random_bytes(8));
        $result = $this->redis->eval(self::SCRIPT,
            [$redisKey, (string) ($now - $window), (string) $now, $member, (string) ($window + 1)], 1);
        if (!is_int($result)) {
            throw new \RuntimeException('Redis rate limit update failed');
        }
        return $result;
    }
}
