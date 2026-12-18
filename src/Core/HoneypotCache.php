<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Cache-backed honeypot GET timestamp store (parity with Python's HoneypotCache / RedisHoneypotCache).
 */
final class HoneypotCache
{
    public const DEFAULT_TTL_SECONDS = 300;
    public const DEFAULT_NAMESPACE = 'aiwaf:native:honeypot:v1';

    private string $namespace;
    /** @var callable fn(string $key): mixed */
    private $getter;
    /** @var callable fn(string $key, mixed $value, int $ttl): bool */
    private $setter;
    /** @var callable|null fn(string $key): void */
    private $deleter;

    public function __construct(
        callable $getter,
        callable $setter,
        ?callable $deleter = null,
        string $namespace = self::DEFAULT_NAMESPACE
    ) {
        if ($namespace === '' || strlen($namespace) > 100) {
            throw new \InvalidArgumentException('honeypot_cache_namespace must be a nonempty string of at most 100 bytes');
        }
        $this->getter = $getter;
        $this->setter = $setter;
        $this->deleter = $deleter;
        $this->namespace = $namespace;
    }

    public static function fromRedis(\Redis $redis, string $namespace = self::DEFAULT_NAMESPACE): self
    {
        return new self(
            static function (string $key) use ($redis) {
                $raw = $redis->get($key);
                if ($raw === false || $raw === null) {
                    return null;
                }
                $decoded = json_decode((string) $raw, true);
                return $decoded;
            },
            static function (string $key, $value, int $ttl) use ($redis): bool {
                $encoded = json_encode($value);
                if ($encoded === false) {
                    return false;
                }
                return (bool) $redis->setex($key, max(1, $ttl), $encoded);
            },
            static function (string $key) use ($redis): void {
                $redis->del($key);
            },
            $namespace
        );
    }

    public static function fromApcu(string $namespace = self::DEFAULT_NAMESPACE): self
    {
        return new self(
            static function (string $key) {
                $ok = false;
                $val = apcu_fetch($key, $ok);
                return $ok ? $val : null;
            },
            static function (string $key, $value, int $ttl): bool {
                return apcu_store($key, $value, max(1, $ttl));
            },
            static function (string $key): void {
                apcu_delete($key);
            },
            $namespace
        );
    }

    public function key(string $ip): string
    {
        return $this->namespace . ':' . hash('sha256', $ip);
    }

    /**
     * @return array{0:float, 1:float}|null
     */
    public function getTimestamp(string $ip): ?array
    {
        $value = ($this->getter)($this->key($ip));
        if ($value === null) {
            return null;
        }
        if (is_numeric($value)) {
            $ts = (float) $value;
            return is_finite($ts) ? [$ts, $ts + self::DEFAULT_TTL_SECONDS] : null;
        }
        if (!is_array($value) || count($value) !== 2) {
            throw new \UnexpectedValueException('Invalid cached honeypot timestamp');
        }
        $ts = $value[0] ?? null;
        $exp = $value[1] ?? null;
        if (is_bool($ts) || is_bool($exp) || !is_numeric($ts) || !is_numeric($exp)) {
            throw new \UnexpectedValueException('Invalid cached honeypot timestamp');
        }
        $tsF = (float) $ts;
        $expF = (float) $exp;
        if (!is_finite($tsF) || !is_finite($expF)) {
            throw new \UnexpectedValueException('Invalid cached honeypot timestamp');
        }
        return [$tsF, $expF];
    }

    public function setTimestamp(string $ip, float $timestamp, float $expiresAt, int $ttlSeconds = self::DEFAULT_TTL_SECONDS): void
    {
        $ok = ($this->setter)($this->key($ip), [$timestamp, $expiresAt], max(1, $ttlSeconds));
        if ($ok === false) {
            throw new \RuntimeException('Honeypot cache write failed');
        }
    }

    public function clearTimestamp(string $ip): void
    {
        if ($this->deleter !== null) {
            ($this->deleter)($this->key($ip));
        }
    }
}
