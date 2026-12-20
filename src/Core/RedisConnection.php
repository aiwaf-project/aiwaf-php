<?php

declare(strict_types=1);

namespace AIWAF\Core;

final class RedisConnection
{
    public static function connect(RuntimeConfig $config): \Redis
    {
        if (!class_exists(\Redis::class)) {
            throw new \RuntimeException('Redis extension is unavailable.');
        }

        $host = (string) $config->get('rate_limiting.redis.host', '127.0.0.1');
        $port = (int) $config->get('rate_limiting.redis.port', 6379);
        $timeout = (float) $config->get('rate_limiting.redis.timeout', 1.5);
        $password = $config->get('rate_limiting.redis.password');
        $database = (int) $config->get('rate_limiting.redis.database', 0);
        $username = null;
        $tls = false;
        $url = trim((string) $config->get('rate_limiting.redis_url', ''));
        if ($url !== '') {
            $parts = parse_url($url);
            if (!is_array($parts) || !in_array(strtolower((string) ($parts['scheme'] ?? '')), ['redis', 'rediss'], true)
                || !isset($parts['host']) || isset($parts['query']) || isset($parts['fragment'])) {
                throw new \InvalidArgumentException('Invalid AIWAF_REDIS_URL');
            }
            $host = (string) $parts['host'];
            $port = (int) ($parts['port'] ?? 6379);
            $username = isset($parts['user']) ? rawurldecode((string) $parts['user']) : null;
            $password = isset($parts['pass']) ? rawurldecode((string) $parts['pass']) : null;
            if (isset($parts['path']) && $parts['path'] !== '' && $parts['path'] !== '/') {
                if (!preg_match('~^/[0-9]+$~', (string) $parts['path'])) {
                    throw new \InvalidArgumentException('Invalid Redis database in AIWAF_REDIS_URL');
                }
                $database = (int) substr((string) $parts['path'], 1);
            }
            if (strtolower((string) $parts['scheme']) === 'rediss') {
                $host = 'tls://' . $host;
                $tls = true;
            }
        }

        $redis = new \Redis();
        $connected = $tls
            ? $redis->connect($host, $port, $timeout, null, 0, 0, ['stream' => ['verify_peer' => true, 'verify_peer_name' => true]])
            : $redis->connect($host, $port, $timeout);
        if (!$connected) {
            throw new \RuntimeException('Unable to connect to Redis.');
        }
        if (is_string($password) && $password !== '') {
            $auth = $username !== null && $username !== '' ? [$username, $password] : $password;
            if (!$redis->auth($auth)) {
                throw new \RuntimeException('Redis authentication failed.');
            }
        }
        if ($database > 0 && !$redis->select($database)) {
            throw new \RuntimeException('Redis database selection failed.');
        }
        return $redis;
    }
}
