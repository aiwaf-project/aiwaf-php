<?php
namespace AIWAF\Core;

final class FormTiming
{
    public const DEFAULT_TTL_SECONDS = 300;

    public static function isAuthenticatedSession(array $session, string $sessionId): bool
    {
        if ($sessionId === '') {
            return false;
        }
        if (!empty($session['_auth_user_id'])) {
            return true;
        }
        foreach ($session as $key => $value) {
            if (is_string($key) && strpos($key, '_security_') === 0 && !empty($value)) {
                return true;
            }
        }
        return false;
    }

    private string $directory;
    /** @var callable */
    private $clock;
    private ?HoneypotCache $cache;
    private int $ttlSeconds;

    public function __construct(
        string $directory,
        ?callable $clock = null,
        ?HoneypotCache $cache = null,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS
    ) {
        $this->directory = $directory;
        $this->clock = $clock ?: static function (): float { return microtime(true); };
        $this->cache = $cache;
        $this->ttlSeconds = max(1, $ttlSeconds);
    }

    public function evaluate(string $ip, string $method, string $path, float $minSeconds, float $maxSeconds): string
    {
        $now = ($this->clock)();
        $methodUpper = strtoupper($method);
        if ($this->cache !== null) {
            if ($methodUpper === 'GET') {
                $this->cache->setTimestamp($ip, $now, $now + $this->ttlSeconds, $this->ttlSeconds);
                return 'allow';
            }
            if ($methodUpper !== 'POST') {
                return 'allow';
            }
            $pair = $this->cache->getTimestamp($ip);
            if ($pair === null) {
                return 'allow';
            }
            $stored = $pair[0];
            $elapsed = $now - $stored;
            if ($elapsed > $maxSeconds) {
                $this->cache->clearTimestamp($ip);
                return 'page_expired';
            }
            return $elapsed < self::effectiveMinFormTime($path, $minSeconds) ? 'block' : 'allow';
        }

        $file = rtrim($this->directory, '/') . '/' . hash('sha256', $ip) . '.time';
        if ($methodUpper === 'GET') {
            if (!is_dir($this->directory) && !mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
                throw new \RuntimeException('Cannot create form timing directory');
            }
            $temporary = $file . '.' . bin2hex(random_bytes(6)) . '.tmp';
            if (file_put_contents($temporary, (string) $now, LOCK_EX) === false || !rename($temporary, $file)) {
                @unlink($temporary);
                throw new \RuntimeException('Cannot write form timing state');
            }
            return 'allow';
        }
        if ($methodUpper !== 'POST' || !is_file($file)) return 'allow';
        $stored = file_get_contents($file);
        if ($stored === false || !is_numeric($stored)) return 'allow';
        $elapsed = $now - (float) $stored;
        if ($elapsed > $maxSeconds) {
            @unlink($file);
            return 'page_expired';
        }
        return $elapsed < self::effectiveMinFormTime($path, $minSeconds) ? 'block' : 'allow';
    }

    public static function effectiveMinFormTime(string $path, float $baseMinFormTime): float
    {
        $loginPrefixes = ['/admin/login/', '/login/', '/accounts/login/', '/auth/login/', '/signin/'];
        $normalized = strtolower(rtrim($path, '/') . '/');
        foreach ($loginPrefixes as $prefix) {
            if (strpos($normalized, $prefix) === 0) {
                return 0.1;
            }
        }
        return $baseMinFormTime;
    }
}
