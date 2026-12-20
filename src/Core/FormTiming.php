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

    /**
     * The time from loading a page to posting its form, per client and page: a GET of a page
     * starts its clock, and a POST is timed against the page it was sent from ($formPage, the
     * Referer's path, or the POST's own path when there is none). Keyed by page as well as client,
     * so another request in between (a script fetching a token, another visitor behind the same
     * address) neither restarts the clock nor counts as loading the form.
     */
    public function evaluate(string $ip, string $method, string $path, float $minSeconds, float $maxSeconds, ?string $formPage = null): string
    {
        $now = ($this->clock)();
        $methodUpper = strtoupper($method);
        $page = $methodUpper === 'GET' || $formPage === null || $formPage === '' ? $path : $formPage;
        $key = $ip . '|' . self::pageKey($page);
        if ($this->cache !== null) {
            if ($methodUpper === 'GET') {
                $this->cache->setTimestamp($key, $now, $now + $this->ttlSeconds, $this->ttlSeconds);
                return 'allow';
            }
            if ($methodUpper !== 'POST') {
                return 'allow';
            }
            $pair = $this->cache->getTimestamp($key);
            if ($pair === null) {
                return 'allow';
            }
            $stored = $pair[0];
            $elapsed = $now - $stored;
            if ($elapsed > $maxSeconds) {
                $this->cache->clearTimestamp($key);
                return 'page_expired';
            }
            return $elapsed < self::effectiveMinFormTime($path, $minSeconds) ? 'block' : 'allow';
        }

        $file = rtrim($this->directory, '/') . '/' . hash('sha256', $key) . '.time';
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

    /** A page's path as a timer key: without its query string or a trailing slash, lowercased. */
    private static function pageKey(string $page): string
    {
        $page = explode('?', $page, 2)[0];
        $page = strtolower(rtrim($page, '/'));
        return $page === '' ? '/' : $page;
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
