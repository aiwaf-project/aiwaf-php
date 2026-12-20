<?php
namespace AIWAF\Core;

final class TrustedProxy
{
    private const DEFAULT_RANGES = [
        '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
        '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10',
    ];
    // Cloudflare's published proxy ranges. Opt in with AIWAF_TRUSTED_PROXIES=cloudflare
    // or default,cloudflare; update alongside the Python, Node, and Java lists.
    private const CLOUDFLARE_RANGES = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];
    private static $untrustedPeerWarned = false;
    private static $proxyHeaderWarned = false;

    /**
     * Which header a trusted proxy sets (security.proxy_header given with Config::useSettings(),
     * else AIWAF_PROXY_HEADER). auto reads X-Forwarded-For, then X-Real-IP. Naming the one header
     * the proxy writes stops a client from supplying the other, for example X-Forwarded-For
     * through an nginx that only sets X-Real-IP.
     */
    public static function proxyHeaderMode(): string
    {
        $given = \AIWAF\Config::givenSetting('security.proxy_header');
        $value = $given !== null ? $given : \AIWAF\Core\Env::get('AIWAF_PROXY_HEADER');
        $mode = strtolower(trim((string) ($value ?: 'auto')));
        if (in_array($mode, ['auto', 'x-forwarded-for', 'x-real-ip', 'cf-connecting-ip'], true)) {
            return $mode;
        }
        if (!self::$proxyHeaderWarned) {
            self::$proxyHeaderWarned = true;
            error_log('[AIWAF] Ignoring AIWAF_PROXY_HEADER=' . $mode . '; use auto, x-forwarded-for, x-real-ip or cf-connecting-ip');
        }
        return 'auto';
    }

    public static function resolve(array $server, $configured = null): string
    {
        $mode = self::proxyHeaderMode();
        if ($mode === 'x-real-ip') {
            unset($server['HTTP_X_FORWARDED_FOR']);
        } elseif ($mode === 'x-forwarded-for') {
            unset($server['HTTP_X_REAL_IP']);
        }
        $peerText = trim((string) ($server['REMOTE_ADDR'] ?? ''));
        $peer = self::normalize($peerText);
        $ranges = self::ranges($configured);
        if ($mode === 'cf-connecting-ip') {
            if ($peer === '') return '0.0.0.0';
            if (!self::inRanges($peer, self::CLOUDFLARE_RANGES) || !self::inRanges($peer, $ranges)) return $peer;
            $client = trim((string) ($server['HTTP_CF_CONNECTING_IP'] ?? ''));
            return filter_var($client, FILTER_VALIDATE_IP) !== false ? $client : $peer;
        }
        if ($peerText !== '' && ($peer === '' || !self::inRanges($peer, $ranges))) {
            $headerName = !empty($server['HTTP_X_FORWARDED_FOR']) ? 'X-Forwarded-For'
                : (!empty($server['HTTP_X_REAL_IP']) ? 'X-Real-IP' : '');
            if ($headerName !== '' && $peer !== '' && $ranges && !self::$untrustedPeerWarned) {
                self::$untrustedPeerWarned = true;
                error_log('[AIWAF] Ignoring ' . $headerName . ' from untrusted peer ' . $peer
                    . '; check AIWAF_TRUSTED_PROXIES if this is your proxy. This warning is logged once.');
            }
            return $peer !== '' ? $peer : $peerText;
        }
        if (!$ranges) return $peer !== '' ? $peer : ($peerText !== '' ? $peerText : '0.0.0.0');

        $header = (string) ($server['HTTP_X_FORWARDED_FOR'] ?? '');
        if ($header !== '' && strlen($header) <= 4096) {
            $parts = array_slice(explode(',', $header), -32);
            $rightmost = '';
            foreach (array_reverse($parts) as $part) {
                $candidate = self::normalize($part);
                if ($candidate === '') break;
                if (!self::inRanges($candidate, $ranges)) return $candidate;
                if ($rightmost === '') $rightmost = $candidate;
            }
            if ($rightmost !== '') return $rightmost;
        }
        $realIp = self::normalize((string) ($server['HTTP_X_REAL_IP'] ?? ''));
        return $realIp !== '' ? $realIp : ($peer !== '' ? $peer : ($peerText !== '' ? $peerText : '0.0.0.0'));
    }

    /**
     * The host the client asked for: X-Forwarded-Host when the peer is a trusted proxy (the
     * entry that proxy added, the rightmost), otherwise Host, then SERVER_NAME. Used to pick
     * which handler's input schema applies when a path is served on several domains.
     */
    public static function requestHost(array $server, $configured = null): string
    {
        $forwarded = trim((string) ($server['HTTP_X_FORWARDED_HOST'] ?? ''));
        $peer = self::normalize(trim((string) ($server['REMOTE_ADDR'] ?? '')));
        if ($forwarded !== '' && strlen($forwarded) <= 1024 && $peer !== '' && self::inRanges($peer, self::ranges($configured))) {
            $parts = explode(',', $forwarded);
            $last = trim((string) end($parts));
            if ($last !== '') {
                return $last;
            }
        }
        return (string) ($server['HTTP_HOST'] ?? $server['SERVER_NAME'] ?? '');
    }

    private static function ranges($configured): array
    {
        if ($configured === null) {
            // security.trusted_proxies given with Config::useSettings() (a list or a comma-separated
            // string), else AIWAF_TRUSTED_PROXIES, else the private ranges.
            $configured = \AIWAF\Config::givenSetting('security.trusted_proxies');
            if ($configured === null) {
                $environment = \AIWAF\Core\Env::get('AIWAF_TRUSTED_PROXIES');
                $configured = $environment === false ? self::DEFAULT_RANGES : $environment;
            }
        }
        $entries = is_array($configured) ? $configured : explode(',', (string) $configured);
        $ranges = [];
        foreach ($entries as $entry) {
            $entry = trim((string) $entry);
            if (strtolower($entry) === 'default') {
                $ranges = array_merge($ranges, self::DEFAULT_RANGES);
            } elseif (strtolower($entry) === 'cloudflare') {
                $ranges = array_merge($ranges, self::CLOUDFLARE_RANGES);
            } elseif ($entry !== '') {
                $ranges[] = $entry;
            }
        }
        return $ranges;
    }

    public static function inRanges(string $ip, array $ranges): bool
    {
        $address = inet_pton($ip);
        foreach ($ranges as $range) {
            [$network, $bits] = array_pad(explode('/', $range, 2), 2, null);
            $networkBytes = @inet_pton($network);
            if ($networkBytes === false || strlen($networkBytes) !== strlen($address)) continue;
            $prefix = $bits === null ? strlen($address) * 8 : filter_var($bits, FILTER_VALIDATE_INT);
            if ($prefix === false || $prefix < 0 || $prefix > strlen($address) * 8) continue;
            $whole = intdiv($prefix, 8);
            $remaining = $prefix % 8;
            if (substr($address, 0, $whole) !== substr($networkBytes, 0, $whole)) continue;
            if ($remaining === 0 || (ord($address[$whole]) & (0xff << (8 - $remaining)))
                === (ord($networkBytes[$whole]) & (0xff << (8 - $remaining)))) return true;
        }
        return false;
    }

    private static function normalize(string $value): string
    {
        $value = trim($value);
        if (preg_match('/^\[([^\]]+)\](?::\d+)?$/', $value, $match)) $value = $match[1];
        elseif (substr_count($value, ':') === 1 && strpos($value, '.') !== false) $value = explode(':', $value, 2)[0];
        $bytes = @inet_pton($value);
        if ($bytes === false) return '';
        if (strlen($bytes) === 16 && substr($bytes, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            return inet_ntop(substr($bytes, 12));
        }
        return inet_ntop($bytes);
    }
}
