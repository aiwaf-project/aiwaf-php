<?php
namespace AIWAF\Core;

final class HeaderValidation
{
    private const MAX_HEADER_BYTES = 32768;
    private const MAX_HEADER_COUNT = 100;
    private const MAX_USER_AGENT_LENGTH = 500;
    private const MAX_ACCEPT_LENGTH = 4096;

    private const BROWSER_HEADERS = [
        'HTTP_ACCEPT_LANGUAGE',
        'HTTP_ACCEPT_ENCODING',
        'HTTP_CONNECTION',
        'HTTP_CACHE_CONTROL',
    ];

    private const SUSPICIOUS_UA_PATTERNS = [
        '/bot/i', '/crawler/i', '/spider/i', '/scraper/i', '/curl/i', '/wget/i', '/python/i',
        '/java/i', '/node/i', '/go-http/i', '/axios/i', '/okhttp/i', '/libwww/i', '/lwp-trivial/i',
        '/mechanize/i', '/requests/i', '/urllib/i', '/httpie/i', '/postman/i', '/insomnia/i', '/^$/i',
        '/mozilla\/4\.0$/i',
    ];

    /**
     * Crawlers whose addresses can be confirmed by DNS: the address's reverse name ends in one of
     * these domains, and that name resolves back to the address.
     */
    private const VERIFIABLE_CRAWLERS = [
        '/googlebot|google-inspectiontool|googleother|storebot-google|adsbot-google|mediapartners-google|feedfetcher-google/i'
            => ['.googlebot.com', '.google.com', '.googleusercontent.com'],
        '/bingbot|adidxbot|bingpreview|msnbot/i' => ['.search.msn.com'],
        '/applebot/i' => ['.applebot.apple.com'],
        '/yandex(bot|images|mobilebot)/i' => ['.yandex.ru', '.yandex.net', '.yandex.com'],
        '/baiduspider/i' => ['.crawl.baidu.com', '.crawl.baidu.jp'],
    ];

    /** The refusal for a User-Agent naming a search crawler that DNS didn't confirm. */
    public const UNVERIFIED_CRAWLER_REASON = 'Suspicious user agent: unverified crawler';

    /** @var array<string, bool> address|domains => verified, per process */
    private static array $crawlerChecks = [];

    /**
     * The DNS domains of the search crawler $userAgent names, or null when it names none.
     *
     * @return array<int, string>|null
     */
    public static function claimedCrawlerDomains(string $userAgent): ?array
    {
        if ($userAgent === '') {
            return null;
        }
        foreach (self::VERIFIABLE_CRAWLERS as $pattern => $domains) {
            if (preg_match($pattern, $userAgent) === 1) {
                return $domains;
            }
        }
        return null;
    }

    /**
     * True when $userAgent names a crawler that can be checked by DNS and $ip is confirmed as
     * one of its addresses. Answers are kept per process, and in APCu for a day when it's there.
     */
    public static function isVerifiedCrawler(string $userAgent, string $ip): bool
    {
        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
        $domains = self::claimedCrawlerDomains($userAgent);
        if ($domains !== null) {
            $cacheKey = $ip . '|' . implode(',', $domains);
            if (isset(self::$crawlerChecks[$cacheKey])) {
                return self::$crawlerChecks[$cacheKey];
            }
            $apcuKey = 'aiwaf:crawler:' . hash('sha256', $cacheKey);
            $apcu = function_exists('apcu_enabled') && apcu_enabled();
            if ($apcu) {
                $cached = apcu_fetch($apcuKey, $found);
                if ($found) {
                    return self::$crawlerChecks[$cacheKey] = (bool) $cached;
                }
            }
            $verified = self::confirmByDns($ip, $domains);
            self::$crawlerChecks[$cacheKey] = $verified;
            if ($apcu) {
                apcu_store($apcuKey, $verified, 86400);
            }
            return $verified;
        }
        return false;
    }

    /** @param array<int, string> $domains */
    private static function confirmByDns(string $ip, array $domains): bool
    {
        $host = @gethostbyaddr($ip);
        if (!is_string($host) || $host === '' || $host === $ip) {
            return false;
        }
        $host = strtolower(rtrim($host, '.'));
        $matches = false;
        foreach ($domains as $domain) {
            if (substr($host, -strlen($domain)) === $domain) {
                $matches = true;
                break;
            }
        }
        if (!$matches) {
            return false;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return in_array($ip, @gethostbynamel($host) ?: [], true);
        }
        $want = @inet_pton($ip);
        foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $record) {
            if (isset($record['ipv6']) && @inet_pton((string) $record['ipv6']) === $want) {
                return true;
            }
        }
        return false;
    }

    private const LEGITIMATE_BOTS = [
        '/googlebot/i', '/bingbot/i', '/slurp/i', '/duckduckbot/i', '/baiduspider/i', '/yandexbot/i',
        '/facebookexternalhit/i', '/twitterbot/i', '/linkedinbot/i', '/whatsapp/i', '/telegrambot/i',
        '/applebot/i', '/pingdom/i', '/uptimerobot/i', '/statuscake/i', '/site24x7/i',
    ];

    /**
     * @param array<int, string>|array<string, array<int, string>> $requiredHeaders
     * @param array<string, mixed> $options
     */
    public static function validate(array $server, $requiredHeaders = ['HTTP_USER_AGENT', 'HTTP_ACCEPT'], int $minScore = 3, ?string $method = null, array $options = []): ?string
    {
        $maxHeaderBytes = isset($options['max_header_bytes']) ? max(1, (int) $options['max_header_bytes']) : self::MAX_HEADER_BYTES;
        $maxHeaderCount = isset($options['max_header_count']) ? max(1, (int) $options['max_header_count']) : self::MAX_HEADER_COUNT;
        $maxUserAgentLength = isset($options['max_user_agent_length']) ? max(1, (int) $options['max_user_agent_length']) : self::MAX_USER_AGENT_LENGTH;
        $maxAcceptLength = isset($options['max_accept_length']) ? max(1, (int) $options['max_accept_length']) : self::MAX_ACCEPT_LENGTH;
        $totalBytes = 0;
        $headerCount = 0;

        foreach ($server as $key => $value) {
            if (!is_string($key)) {
                continue;
            }
            if (strpos($key, 'HTTP_') !== 0 && $key !== 'CONTENT_TYPE' && $key !== 'CONTENT_LENGTH') {
                continue;
            }

            $headerCount++;
            $valueStr = is_scalar($value) ? (string) $value : json_encode($value);
            $totalBytes += strlen($key) + strlen((string) $valueStr);

            if ($totalBytes > $maxHeaderBytes) {
                return 'Header bytes exceed ' . $maxHeaderBytes;
            }
        }

        if ($headerCount > $maxHeaderCount) {
            return 'Header count exceeds ' . $maxHeaderCount;
        }

        $userAgent = isset($server['HTTP_USER_AGENT']) ? (string) $server['HTTP_USER_AGENT'] : '';
        $accept = isset($server['HTTP_ACCEPT']) ? (string) $server['HTTP_ACCEPT'] : '';

        if ($userAgent !== '' && strlen($userAgent) > $maxUserAgentLength) {
            return 'User-Agent longer than ' . $maxUserAgentLength . ' chars';
        }
        if ($accept !== '' && strlen($accept) > $maxAcceptLength) {
            return 'Accept header longer than ' . $maxAcceptLength . ' chars';
        }

        $trustLegitimateBots = isset($options['trust_legitimate_bots']) ? (bool) $options['trust_legitimate_bots'] : true;
        // A User-Agent can claim anything, so one naming a search crawler (Googlebot, Bingbot,
        // Applebot, YandexBot, Baiduspider) passes only once DNS confirms its address as the search
        // engine's, and is refused otherwise. trust_legitimate_bots skips the DNS check.
        if (($options['verify_crawlers'] ?? false) && !$trustLegitimateBots && self::claimedCrawlerDomains($userAgent) !== null) {
            return self::isVerifiedCrawler($userAgent, (string) ($options['client_ip'] ?? ''))
                ? null
                : self::UNVERIFIED_CRAWLER_REASON;
        }

        $resolvedRequiredHeaders = self::resolveRequiredHeaders($requiredHeaders, $method ?? (string) ($server['REQUEST_METHOD'] ?? ''));

        $missing = [];
        foreach ($resolvedRequiredHeaders as $header) {
            if (!isset($server[$header]) || (string) $server[$header] === '') {
                $missing[] = strtolower(str_replace('_', '-', str_replace('HTTP_', '', $header)));
            }
        }
        if (!empty($missing)) {
            return 'Missing required headers: ' . implode(', ', $missing);
        }

        $legitimatePatterns = self::buildLegitimatePatterns($options);
        $suspiciousPatterns = self::buildSuspiciousPatterns($options);

        // Other listed bots (link previews, uptime monitors) publish no DNS check and are trusted
        // on their User-Agent, as are search crawlers when verify_crawlers is off.
        foreach ($legitimatePatterns as $pattern) {
            if ($userAgent !== '' && RegexGuard::match($pattern, $userAgent) === 1) {
                return null;
            }
        }

        foreach ($suspiciousPatterns as $pattern) {
            if (RegexGuard::match($pattern, $userAgent) === 1) {
                return 'Suspicious user agent: Pattern: ' . trim($pattern, '/i');
            }
        }

        if ($userAgent !== '' && strlen($userAgent) < 10) {
            return 'Suspicious user agent: Too short';
        }

        if (!empty($resolvedRequiredHeaders)) {
            if (isset($options['suspicious_combinations']) && is_array($options['suspicious_combinations'])) {
                foreach ($options['suspicious_combinations'] as $combo) {
                    if (!is_array($combo) || !isset($combo['condition']) || !is_callable($combo['condition'])) {
                        continue;
                    }
                    $reason = (string) ($combo['reason'] ?? 'Suspicious header combination');
                    if ($reason === 'User-Agent present but no Accept header' && !in_array('HTTP_ACCEPT', $resolvedRequiredHeaders, true)) {
                        continue;
                    }
                    try {
                        if ($combo['condition']($server)) {
                            return 'Suspicious headers: ' . $reason;
                        }
                    } catch (\Throwable $e) {
                        continue;
                    }
                }
            } else {
                if (strpos((string) ($server['SERVER_PROTOCOL'] ?? ''), 'HTTP/2') === 0 && stripos($userAgent, 'mozilla/4.0') !== false) {
                    return 'Suspicious headers: HTTP/2 with old browser user agent';
                }

                if ($userAgent !== '' && $accept === '' && in_array('HTTP_ACCEPT', $resolvedRequiredHeaders, true)) {
                    return 'Suspicious headers: User-Agent present but no Accept header';
                }

                if ($accept === '*/*' && (!isset($server['HTTP_ACCEPT_LANGUAGE']) && !isset($server['HTTP_ACCEPT_ENCODING']))) {
                    return 'Suspicious headers: Generic Accept header without language/encoding';
                }

                if ($userAgent !== ''
                    && empty($server['HTTP_ACCEPT_LANGUAGE'])
                    && empty($server['HTTP_ACCEPT_ENCODING'])
                    && empty($server['HTTP_CONNECTION'])) {
                    return 'Suspicious headers: Missing all browser-standard headers';
                }

                if (($server['SERVER_PROTOCOL'] ?? '') === 'HTTP/1.0' && stripos($userAgent, 'chrome') !== false) {
                    return 'Suspicious headers: Modern browser with HTTP/1.0';
                }
            }
        }

        $browserHeaders = isset($options['browser_headers']) && is_array($options['browser_headers'])
            ? $options['browser_headers']
            : self::BROWSER_HEADERS;
        $score = self::calculateQualityScore($server, $browserHeaders);
        if (!empty($resolvedRequiredHeaders) && $score < $minScore) {
            return 'Low header quality score: ' . $score;
        }

        return null;
    }

    /**
     * @param array<int, string>|array<string, array<int, string>> $requiredHeaders
     * @return array<int, string>
     */
    private static function resolveRequiredHeaders($requiredHeaders, string $method): array
    {
        if (!is_array($requiredHeaders)) {
            return ['HTTP_USER_AGENT', 'HTTP_ACCEPT'];
        }

        // Flat list form: ['HTTP_USER_AGENT', 'HTTP_ACCEPT'] or ['User-Agent', 'Accept']
        if (array_values($requiredHeaders) === $requiredHeaders) {
            return array_values(array_map([self::class, 'normalizeHeaderName'], array_filter($requiredHeaders, static function ($header): bool {
                return is_string($header) && $header !== '';
            })));
        }

        // Mapping form: ['DEFAULT' => [...], 'GET' => [...], 'POST' => [...]]
        $methodUpper = strtoupper($method);
        if ($methodUpper !== '' && isset($requiredHeaders[$methodUpper]) && is_array($requiredHeaders[$methodUpper])) {
            return array_values(array_map([self::class, 'normalizeHeaderName'], array_filter($requiredHeaders[$methodUpper], static function ($header): bool {
                return is_string($header) && $header !== '';
            })));
        }

        if (isset($requiredHeaders['DEFAULT']) && is_array($requiredHeaders['DEFAULT'])) {
            return array_values(array_map([self::class, 'normalizeHeaderName'], array_filter($requiredHeaders['DEFAULT'], static function ($header): bool {
                return is_string($header) && $header !== '';
            })));
        }

        return ['HTTP_USER_AGENT', 'HTTP_ACCEPT'];
    }

    private static function normalizeHeaderName(string $header): string
    {
        $upper = strtoupper(str_replace('-', '_', trim($header)));
        if ($upper === 'CONTENT_TYPE' || $upper === 'CONTENT_LENGTH' || strpos($upper, 'HTTP_') === 0) {
            return $upper;
        }
        return 'HTTP_' . $upper;
    }

    private static function calculateQualityScore(array $server, array $browserHeaders = self::BROWSER_HEADERS): int
    {
        $score = 0;

        if (!empty($server['HTTP_USER_AGENT'])) {
            $score += 2;
        }
        if (!empty($server['HTTP_ACCEPT'])) {
            $score += 2;
        }

        foreach ($browserHeaders as $header) {
            if (!empty($server[$header])) {
                $score++;
            }
        }

        if (!empty($server['HTTP_ACCEPT_LANGUAGE']) && !empty($server['HTTP_ACCEPT_ENCODING'])) {
            $score++;
        }

        if (($server['HTTP_CONNECTION'] ?? '') === 'keep-alive') {
            $score++;
        }

        $accept = (string) ($server['HTTP_ACCEPT'] ?? '');
        if (strpos($accept, 'text/html') !== false && strpos($accept, 'application/xml') !== false) {
            $score++;
        }

        return $score;
    }

    /**
     * @param array<string, mixed> $options
     * @return array<int, string>
     */
    private static function buildSuspiciousPatterns(array $options): array
    {
        $patterns = [];
        if (isset($options['suspicious_user_agents']) && is_array($options['suspicious_user_agents'])) {
            foreach ($options['suspicious_user_agents'] as $pattern) {
                $compiled = self::compilePattern($pattern);
                if ($compiled !== null) {
                    $patterns[] = $compiled;
                }
            }
        } else {
            $patterns = self::SUSPICIOUS_UA_PATTERNS;
        }
        $custom = $options['custom_suspicious_patterns'] ?? [];
        if (!is_array($custom)) {
            return $patterns;
        }

        foreach ($custom as $pattern) {
            $compiled = self::compilePattern($pattern);
            if ($compiled !== null) {
                $patterns[] = $compiled;
            }
        }

        return $patterns;
    }

    /**
     * @param array<string, mixed> $options
     * @return array<int, string>
     */
    private static function buildLegitimatePatterns(array $options): array
    {
        $patterns = [];
        if (isset($options['legitimate_bots']) && is_array($options['legitimate_bots'])) {
            foreach ($options['legitimate_bots'] as $pattern) {
                $compiled = self::compilePattern($pattern);
                if ($compiled !== null) {
                    $patterns[] = $compiled;
                }
            }
        } else {
            $patterns = self::LEGITIMATE_BOTS;
        }
        $custom = $options['custom_legitimate_patterns'] ?? [];
        if (!is_array($custom)) {
            return $patterns;
        }

        foreach ($custom as $pattern) {
            $compiled = self::compilePattern($pattern);
            if ($compiled !== null) {
                $patterns[] = $compiled;
            }
        }

        return $patterns;
    }

    private static function compilePattern($pattern): ?string
    {
        if (!is_string($pattern)) {
            return null;
        }

        $trimmed = trim($pattern);
        if ($trimmed === '') {
            return null;
        }

        if ($trimmed[0] === '/' && substr($trimmed, -2) === '/i') {
            return $trimmed;
        }

        if ($trimmed[0] === '/' && substr($trimmed, -1) === '/') {
            return $trimmed . 'i';
        }

        return '/' . preg_quote($trimmed, '/') . '/i';
    }
}
