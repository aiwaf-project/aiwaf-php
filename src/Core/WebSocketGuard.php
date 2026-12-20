<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * WebSocket handshake, connection limit, message rate, and payload guard
 * ported from aiwaf.core.websocket.
 */
final class WebSocketGuard
{
    public const ORIGINS_SETTING = 'AIWAF_WEBSOCKET_ALLOWED_ORIGINS';
    public const CONNECTIONS_SETTING = 'AIWAF_WEBSOCKET_MAX_CONNECTIONS_PER_IP';
    public const MESSAGES_SETTING = 'AIWAF_WEBSOCKET_MAX_MESSAGES';
    public const WINDOW_SETTING = 'AIWAF_WEBSOCKET_MESSAGE_WINDOW_SECONDS';

    private string $mode;
    private int $maxBytes;
    /** @var array<int, string> */
    private array $allowedOrigins;
    private int $maxConnectionsPerIp;
    /** @var callable|null */
    private $authorize;
    private int $maxMessages;
    private float $messageWindow;
    /** @var callable */
    private $clock;
    /** @var callable */
    private $logger;

    /** @var array<string, int> */
    private array $openConnections = [];
    /** @var array<string, array<int, float>> */
    private array $messageTimestamps = [];

    /**
     * @param array<int, string>|string|null $allowedOrigins
     */
    public function __construct(
        ?string $mode = null,
        ?int $maxBytes = null,
        ?string $profile = null,
        $allowedOrigins = null,
        ?int $maxConnectionsPerIp = null,
        ?callable $authorize = null,
        ?int $maxMessages = null,
        ?float $messageWindow = null,
        ?callable $clock = null,
        ?callable $logger = null
    ) {
        $this->mode = self::resolveMode($mode, $profile);
        $envMaxBytes = \AIWAF\Core\Env::get('AIWAF_PAYLOAD_MAX_BYTES');
        $resolvedMaxBytes = $maxBytes ?? ($envMaxBytes !== false && is_numeric($envMaxBytes) ? (int) $envMaxBytes : 65536);
        if ($resolvedMaxBytes < 1 || $resolvedMaxBytes > 1048576) {
            throw new \InvalidArgumentException('AIWAF_PAYLOAD_MAX_BYTES must be 1..1048576');
        }
        $this->maxBytes = $resolvedMaxBytes;

        $originsRaw = $allowedOrigins !== null ? $allowedOrigins : (\AIWAF\Core\Env::get(self::ORIGINS_SETTING) ?: '');
        $this->allowedOrigins = self::parseOrigins($originsRaw);

        $connRaw = $maxConnectionsPerIp !== null ? (string) $maxConnectionsPerIp : (\AIWAF\Core\Env::get(self::CONNECTIONS_SETTING) ?: '');
        $this->maxConnectionsPerIp = trim($connRaw) !== '' ? (int) $connRaw : 0;
        if ($this->maxConnectionsPerIp < 0) {
            throw new \InvalidArgumentException(self::CONNECTIONS_SETTING . ' must be 0 or more');
        }

        $this->authorize = $authorize;

        $msgRaw = $maxMessages !== null ? (string) $maxMessages : (\AIWAF\Core\Env::get(self::MESSAGES_SETTING) ?: '');
        $this->maxMessages = trim($msgRaw) !== '' ? (int) $msgRaw : 0;
        if ($this->maxMessages < 0) {
            throw new \InvalidArgumentException(self::MESSAGES_SETTING . ' must be 0 or more');
        }

        $winRaw = $messageWindow !== null ? (string) $messageWindow : (\AIWAF\Core\Env::get(self::WINDOW_SETTING) ?: '');
        $this->messageWindow = trim($winRaw) !== '' ? (float) $winRaw : 10.0;
        if ($this->messageWindow <= 0.0) {
            throw new \InvalidArgumentException(self::WINDOW_SETTING . ' must be more than 0');
        }

        $this->clock = $clock ?: static function (): float {
            return microtime(true);
        };
        $this->logger = $logger ?: static function (string $jsonLine): void {
            error_log('[AIWAF] ' . $jsonLine);
        };
    }

    public static function fromRuntimeConfig(?RuntimeConfig $config = null, ?callable $authorize = null): self
    {
        $cfg = $config ?? \AIWAF\Config::toRuntimeConfig();
        return new self(
            (string) $cfg->get('websocket.mode', ''),
            (int) $cfg->get('websocket.max_bytes', (int) $cfg->get('ip_keyword_block.payload_max_bytes', 65536)),
            (string) $cfg->get('profile', 'balanced'),
            (array) $cfg->get('websocket.allowed_origins', []),
            (int) $cfg->get('websocket.max_connections_per_ip', 0),
            $authorize,
            (int) $cfg->get('websocket.max_messages', 0),
            (float) $cfg->get('websocket.message_window_seconds', 10.0)
        );
    }

    public static function resolveMode(?string $mode = null, ?string $profile = null): string
    {
        if ($mode !== null && trim($mode) !== '') {
            $resolved = strtolower(trim($mode));
        } else {
            $envMode = \AIWAF\Core\Env::get('AIWAF_SQL_INJECTION_MODE');
            if ($envMode !== false && trim($envMode) !== '') {
                $resolved = strtolower(trim($envMode));
            } else {
                $chosenProfile = $profile !== null && trim($profile) !== ''
                    ? strtolower(trim($profile))
                    : strtolower(trim((string) (\AIWAF\Core\Env::get('AIWAF_PROFILE') ?: 'balanced')));
                if (!in_array($chosenProfile, ['balanced', 'strict', 'monitor'], true)) {
                    throw new \InvalidArgumentException('AIWAF_PROFILE must be one of balanced, strict, monitor');
                }
                $resolved = $chosenProfile === 'monitor' ? 'monitor' : 'block';
            }
        }

        if (!in_array($resolved, ['block', 'monitor', 'off'], true)) {
            throw new \InvalidArgumentException('Invalid WebSocket inspection mode: ' . $resolved);
        }
        return $resolved;
    }

    public function getMode(): string
    {
        return $this->mode;
    }

    /**
     * @param array<int, string> $allowed
     */
    public static function originAllowed(?string $origin, array $allowed): bool
    {
        if ($allowed === [] || $origin === null || trim($origin) === '') {
            return true;
        }
        $normalized = rtrim(strtolower(trim($origin)), '/');
        foreach ($allowed as $pattern) {
            $pattern = rtrim(strtolower(trim((string) $pattern)), '/');
            if ($pattern === '*' || $pattern === $normalized) {
                return true;
            }
            if (strpos($pattern, '*') !== false) {
                $regex = '/^' . str_replace('\*', '[a-z0-9-]+(?:\.[a-z0-9-]+)*', preg_quote($pattern, '/')) . '$/';
                if (RegexGuard::match($regex, $normalized) === 1) {
                    return true;
                }
            }
        }
        return false;
    }

    public static function inspectMessage(?string $message, int $maxBytes = 65536): ?string
    {
        if ($message === null || $message === '') {
            return null;
        }
        $found = SqlInjectionPolicy::inspectSql('', $message, $maxBytes, false);
        return $found !== null ? $found[0] : null;
    }

    /**
     * Evaluate WebSocket handshake (origin, authorize callback, per-IP connection cap).
     *
     * @param mixed $subject
     * @return array{allowed:bool, close_code:?int, rule:?string}
     */
    public function checkHandshake(string $ip, string $path, ?string $origin = null, $subject = null): array
    {
        $rule = null;
        try {
            if (!self::originAllowed($origin, $this->allowedOrigins)) {
                $rule = 'websocket_origin';
            } elseif ($this->authorize !== null && !((bool) ($this->authorize)($subject))) {
                $rule = 'websocket_unauthorized';
            }
        } catch (RegexFailure $error) {
            $this->reportRefusal($path, 'regex_failure');
            if ($this->mode !== 'monitor') {
                return ['allowed' => false, 'close_code' => 1011, 'rule' => 'regex_failure'];
            }
            $rule = 'regex_failure';
        }

        if (($rule === null || $rule === 'regex_failure') && $this->maxConnectionsPerIp > 0) {
            $held = $this->openConnections[$ip] ?? 0;
            if ($held >= $this->maxConnectionsPerIp) {
                $rule = 'websocket_connection_limit';
            } else {
                $this->openConnections[$ip] = $held + 1;
            }
        } elseif ($rule === null || $rule === 'regex_failure') {
            $this->openConnections[$ip] = ($this->openConnections[$ip] ?? 0) + 1;
        }

        if ($rule !== null && $rule !== 'regex_failure') {
            $this->reportRefusal($path, $rule);
            if ($this->mode !== 'monitor') {
                return ['allowed' => false, 'close_code' => 1008, 'rule' => $rule];
            }
        }

        return ['allowed' => true, 'close_code' => null, 'rule' => $rule];
    }

    public function releaseConnection(string $ip, ?string $connectionId = null): void
    {
        if (isset($this->openConnections[$ip])) {
            $held = $this->openConnections[$ip] - 1;
            if ($held > 0) {
                $this->openConnections[$ip] = $held;
            } else {
                unset($this->openConnections[$ip]);
            }
        }
        if ($connectionId !== null) {
            unset($this->messageTimestamps[$connectionId]);
        }
    }

    /**
     * Evaluate one incoming WebSocket message for rate limits and SQL/RCE payload rules.
     *
     * @return array{allowed:bool, close_code:?int, rule:?string}
     */
    public function checkMessage(string $connectionId, string $path, ?string $message): array
    {
        if ($this->maxMessages > 0) {
            $now = (float) ($this->clock)();
            $cutoff = $now - $this->messageWindow;
            $sent = array_values(array_filter(
                $this->messageTimestamps[$connectionId] ?? [],
                static function (float $ts) use ($cutoff): bool {
                    return $ts > $cutoff;
                }
            ));
            if (count($sent) >= $this->maxMessages) {
                $this->messageTimestamps[$connectionId] = $sent;
                $this->reportRefusal($path, 'websocket_message_rate');
                if ($this->mode !== 'monitor') {
                    return ['allowed' => false, 'close_code' => 1008, 'rule' => 'websocket_message_rate'];
                }
            } else {
                $sent[] = $now;
                $this->messageTimestamps[$connectionId] = $sent;
            }
        }

        if ($this->mode === 'off') {
            return ['allowed' => true, 'close_code' => null, 'rule' => null];
        }

        try {
            $rule = self::inspectMessage($message, $this->maxBytes);
        } catch (RegexFailure $error) {
            $this->reportRefusal($path, 'regex_failure');
            if ($this->mode !== 'monitor') {
                return ['allowed' => false, 'close_code' => 1011, 'rule' => 'regex_failure'];
            }
            return ['allowed' => true, 'close_code' => null, 'rule' => 'regex_failure'];
        }
        if ($rule !== null) {
            $this->reportRefusal($path, $rule);
            if ($this->mode !== 'monitor') {
                $code = $rule === 'payload_inspection_limit' ? 1009 : 1008;
                return ['allowed' => false, 'close_code' => $code, 'rule' => $rule];
            }
        }

        return ['allowed' => true, 'close_code' => null, 'rule' => $rule];
    }

    private function reportRefusal(string $path, string $rule): void
    {
        $payload = json_encode([
            'event' => 'aiwaf.websocket',
            'mode' => $this->mode,
            'path' => $path,
            'rule' => $rule,
        ]);
        if ($payload !== false) {
            ($this->logger)($payload);
        }
    }

    /**
     * @param array<int, string>|string $raw
     * @return array<int, string>
     */
    private static function parseOrigins($raw): array
    {
        $items = is_array($raw) ? $raw : explode(',', (string) $raw);
        $out = [];
        foreach ($items as $item) {
            $trimmed = rtrim(strtolower(trim((string) $item)), '/');
            if ($trimmed !== '') {
                $out[] = $trimmed;
            }
        }
        return $out;
    }
}
