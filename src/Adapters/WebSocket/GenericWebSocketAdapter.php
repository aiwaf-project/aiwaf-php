<?php

namespace AIWAF\Adapters\WebSocket;

use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\WebSocketGuard;

/**
 * Framework-agnostic WebSocket server lifecycle binding around AIWAF\Core\WebSocketGuard.
 */
class GenericWebSocketAdapter
{
    protected WebSocketGuard $guard;

    /** @var array<string, array{ip:string, path:string}> */
    protected array $connections = [];

    public function __construct(?WebSocketGuard $guard = null)
    {
        $this->guard = $guard ?? WebSocketGuard::fromRuntimeConfig();
    }

    public static function fromRuntimeConfig(?RuntimeConfig $config = null, ?callable $authorize = null): self
    {
        return new self(WebSocketGuard::fromRuntimeConfig($config, $authorize));
    }

    public function getGuard(): WebSocketGuard
    {
        return $this->guard;
    }

    /**
     * @param mixed $subject
     * @return array{allowed:bool, close_code:?int, rule:?string}
     */
    public function open(string $connectionId, string $ip, string $path = '/ws', ?string $origin = null, $subject = null): array
    {
        $decision = $this->guard->checkHandshake($ip, $path, $origin, $subject);
        if (!empty($decision['allowed'])) {
            $this->connections[$connectionId] = ['ip' => $ip, 'path' => $path];
        }
        return $decision;
    }

    /**
     * @return array{allowed:bool, close_code:?int, rule:?string}
     */
    public function message(string $connectionId, ?string $payload, ?string $path = null): array
    {
        $meta = $this->connections[$connectionId] ?? ['ip' => '0.0.0.0', 'path' => '/ws'];
        return $this->guard->checkMessage($connectionId, $path ?? $meta['path'], $payload);
    }

    public function close(string $connectionId, ?string $ip = null): void
    {
        $resolvedIp = $ip ?? ($this->connections[$connectionId]['ip'] ?? '');
        unset($this->connections[$connectionId]);
        $this->guard->releaseConnection($resolvedIp, $connectionId);
    }
}
