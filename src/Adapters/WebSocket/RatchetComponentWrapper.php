<?php

namespace AIWAF\Adapters\WebSocket;

use AIWAF\Core\WebSocketGuard;

/**
 * Ratchet MessageComponentInterface-compatible wrapper enforcing AIWAF WebSocketGuard policies.
 * Decorates any inner component exposing onOpen($conn), onMessage($from, $msg), onClose($conn), onError($conn, $e).
 */
class RatchetComponentWrapper extends GenericWebSocketAdapter
{
    /** @var object */
    private $inner;

    /** @var callable|null fn(object, string, int): void */
    private $onBlock;

    /**
     * @param object $inner
     */
    public function __construct($inner, ?WebSocketGuard $guard = null, ?callable $onBlock = null)
    {
        parent::__construct($guard);
        $this->inner = $inner;
        $this->onBlock = $onBlock;
    }

    public function onOpen($conn): void
    {
        $id = $this->connectionId($conn);
        [$ip, $path, $origin, $subject] = $this->extractConnectionInfo($conn);

        $decision = $this->open($id, $ip, $path, $origin, $subject);
        if (empty($decision['allowed'])) {
            $this->closeConnection($conn, (int) ($decision['close_code'] ?? 1008), (string) ($decision['rule'] ?? 'websocket_blocked'));
            return;
        }

        if (method_exists($this->inner, 'onOpen')) {
            $this->inner->onOpen($conn);
        }
    }

    public function onMessage($from, $msg): void
    {
        $id = $this->connectionId($from);
        $payload = is_string($msg) ? $msg : (string) $msg;
        $decision = $this->message($id, $payload);

        if (empty($decision['allowed'])) {
            $code = (int) ($decision['close_code'] ?? 1008);
            $rule = (string) ($decision['rule'] ?? 'websocket_blocked');
            $this->closeConnection($from, $code, $rule);
            $this->close($id);
            return;
        }

        if (method_exists($this->inner, 'onMessage')) {
            $this->inner->onMessage($from, $msg);
        }
    }

    public function onClose($conn): void
    {
        $id = $this->connectionId($conn);
        $wasTracked = isset($this->connections[$id]);
        $this->close($id);

        if ($wasTracked && method_exists($this->inner, 'onClose')) {
            $this->inner->onClose($conn);
        }
    }

    public function onError($conn, \Throwable $e): void
    {
        if (method_exists($this->inner, 'onError')) {
            $this->inner->onError($conn, $e);
        }
    }

    private function connectionId($conn): string
    {
        if (is_object($conn) && isset($conn->resourceId)) {
            return 'ratchet:' . (string) $conn->resourceId;
        }
        return 'ratchet:' . spl_object_id($conn);
    }

    /**
     * @return array{0:string, 1:string, 2:?string, 3:mixed}
     */
    private function extractConnectionInfo($conn): array
    {
        $ip = '0.0.0.0';
        $path = '/ws';
        $origin = null;
        $subject = $conn;

        if (is_object($conn)) {
            if (isset($conn->remoteAddress) && is_string($conn->remoteAddress)) {
                $ip = $conn->remoteAddress;
            }
            if (isset($conn->httpRequest) && is_object($conn->httpRequest)) {
                $req = $conn->httpRequest;
                if (method_exists($req, 'getUri')) {
                    $uri = $req->getUri();
                    if (is_object($uri) && method_exists($uri, 'getPath')) {
                        $path = (string) $uri->getPath() ?: '/ws';
                    }
                }
                if (method_exists($req, 'getHeaderLine')) {
                    $h = (string) $req->getHeaderLine('Origin');
                    if ($h !== '') {
                        $origin = $h;
                    }
                    $fwd = (string) $req->getHeaderLine('X-Forwarded-For');
                    if ($ip === '0.0.0.0' && $fwd !== '') {
                        $ip = trim(explode(',', $fwd)[0]);
                    }
                }
            }
        }

        return [$ip, $path, $origin, $subject];
    }

    private function closeConnection($conn, int $code, string $rule): void
    {
        if ($this->onBlock !== null) {
            ($this->onBlock)($conn, $rule, $code);
        }
        if (is_object($conn) && method_exists($conn, 'close')) {
            try {
                $conn->close($code);
            } catch (\ArgumentCountError $e) {
                $conn->close();
            }
        }
    }
}
