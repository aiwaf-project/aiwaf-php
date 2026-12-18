<?php

namespace AIWAF\Adapters\WebSocket;

use AIWAF\Core\WebSocketGuard;

/**
 * Swoole WebSocket server adapter enforcing AIWAF handshake and frame guards.
 * Compatible with \Swoole\WebSocket\Server and mock server objects in tests.
 */
class SwooleWebSocketAdapter extends GenericWebSocketAdapter
{
    public function __construct(?WebSocketGuard $guard = null)
    {
        parent::__construct($guard);
    }

    /**
     * Validate a Swoole Open event ($request from Swoole\Http\Request).
     *
     * @return array{allowed:bool, close_code:?int, rule:?string}
     */
    public function onOpen($server, $request): array
    {
        $fd = is_object($request) && isset($request->fd) ? (int) $request->fd : 0;
        $serverArr = is_object($request) && isset($request->server) && is_array($request->server) ? $request->server : [];
        $headers = is_object($request) && isset($request->header) && is_array($request->header) ? $request->header : [];

        $ip = (string) ($serverArr['remote_addr'] ?? ($headers['x-forwarded-for'] ?? '0.0.0.0'));
        if (strpos($ip, ',') !== false) {
            $ip = trim(explode(',', $ip)[0]);
        }
        $path = (string) ($serverArr['request_uri'] ?? ($serverArr['path_info'] ?? '/ws'));
        $origin = isset($headers['origin']) ? (string) $headers['origin'] : null;

        $decision = $this->open('swoole:' . $fd, $ip, $path, $origin, $request);
        if (empty($decision['allowed']) && is_object($server)) {
            $code = (int) ($decision['close_code'] ?? 1008);
            $rule = (string) ($decision['rule'] ?? 'websocket_blocked');
            if (method_exists($server, 'disconnect')) {
                $server->disconnect($fd, $code, $rule);
            } elseif (method_exists($server, 'close')) {
                $server->close($fd);
            }
        }

        return $decision;
    }

    /**
     * Validate an incoming Swoole WebSocket frame ($frame with ->fd, ->data).
     *
     * @return array{allowed:bool, close_code:?int, rule:?string}
     */
    public function onMessage($server, $frame): array
    {
        $fd = is_object($frame) && isset($frame->fd) ? (int) $frame->fd : 0;
        $data = is_object($frame) && isset($frame->data) ? (string) $frame->data : '';
        $id = 'swoole:' . $fd;

        $decision = $this->message($id, $data);
        if (empty($decision['allowed']) && is_object($server)) {
            $code = (int) ($decision['close_code'] ?? 1008);
            $rule = (string) ($decision['rule'] ?? 'websocket_blocked');
            if (method_exists($server, 'disconnect')) {
                $server->disconnect($fd, $code, $rule);
            } elseif (method_exists($server, 'close')) {
                $server->close($fd);
            }
            $this->close($id);
        }

        return $decision;
    }

    public function onClose($server, int $fd): void
    {
        $this->close('swoole:' . $fd);
    }

    /**
     * Attach AIWAF open/message/close callbacks to a Swoole WebSocket Server instance.
     */
    public function bindServer($server, ?callable $onMessageAllowed = null): void
    {
        if (!is_object($server) || !method_exists($server, 'on')) {
            return;
        }

        $server->on('open', function ($srv, $req): void {
            $this->onOpen($srv, $req);
        });

        $server->on('message', function ($srv, $frame) use ($onMessageAllowed): void {
            $decision = $this->onMessage($srv, $frame);
            if (!empty($decision['allowed']) && $onMessageAllowed !== null) {
                $onMessageAllowed($srv, $frame);
            }
        });

        $server->on('close', function ($srv, int $fd): void {
            $this->onClose($srv, $fd);
        });
    }
}
