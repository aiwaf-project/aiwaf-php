<?php

namespace AIWAF\Core;

/**
 * Optional, privacy-reduced opt-in telemetry hook for init runs and runtime rule counters.
 * Never collects request payloads, client IPs, or URLs, and never throws or blocks traffic.
 * Mirrors Python's aiwaf.core.telemetry_hook.
 */
final class TelemetryHook
{
    public const STAGE_USAGE = 'usage';
    public const STAGE_APP_LOAD = 'app_load_failed';
    public const STAGE_NO_APP = 'no_app';
    public const STAGE_FRAMEWORK = 'framework_unknown';
    public const STAGE_BUILD = 'build_failed';
    public const STAGE_AUDIT = 'audit_failed';
    public const STAGE_WRITE = 'empty_manifest';
    public const STAGE_AFTER_WRITE = 'error';

    public const NOT_AIWAF_STAGES = [
        self::STAGE_USAGE,
        self::STAGE_APP_LOAD,
        self::STAGE_NO_APP,
    ];

    public const RUNTIME_RULES = [
        'native_pipeline',
        'ip_keyword_block',
        'rate_limit',
        'ai_anomaly',
        'honeypot',
        'uuid_tamper',
        'header_validation',
        'geo_block',
        'logging',
        'request_shape',
        'method_validation',
        'injection_risk',
        'sql_injection',
        'blocklist',
    ];

    /** @var callable|null fn(array $payload, string $endpoint): void */
    private static $transport = null;

    /** Events kept for inspection; older ones are dropped so long-running workers don't grow. */
    public const BUFFER_LIMIT = 100;

    /** Seconds a consent answer is reused before the environment and file are read again. */
    public const CONSENT_TTL = 60;

    /** @var array<int, array<string, mixed>> */
    private static array $buffer = [];

    /** @var string|null */
    private static ?string $consentFile = null;

    /** @var array{value:bool, at:float, file:string}|null */
    private static ?array $consentCache = null;

    /** @var string|null Where runtime rule counts wait for `bin/aiwaf telemetry flush`. */
    private static ?string $spoolFile = null;

    public static function setTransport(?callable $transport): void
    {
        self::$transport = $transport;
    }

    public static function setConsentFile(?string $path): void
    {
        self::$consentFile = ($path !== null && $path !== '') ? $path : null;
        self::$consentCache = null;
    }

    public static function setSpoolFile(?string $path): void
    {
        self::$spoolFile = ($path !== null && $path !== '') ? $path : null;
    }

    public static function reset(): void
    {
        self::$transport = null;
        self::$buffer = [];
        self::$consentFile = null;
        self::$consentCache = null;
        self::$spoolFile = null;
    }

    /** The consent file: in the runtime folder, so the CLI and web requests read the same one. */
    public static function consentFile(): string
    {
        return self::$consentFile ?? Paths::resource('telemetry.json');
    }

    public static function spoolFile(): string
    {
        return self::$spoolFile ?? Paths::resource('telemetry_counts.json');
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function getBufferedEvents(): array
    {
        return self::$buffer;
    }

    public static function hasConsent(): bool
    {
        // The opt-outs the other AIWAF runtimes honor (through aiwaf-telemetry) win over any saved
        // consent: DO_NOT_TRACK set to anything but 0/false, or AIWAF_TELEMETRY=off.
        $dnt = \AIWAF\Core\Env::get('DO_NOT_TRACK');
        if ($dnt !== false && !in_array(strtolower(trim($dnt)), ['', '0', 'false', 'no', 'off'], true)) {
            return false;
        }
        $telemetry = \AIWAF\Core\Env::get('AIWAF_TELEMETRY');
        if ($telemetry !== false && trim($telemetry) !== '') {
            $choice = filter_var(trim($telemetry), FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            if ($choice !== null) {
                return $choice;
            }
        }

        $env = \AIWAF\Core\Env::get('AIWAF_TELEMETRY_ENABLED');
        if ($env !== false && trim($env) !== '') {
            return filter_var($env, FILTER_VALIDATE_BOOLEAN);
        }

        // Called on every blocked request, so the file read is reused for a while.
        $file = self::consentFile();
        $now = microtime(true);
        $cached = self::$consentCache;
        if ($cached !== null && $cached['file'] === $file && $now - $cached['at'] < self::CONSENT_TTL) {
            return $cached['value'];
        }

        $value = false;
        if (is_file($file)) {
            $data = json_decode((string) @file_get_contents($file), true);
            if (is_array($data) && isset($data['enabled'])) {
                $value = (bool) $data['enabled'];
            }
        }
        self::$consentCache = ['value' => $value, 'at' => $now, 'file' => $file];
        return $value;
    }

    public static function saveConsent(bool $enabled, ?string $path = null): void
    {
        $file = $path ?? self::consentFile();
        self::$consentCache = null;
        $dir = dirname($file);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
        @file_put_contents($file, json_encode([
            'enabled' => $enabled,
            'updated_at' => gmdate('c'),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
    }

    public static function countRuntimeRule(string $rule, string $framework = 'php', string $mode = 'block'): void
    {
        $normRule = self::normalizeRuleName($rule);
        if ($normRule === null || !in_array($mode, ['block', 'monitor'], true)) {
            return;
        }
        if (!self::hasConsent()) {
            return;
        }

        $event = [
            'event' => 'runtime_rule',
            'rule' => $normRule,
            'framework' => $framework,
            'mode' => $mode,
            'timestamp' => gmdate('c'),
        ];
        if (self::$transport !== null) {
            // An application-supplied transport (a queue, a log) decides its own cost.
            self::send($event);
            return;
        }
        // This runs while a request is being blocked: never make a network call here. Counts wait
        // in a small local file until `bin/aiwaf telemetry flush` sends them as one event.
        self::remember($event);
        self::spoolCount($framework . '|' . $normRule . '|' . $mode);
    }

    /**
     * Send the runtime rule counts collected since the last flush, as one event, then clear them.
     *
     * @return array<string, int> The counts that were sent.
     */
    public static function flushRuntimeCounts(): array
    {
        $counts = [];
        try {
            $file = self::spoolFile();
            if (!is_file($file)) {
                return [];
            }
            self::withSpool($file, static function (array $current) use (&$counts): array {
                $counts = $current;
                return [];
            });
            if ($counts === [] || !self::hasConsent()) {
                return [];
            }
            $rules = [];
            foreach ($counts as $key => $count) {
                [$framework, $rule, $mode] = array_pad(explode('|', (string) $key, 3), 3, '');
                $rules[] = ['framework' => $framework, 'rule' => $rule, 'mode' => $mode, 'count' => (int) $count];
            }
            self::send([
                'event' => 'runtime_rules',
                'rules' => $rules,
                'timestamp' => gmdate('c'),
            ]);
        } catch (\Throwable $e) {
            // Never raise from telemetry.
        }
        return $counts;
    }

    private static function spoolCount(string $key): void
    {
        try {
            $file = self::spoolFile();
            $dir = dirname($file);
            if (!is_dir($dir) && !@mkdir($dir, 0775, true) && !is_dir($dir)) {
                return;
            }
            self::withSpool($file, static function (array $counts) use ($key): array {
                $counts[$key] = (int) ($counts[$key] ?? 0) + 1;
                return $counts;
            });
        } catch (\Throwable $e) {
            // Never raise from telemetry.
        }
    }

    /**
     * @param callable(array<string, int>): array<string, int> $update
     */
    private static function withSpool(string $file, callable $update): void
    {
        $fh = @fopen($file, 'c+');
        if ($fh === false) {
            return;
        }
        try {
            if (!flock($fh, LOCK_EX)) {
                return;
            }
            $decoded = json_decode((string) stream_get_contents($fh), true);
            $next = $update(is_array($decoded) ? $decoded : []);
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, $next === [] ? '{}' : (string) json_encode($next));
            fflush($fh);
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function remember(array $payload): void
    {
        self::$buffer[] = $payload;
        if (count(self::$buffer) > self::BUFFER_LIMIT) {
            self::$buffer = array_slice(self::$buffer, -self::BUFFER_LIMIT);
        }
    }

    public static function reportRuntimeException(\Throwable $error, string $framework = 'php'): void
    {
        if (!self::hasConsent()) {
            return;
        }

        self::send([
            'event' => 'runtime_exception',
            'framework' => $framework,
            'exception_class' => get_class($error),
            'timestamp' => gmdate('c'),
        ]);
    }

    public static function addRuntimeExemption(string $framework = 'php', string $mode = 'block'): void
    {
        if (!self::hasConsent() || !in_array($mode, ['block', 'monitor'], true)) {
            return;
        }

        self::send([
            'event' => 'runtime_exemption',
            'framework' => $framework,
            'mode' => $mode,
            'timestamp' => gmdate('c'),
        ]);
    }

    /**
     * Summarize route manifest completeness without emitting path names or request payloads.
     *
     * @param array<string, mixed>|null $manifest
     * @return array{0:int, 1:int, 2:array<string, int>}
     */
    public static function manifestCounts(?array $manifest): array
    {
        $routes = is_array($manifest['routes'] ?? null) ? $manifest['routes'] : null;
        if ($routes === null) {
            return [0, 0, []];
        }

        $incomplete = 0;
        $reasons = [];
        foreach ($routes as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            if (($entry['inputs_complete'] ?? null) === false) {
                $incomplete++;
            }
            foreach ((array) ($entry['inputs_incomplete'] ?? []) as $reason) {
                if (is_array($reason) && isset($reason['code']) && is_string($reason['code'])) {
                    $code = $reason['code'];
                    $reasons[$code] = ($reasons[$code] ?? 0) + 1;
                }
            }
        }

        return [count($routes), $incomplete, $reasons];
    }

    public static function beginInitRun(string $command = 'init'): TelemetryInitRun
    {
        return new TelemetryInitRun($command);
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function send(array $payload): void
    {
        try {
            self::remember($payload);
            $endpoint = trim((string) (\AIWAF\Core\Env::get('AIWAF_TELEMETRY_ENDPOINT') ?: ''));
            if (self::$transport !== null) {
                (self::$transport)($payload, $endpoint);
                return;
            }
            if ($endpoint !== '' && (stripos($endpoint, 'https://') === 0 || stripos($endpoint, 'http://') === 0)) {
                $ctx = stream_context_create([
                    'http' => [
                        'method' => 'POST',
                        'header' => "Content-Type: application/json\r\n",
                        'content' => json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}',
                        'timeout' => 1.5,
                        'ignore_errors' => true,
                    ],
                ]);
                @file_get_contents($endpoint, false, $ctx);
            }
        } catch (\Throwable $e) {
            // Telemetry failures must never impact AIWAF runtime or CLI commands.
        }
    }

    private static function normalizeRuleName(string $rule): ?string
    {
        $lower = strtolower(trim($rule));
        if (in_array($lower, self::RUNTIME_RULES, true)) {
            return $lower;
        }
        $aliases = [
            'ip already blocklisted' => 'blocklist',
            'keyword block' => 'ip_keyword_block',
            'request body too large' => 'request_shape',
            'schema_type_mismatch' => 'request_shape',
            'schema_unexpected_input' => 'request_shape',
            'probe path' => 'ip_keyword_block',
            'rate limit exceeded' => 'rate_limit',
            'flood pattern' => 'rate_limit',
            'anomaly detected' => 'ai_anomaly',
            'honeypot triggered' => 'honeypot',
            'form submitted too quickly' => 'honeypot',
            'page expired' => 'honeypot',
        ];
        foreach ($aliases as $needle => $canonical) {
            if (strpos($lower, $needle) !== false) {
                return $canonical;
            }
        }
        if (strpos($lower, 'sql') !== false) {
            return 'sql_injection';
        }
        if (strpos($lower, 'uuid') !== false) {
            return 'uuid_tamper';
        }
        if (strpos($lower, 'header') !== false) {
            return 'header_validation';
        }
        if (strpos($lower, 'geo') !== false) {
            return 'geo_block';
        }
        return null;
    }
}

final class TelemetryInitRun
{
    public string $command;
    public string $stage = TelemetryHook::STAGE_USAGE;
    public ?string $framework = null;
    /** @var array<string, mixed>|null */
    public ?array $manifest = null;

    public function __construct(string $command = 'init')
    {
        $this->command = $command;
    }

    public function finish(bool $succeeded, ?\Throwable $error = null): void
    {
        if (!TelemetryHook::hasConsent()) {
            return;
        }

        try {
            [$routes, $incomplete, $reasons] = TelemetryHook::manifestCounts($this->manifest);
            TelemetryHook::send([
                'event' => 'init_run',
                'command' => $this->command,
                'status' => $succeeded ? 'ok' : 'failed',
                'stage' => $succeeded ? null : $this->stage,
                'framework' => $this->framework,
                'exception_class' => ($error !== null && !in_array($this->stage, TelemetryHook::NOT_AIWAF_STAGES, true))
                    ? get_class($error)
                    : null,
                'routes' => $routes,
                'incomplete_routes' => $incomplete,
                'incomplete_reasons' => $reasons,
                'timestamp' => gmdate('c'),
            ]);
        } catch (\Throwable $e) {
            // Never raise from telemetry.
        }
    }
}
