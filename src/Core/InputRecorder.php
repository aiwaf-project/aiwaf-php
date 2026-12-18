<?php

namespace AIWAF\Core;

/**
 * Opt-in runtime input schema recorder writing observed field types to JSONL
 * when AIWAF_RECORD_INPUTS is enabled (mirrors Python's aiwaf.core.input_recorder).
 */
final class InputRecorder
{
    public const ENVIRONMENT = 'AIWAF_RECORD_INPUTS';
    /** File name inside the runtime folder (AIWAF\Core\Paths), which is outside the web root. */
    public const DEFAULT_FILE = 'observed_inputs.jsonl';

    /** Fields kept per query string or body, so one request can't flood the schema with names. */
    public const MAX_FIELDS = 64;

    private const IGNORED_FIELDS = ['_token', 'csrfmiddlewaretoken', 'csrf_token'];

    public static function destination(?string $value = null): ?string
    {
        $raw = $value !== null ? trim($value) : trim((string) (getenv(self::ENVIRONMENT) ?: ''));
        if ($raw === '' || in_array(strtolower($raw), ['0', 'false', 'no', 'off'], true)) {
            return null;
        }
        if (in_array(strtolower($raw), ['1', 'true', 'yes', 'on'], true)) {
            $override = trim((string) (getenv('AIWAF_RECORDED_INPUTS_PATH') ?: ''));
            return $override !== '' ? $override : Paths::resource(self::DEFAULT_FILE);
        }
        return $raw;
    }

    /**
     * Record observed query and body field types without persisting raw secrets.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $body
     */
    public static function record(
        string $path,
        string $method,
        array $query = [],
        array $body = [],
        ?string $destPath = null
    ): ?string {
        $dest = $destPath ?? self::destination();
        if ($dest === null || $dest === '') {
            return null;
        }

        $normQuery = self::normalizeBag($query);
        $normBody = self::normalizeBag($body);
        if ($normQuery === [] && $normBody === []) {
            return null;
        }

        $dir = dirname($dest);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }

        $record = [
            'path' => Exemptions::normalizePath($path, null),
            'method' => strtoupper($method),
            'query' => $normQuery,
            'body' => $normBody,
        ];

        $line = json_encode($record, JSON_UNESCAPED_SLASHES) . PHP_EOL;
        @file_put_contents($dest, $line, FILE_APPEND | LOCK_EX);
        return $dest;
    }

    public static function recordFromGlobals(string $path, string $method, ?string $destPath = null): ?string
    {
        $dest = $destPath ?? self::destination();
        if ($dest === null) {
            return null;
        }

        $body = $_POST;
        $contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
        if ($body === [] && strpos($contentType, 'application/json') !== false) {
            $raw = @file_get_contents('php://input');
            if (is_string($raw) && $raw !== '') {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    $body = $decoded;
                }
            }
        }

        return self::record($path, $method, $_GET, is_array($body) ? $body : [], $dest);
    }

    /**
     * Convert raw values into type-equivalent redacted placeholders for schema inference.
     *
     * @param array<mixed, mixed> $bag
     * @return array<string, mixed>
     */
    private static function normalizeBag(array $bag): array
    {
        $out = [];
        foreach ($bag as $k => $v) {
            $key = (string) $k;
            if ($key === '' || in_array(strtolower($key), self::IGNORED_FIELDS, true)) {
                continue;
            }
            $out[$key] = self::redactSample($key, $v);
            if (count($out) >= self::MAX_FIELDS) {
                break;
            }
        }
        return $out;
    }

    /**
     * @param mixed $val
     * @return mixed
     */
    private static function redactSample(string $key, $val)
    {
        $lowerKey = strtolower($key);
        if (strpos($lowerKey, 'password') !== false
            || strpos($lowerKey, 'secret') !== false
            || strpos($lowerKey, 'token') !== false) {
            return 'text';
        }
        if (is_int($val)) {
            return 1;
        }
        if (is_float($val)) {
            return 1.5;
        }
        if (is_bool($val)) {
            return true;
        }
        if (is_array($val)) {
            $sub = [];
            foreach ($val as $sk => $sv) {
                $sub[(string) $sk] = self::redactSample((string) $sk, $sv);
            }
            return $sub;
        }
        $str = trim((string) $val);
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $str) === 1) {
            return '00000000-0000-0000-0000-000000000000';
        }
        if (preg_match('/^-?\d+$/', $str) === 1) {
            return 1;
        }
        if (preg_match('/^-?\d+\.\d+$/', $str) === 1) {
            return 1.5;
        }
        if (in_array(strtolower($str), ['true', 'false'], true)) {
            return true;
        }
        return 'text';
    }
}
