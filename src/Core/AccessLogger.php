<?php

namespace AIWAF\Core;

/**
 * HTTP request/response access log writer (combined, json, csv) controlled by logging_middleware config.
 */
final class AccessLogger
{
    public static function record(RuntimeConfig $config, array $entry): ?string
    {
        if (!(bool) $config->get('logging_middleware.enabled', true)) {
            return null;
        }

        $logDir = (string) $config->get('logging_middleware.log_dir', 'aiwaf_logs');
        $format = strtolower(trim((string) $config->get('logging_middleware.log_format', 'combined')));
        if (!in_array($format, ['combined', 'json', 'csv'], true)) {
            $format = 'combined';
        }

        if ($logDir === '') {
            return null;
        }

        if (!is_dir($logDir)) {
            @mkdir($logDir, 0777, true);
        }

        $ip = (string) ($entry['ip'] ?? '0.0.0.0');
        $method = strtoupper((string) ($entry['method'] ?? 'GET'));
        $path = (string) ($entry['path'] ?? '/');
        $status = (int) ($entry['status'] ?? 200);
        $responseTime = (float) ($entry['response_time'] ?? 0.0);
        $userAgent = str_replace(["\r", "\n", '"'], ['', '', '\\"'], (string) ($entry['user_agent'] ?? '-'));
        $referer = str_replace(["\r", "\n", '"'], ['', '', '\\"'], (string) ($entry['referer'] ?? '-'));
        $bytes = (int) ($entry['bytes'] ?? 0);
        $timestamp = isset($entry['timestamp']) ? (float) $entry['timestamp'] : microtime(true);

        if ($format === 'csv') {
            $filePath = rtrim($logDir, '/\\') . DIRECTORY_SEPARATOR . 'aiwaf_access.csv';
            $isNew = !file_exists($filePath) || filesize($filePath) === 0;
            $fh = @fopen($filePath, 'a');
            if ($fh !== false) {
                flock($fh, LOCK_EX);
                if ($isNew) {
                    fputcsv($fh, ['timestamp', 'ip', 'method', 'path', 'status', 'response_time', 'bytes', 'user_agent', 'referer']);
                }
                fputcsv($fh, [
                    gmdate('c', (int) $timestamp),
                    $ip,
                    self::csvCell($method),
                    self::csvCell($path),
                    $status,
                    sprintf('%.6f', $responseTime),
                    $bytes,
                    self::csvCell($userAgent),
                    self::csvCell($referer),
                ]);
                flock($fh, LOCK_UN);
                fclose($fh);
            }
            return $filePath;
        }

        $filePath = rtrim($logDir, '/\\') . DIRECTORY_SEPARATOR . 'aiwaf_access.log';
        if ($format === 'json') {
            $line = json_encode([
                'timestamp' => gmdate('c', (int) $timestamp),
                'ip' => $ip,
                'method' => $method,
                'path' => $path,
                'status' => $status,
                'response_time' => round($responseTime, 6),
                'bytes' => $bytes,
                'user_agent' => $userAgent,
                'referer' => $referer,
            ], JSON_UNESCAPED_SLASHES) . PHP_EOL;
        } else {
            $clfDate = gmdate('d/M/Y:H:i:s +0000', (int) $timestamp);
            $rtMs = (int) round($responseTime * 1000.0);
            $line = sprintf(
                '%s - - [%s] "%s %s HTTP/1.1" %d %d "%s" "%s" response-time=%dms',
                $ip,
                $clfDate,
                self::requestLineToken($method),
                self::requestLineToken($path),
                $status,
                $bytes,
                $referer !== '' ? $referer : '-',
                $userAgent !== '' ? $userAgent : '-',
                $rtMs
            ) . PHP_EOL;
        }

        @file_put_contents($filePath, $line, FILE_APPEND | LOCK_EX);
        return $filePath;
    }

    /**
     * A client-supplied value as a CSV cell. One starting with =, +, -, @, a tab or a carriage
     * return would run as a formula when the log is opened in a spreadsheet, so it gets a leading
     * apostrophe, which spreadsheets show as text.
     */
    private static function csvCell(string $value): string
    {
        return $value !== '' && $value !== '-' && strpbrk($value[0], "=+-@\t\r") !== false ? "'" . $value : $value;
    }

    /**
     * The method or path in the combined format's quoted request line: a space, quote, backslash
     * or control character would let a request forge the fields after it, so they are
     * percent-encoded, as they would be on the wire.
     */
    private static function requestLineToken(string $value): string
    {
        return (string) preg_replace_callback('/[\x00-\x20"\\\\\x7f]/', static function (array $m): string {
            return sprintf('%%%02X', ord($m[0]));
        }, $value);
    }
}
