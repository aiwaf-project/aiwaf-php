<?php

namespace AIWAF\Core;

use AIWAF\Config;

/**
 * Operational log analysis, GeoIP summary, and IsolationForest model inspection utilities.
 */
final class LogAnalyzer
{
    /**
     * @return array<string, mixed>
     */
    public static function summarizeLogs(string $pathOrDir): array
    {
        $files = self::collectLogFiles($pathOrDir);
        $total = 0;
        $statuses = [];
        $methods = [];
        $paths = [];
        $ips = [];
        $rtSum = 0.0;
        $rtCount = 0;

        foreach ($files as $file) {
            $fh = @fopen($file, 'r');
            if ($fh === false) {
                continue;
            }
            $isCsv = strtolower(pathinfo($file, PATHINFO_EXTENSION)) === 'csv';
            $csvHeader = null;
            while (($line = fgets($fh)) !== false) {
                $trimmed = trim($line);
                if ($trimmed === '') {
                    continue;
                }
                if ($isCsv) {
                    $cols = str_getcsv($trimmed, ',', '"', '\\');
                    if ($csvHeader === null && in_array('ip', $cols, true) && in_array('path', $cols, true)) {
                        $csvHeader = array_flip($cols);
                        continue;
                    }
                    $parsed = self::parseCsvLine($cols, $csvHeader);
                } elseif ($trimmed[0] === '{') {
                    $decoded = json_decode($trimmed, true);
                    $parsed = is_array($decoded) ? $decoded : null;
                } else {
                    $parsed = Logs::parseLogLine($trimmed);
                    if ($parsed !== null && isset($parsed['status'])) {
                        $parsed['status'] = (int) $parsed['status'];
                    }
                }
                if (!is_array($parsed)) {
                    continue;
                }
                $total++;
                $ip = (string) ($parsed['ip'] ?? 'unknown');
                $method = strtoupper((string) ($parsed['method'] ?? 'GET'));
                $path = (string) ($parsed['path'] ?? '/');
                $status = (string) ((int) ($parsed['status'] ?? 200));

                $ips[$ip] = ($ips[$ip] ?? 0) + 1;
                $methods[$method] = ($methods[$method] ?? 0) + 1;
                $paths[$path] = ($paths[$path] ?? 0) + 1;
                $statuses[$status] = ($statuses[$status] ?? 0) + 1;
                if (isset($parsed['response_time']) && is_numeric($parsed['response_time'])) {
                    $rtSum += (float) $parsed['response_time'];
                    $rtCount++;
                }
            }
            fclose($fh);
        }

        arsort($paths);
        arsort($ips);
        ksort($statuses);
        ksort($methods);

        $errors = 0;
        foreach ($statuses as $code => $cnt) {
            if ((int) $code >= 400) {
                $errors += $cnt;
            }
        }

        return [
            'files_scanned' => count($files),
            'total_requests' => $total,
            'error_requests' => $errors,
            'error_rate' => $total > 0 ? round($errors / $total, 4) : 0.0,
            'avg_response_time' => $rtCount > 0 ? round($rtSum / $rtCount, 6) : 0.0,
            'status_counts' => $statuses,
            'method_counts' => $methods,
            'top_paths' => array_slice($paths, 0, 10, true),
            'top_ips' => array_slice($ips, 0, 10, true),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function summarizeGeoTraffic(string $pathOrDir, ?string $dbPath = null): array
    {
        $summary = self::summarizeLogs($pathOrDir);
        $ipCounts = [];

        foreach (self::collectLogFiles($pathOrDir) as $file) {
            $fh = @fopen($file, 'r');
            if ($fh === false) {
                continue;
            }
            $isCsv = strtolower(pathinfo($file, PATHINFO_EXTENSION)) === 'csv';
            $csvHeader = null;
            while (($line = fgets($fh)) !== false) {
                $trimmed = trim($line);
                if ($trimmed === '') {
                    continue;
                }
                if ($isCsv) {
                    // Same CSV handling as summarizeLogs, so both commands read a file the same way.
                    $cols = str_getcsv($trimmed, ',', '"', '\\');
                    if ($csvHeader === null && in_array('ip', $cols, true) && in_array('path', $cols, true)) {
                        $csvHeader = array_flip($cols);
                        continue;
                    }
                    $parsed = self::parseCsvLine($cols, $csvHeader);
                    $ip = is_array($parsed) ? (string) ($parsed['ip'] ?? '') : '';
                } elseif ($trimmed[0] === '{') {
                    $decoded = json_decode($trimmed, true);
                    $ip = is_array($decoded) ? (string) ($decoded['ip'] ?? '') : '';
                } else {
                    $parsed = Logs::parseLogLine($trimmed);
                    $ip = is_array($parsed) ? (string) ($parsed['ip'] ?? '') : '';
                }
                if ($ip !== '') {
                    $ipCounts[$ip] = ($ipCounts[$ip] ?? 0) + 1;
                }
            }
            fclose($fh);
        }

        $countries = [];
        $unknown = 0;
        foreach ($ipCounts as $ip => $cnt) {
            $cc = GeoIP::lookupCountry($ip, $dbPath);
            if ($cc === null || $cc === '') {
                $unknown += $cnt;
            } else {
                $countries[$cc] = ($countries[$cc] ?? 0) + $cnt;
            }
        }
        arsort($countries);

        return [
            'files_scanned' => $summary['files_scanned'],
            'unique_ips' => count($ipCounts),
            'unknown_requests' => $unknown,
            'countries' => $countries,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function inspectModel(?string $modelPath = null): array
    {
        $resolved = $modelPath;
        if ($resolved === null || $resolved === '') {
            $env = \AIWAF\Core\Env::path('AIWAF_MODEL_PATH');
            $resolved = ($env !== false && trim($env) !== '')
                ? trim($env)
                : Paths::resource('forest_model.json');
        }

        if (!is_file($resolved)) {
            return [
                'path' => $resolved,
                'exists' => false,
                'valid' => false,
                'error' => 'model_not_found',
            ];
        }

        $raw = @file_get_contents($resolved);
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($decoded)) {
            return [
                'path' => $resolved,
                'exists' => true,
                'valid' => false,
                'size_bytes' => filesize($resolved),
                'error' => 'invalid_json',
            ];
        }

        $state = ($decoded['model_type'] ?? null) === 'aiwaf_rust.IsolationForest'
            && is_array($decoded['model_state'] ?? null) ? $decoded['model_state'] : $decoded;

        return [
            'path' => $resolved,
            'exists' => true,
            'valid' => isset($state['trees']) && is_array($state['trees']),
            'size_bytes' => filesize($resolved),
            'schema_version' => $decoded['schema_version'] ?? ($decoded['metadata']['schema_version'] ?? null),
            'aiwaf_version' => $decoded['aiwaf_version'] ?? ($decoded['metadata']['aiwaf_version'] ?? null),
            'tree_count' => isset($state['trees']) && is_array($state['trees']) ? count($state['trees']) : 0,
            'sample_size' => $state['maxSamples_'] ?? ($state['sampleSize'] ?? ($decoded['sample_size'] ?? null)),
            'feature_count' => $decoded['feature_count'] ?? ($state['nFeaturesIn_'] ?? ($decoded['metadata']['feature_count'] ?? null)),
            'trained_at' => $decoded['trained_at'] ?? ($decoded['metadata']['trained_at'] ?? null),
        ];
    }

    /**
     * @return array<int, string>
     */
    private static function collectLogFiles(string $pathOrDir): array
    {
        if (is_file($pathOrDir)) {
            return [$pathOrDir];
        }
        if (!is_dir($pathOrDir)) {
            return [];
        }
        $files = [];
        foreach (scandir($pathOrDir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $full = rtrim($pathOrDir, '/\\') . DIRECTORY_SEPARATOR . $entry;
            if (is_file($full)) {
                $files[] = $full;
            }
        }
        sort($files);
        return $files;
    }

    /**
     * @param array<int, string|null> $cols
     * @param array<string, int>|null $header
     * @return array<string, mixed>|null
     */
    private static function parseCsvLine(array $cols, ?array $header): ?array
    {
        if ($header !== null) {
            $ipIdx = $header['ip'] ?? null;
            if ($ipIdx === null || !isset($cols[$ipIdx])) {
                return null;
            }
            return [
                'ip' => (string) $cols[$ipIdx],
                'method' => (string) ($cols[$header['method'] ?? -1] ?? 'GET'),
                'path' => (string) ($cols[$header['path'] ?? -1] ?? '/'),
                'status' => (int) ($cols[$header['status'] ?? -1] ?? 200),
                'response_time' => isset($header['response_time'], $cols[$header['response_time']]) ? (float) $cols[$header['response_time']] : null,
            ];
        }
        if (count($cols) >= 5 && filter_var((string) $cols[1], FILTER_VALIDATE_IP)) {
            return [
                'ip' => (string) $cols[1],
                'method' => (string) $cols[2],
                'path' => (string) $cols[3],
                'status' => (int) $cols[4],
                'response_time' => isset($cols[5]) ? (float) $cols[5] : null,
            ];
        }
        return null;
    }
}
