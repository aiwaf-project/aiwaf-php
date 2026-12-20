#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Measure AIWAF-PHP's SQL check against pinned OWASP Core Rule Set (942) and
 * libinjection test data — PHP port of scripts/sql_benchmark.py.
 *
 * Usage:
 *   php tools/sql_benchmark.php
 *   php tools/sql_benchmark.php --require
 *   php tools/sql_benchmark.php --misses=20
 *   php tools/sql_benchmark.php --cache=/path/to/.cache/sql-benchmark
 */

require_once __DIR__ . '/../vendor/autoload.php';

use AIWAF\Core\SqlInjectionPolicy;

const BENCH_MAX_BYTES = 65536;
const BENCH_SOURCES = [
    'crs' => [
        'https://codeload.github.com/coreruleset/coreruleset/tar.gz/b0b345e893ac4a3dcd527c8d90364cf4583e461e',
        ['tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI/', 'rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf'],
    ],
    'libinjection' => [
        'https://codeload.github.com/client9/libinjection/tar.gz/e86ff4019a4343579cc307d96d79272d5efcd1be',
        ['data/sqli-', 'data/false_positives.txt'],
    ],
];
const BENCH_FLOORS = [
    'libinjection_detection' => 0.985,
    'libinjection_false_positives' => 1,
    'crs_pl1_detection' => 0.70,
    'crs_pl1_false_positives' => 0,
    'crs_pl2_detection' => 0.40,
    'crs_pl2_false_positives' => 2,
];
const CRS_NEGATIVES_WITH_INJECTION = [
    [942101, '24+union+all+select+1,2,3+from+aa'],
    [942160, 'BENChmARk(2999/**/999,Md5('],
    [942360, "'||(select(pg_sleep(15))where(true))||'"],
];

$cacheDir = dirname(__DIR__) . '/.cache/sql-benchmark';
$require = false;
$showMisses = 0;

foreach (array_slice($argv, 1) as $arg) {
    if ($arg === '--require') {
        $require = true;
    } elseif (str_starts_with($arg, '--misses=')) {
        $showMisses = max(0, (int) substr($arg, 9));
    } elseif (str_starts_with($arg, '--cache=')) {
        $cacheDir = rtrim(substr($arg, 8), '/\\');
    } elseif ($arg === '--help' || $arg === '-h') {
        echo "Usage: php tools/sql_benchmark.php [--require] [--misses=N] [--cache=DIR]\n";
        exit(0);
    } else {
        fwrite(STDERR, "Unknown argument: {$arg}\n");
        exit(2);
    }
}

function fetchSource(string $name, string $cacheDir): string
{
    $target = $cacheDir . '/' . $name;
    if (is_dir($target) && count(scandir($target) ?: []) > 2) {
        return $target;
    }
    [$url, $prefixes] = BENCH_SOURCES[$name];
    fwrite(STDERR, "Downloading {$name} test data from {$url}\n");
    $context = stream_context_create(['http' => ['timeout' => 120]]);
    $archive = @file_get_contents($url, false, $context);
    if ($archive === false) {
        fwrite(STDERR, "Failed to download {$name} from {$url}\n");
        exit(2);
    }
    $tmpTarGz = tempnam(sys_get_temp_dir(), 'aiwaf_bench_') . '.tar.gz';
    file_put_contents($tmpTarGz, $archive);
    if (!is_dir($target)) {
        mkdir($target, 0777, true);
    }
    try {
        $phar = new PharData($tmpTarGz);
        foreach (new RecursiveIteratorIterator($phar) as $file) {
            if (!$file->isFile()) {
                continue;
            }
            $inner = str_replace('\\', '/', $file->getPathName());
            $pos = strpos($inner, '.tar.gz/');
            $full = $pos !== false ? substr($inner, $pos + 8) : basename($inner);
            $slash = strpos($full, '/');
            $relative = $slash !== false ? substr($full, $slash + 1) : $full;
            if (str_contains($relative, '..')) {
                continue;
            }
            $wanted = false;
            foreach ($prefixes as $prefix) {
                if (str_starts_with($relative, $prefix)) {
                    $wanted = true;
                    break;
                }
            }
            if (!$wanted) {
                continue;
            }
            $dest = $target . '/' . $relative;
            $dir = dirname($dest);
            if (!is_dir($dir)) {
                mkdir($dir, 0777, true);
            }
            file_put_contents($dest, $file->getContent());
        }
    } finally {
        @unlink($tmpTarGz);
    }
    return $target;
}

/** @return array<int, int> */
function crsLevels(string $conf): array
{
    $levels = [];
    foreach (preg_split('/\n(?=SecRule)/', $conf) ?: [] as $block) {
        if (preg_match('/id:(\d+)/', $block, $rm) === 1 && preg_match('/paranoia-level\/(\d)/', $block, $lm) === 1) {
            $levels[(int) $rm[1]] = (int) $lm[1];
        }
    }
    return $levels;
}

/** @return array<string, mixed>|null */
function parseYamlFile(string $path): ?array
{
    if (function_exists('yaml_parse_file')) {
        $doc = @yaml_parse_file($path);
        return is_array($doc) ? $doc : null;
    }
    return null;
}

/** @return array<string, array<string, mixed>>|null */
function parseYamlDirectoryWithPython(string $dir): ?array
{
    $script = 'import glob, json, os, sys, yaml
out = {}
for path in sorted(glob.glob(os.path.join(sys.argv[1], "*.yaml"))):
    with open(path, "r", encoding="utf-8") as fh:
        out[path] = yaml.safe_load(fh)
print(json.dumps(out))';
    $cmd = 'python3 -c ' . escapeshellarg($script) . ' ' . escapeshellarg($dir) . ' 2>/dev/null';
    $raw = @shell_exec($cmd);
    if (!is_string($raw) || trim($raw) === '') {
        return null;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : null;
}

/** @return array<int, string> */
function nonCommentLines(string $path): array
{
    $out = [];
    foreach (file($path, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $trimmed = trim($line);
        if ($trimmed !== '' && $trimmed[0] !== '#') {
            $out[] = $trimmed;
        }
    }
    return $out;
}

$libRoot = fetchSource('libinjection', $cacheDir);
$lib = ['caught' => 0, 'missed' => 0, 'flagged' => 0, 'benign' => 0];
$libMisses = [];
$libFalse = [];

foreach (glob($libRoot . '/data/sqli-*.txt') ?: [] as $file) {
    foreach (nonCommentLines($file) as $line) {
        $found = SqlInjectionPolicy::inspectSql('q=' . $line, '', BENCH_MAX_BYTES, false);
        if ($found !== null) {
            $lib['caught']++;
        } else {
            $lib['missed']++;
            $libMisses[] = 'libinjection ' . basename($file) . ': ' . substr(urldecode($line), 0, 150);
        }
    }
}
$fpFile = $libRoot . '/data/false_positives.txt';
if (is_file($fpFile)) {
    foreach (nonCommentLines($fpFile) as $line) {
        $lib['benign']++;
        if (SqlInjectionPolicy::inspectSql('q=' . $line, '', BENCH_MAX_BYTES, false) !== null) {
            $lib['flagged']++;
            $libFalse[] = 'libinjection false_positives.txt: ' . substr($line, 0, 150);
        }
    }
}

$attacks = $lib['caught'] + $lib['missed'];
printf(
    "libinjection: caught %d/%d (%.1f%%); false_positives.txt flagged %d/%d\n",
    $lib['caught'],
    $attacks,
    100.0 * $lib['caught'] / max($attacks, 1),
    $lib['flagged'],
    $lib['benign']
);

$crsResults = [];
$crsMisses = [];
$crsFalse = [];
$crsAvailable = false;

$crsYamlDir = $cacheDir . '/crs/tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI';
$hasExtYaml = function_exists('yaml_parse_file');
$crsDocs = null;
if (!$hasExtYaml) {
    $crsRoot = fetchSource('crs', $cacheDir);
    $crsDocs = parseYamlDirectoryWithPython($crsRoot . '/tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI');
}

if ($hasExtYaml || is_array($crsDocs)) {
    $crsRoot = $hasExtYaml ? fetchSource('crs', $cacheDir) : ($cacheDir . '/crs');
    $confPath = $crsRoot . '/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf';
    if (is_file($confPath)) {
        $crsAvailable = true;
        $levels = crsLevels((string) file_get_contents($confPath));
        $yamlFiles = $hasExtYaml
            ? (glob($crsRoot . '/tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI/*.yaml') ?: [])
            : array_keys($crsDocs);
        foreach ($yamlFiles as $yamlFile) {
            $doc = $hasExtYaml ? parseYamlFile($yamlFile) : ($crsDocs[$yamlFile] ?? null);
            if ($doc === null || !isset($doc['rule_id'])) {
                continue;
            }
            $ruleId = (int) $doc['rule_id'];
            $level = $levels[$ruleId] ?? 0;
            foreach ((array) ($doc['tests'] ?? []) as $test) {
                foreach ((array) ($test['stages'] ?? []) as $stage) {
                    $given = (array) ($stage['input'] ?? []);
                    $log = (array) (($stage['output']['log'] ?? []) ?: []);
                    $expectIds = array_map('intval', (array) ($log['expect_ids'] ?? []));
                    $noExpectIds = array_map('intval', (array) ($log['no_expect_ids'] ?? []));
                    $attack = in_array($ruleId, $expectIds, true);
                    if (!$attack && !in_array($ruleId, $noExpectIds, true)) {
                        continue;
                    }
                    $uri = (string) ($given['uri'] ?? '/');
                    $parts = parse_url($uri);
                    $path = (string) ($parts['path'] ?? '/');
                    $query = (string) ($parts['query'] ?? '');
                    $data = $given['data'] ?? '';
                    $body = is_array($data) ? implode('', array_map('strval', $data)) : (string) $data;
                    $headers = [];
                    foreach ((array) ($given['headers'] ?? []) as $k => $v) {
                        $headers[] = [(string) $k, (string) $v];
                    }
                    $found = SqlInjectionPolicy::inspectSql($query, $body, BENCH_MAX_BYTES, false)
                        ?? ($headers !== [] ? SqlInjectionPolicy::inspectHeaders($headers, BENCH_MAX_BYTES) : null)
                        ?? SqlInjectionPolicy::inspectPath($path, BENCH_MAX_BYTES);
                    $shown = trim($query . ' ' . $body) ?: ($path !== '' ? $path : json_encode($headers));
                    $crsResults[$level] ??= ['caught' => 0, 'missed' => 0, 'flagged' => 0, 'passed' => 0, 'injection' => 0];
                    if ($attack) {
                        if ($found !== null) {
                            $crsResults[$level]['caught']++;
                        } else {
                            $crsResults[$level]['missed']++;
                            $crsMisses[] = "CRS {$ruleId} PL{$level}: " . substr(urldecode((string) $shown), 0, 150);
                        }
                    } else {
                        $knownNegative = false;
                        if ($found !== null) {
                            $haystack = $uri . (is_array($data) ? json_encode($data) : (string) $data);
                            foreach (CRS_NEGATIVES_WITH_INJECTION as [$knownId, $needle]) {
                                if ($ruleId === $knownId && str_contains($haystack, $needle)) {
                                    $knownNegative = true;
                                    break;
                                }
                            }
                        }
                        if ($knownNegative) {
                            $crsResults[$level]['injection']++;
                            $crsFalse[] = "CRS {$ruleId} PL{$level} ({$found[0]}), negative test with SQL injection: " . substr(urldecode((string) $shown), 0, 150);
                        } elseif ($found !== null) {
                            $crsResults[$level]['flagged']++;
                            $crsFalse[] = "CRS {$ruleId} PL{$level} ({$found[0]}): " . substr(urldecode((string) $shown), 0, 150);
                        } else {
                            $crsResults[$level]['passed']++;
                        }
                    }
                }
            }
        }
        ksort($crsResults);
        echo "OWASP CRS 942 (SQL injection) regression tests\n";
        foreach ($crsResults as $level => $r) {
            $total = $r['caught'] + $r['missed'];
            $extra = $r['injection'] > 0 ? " ({$r['injection']} more flagged that carry SQL injection)" : '';
            printf(
                "  PL%d: caught %d/%d (%.0f%%); benign tests flagged %d/%d%s\n",
                $level,
                $r['caught'],
                $total,
                100.0 * $r['caught'] / max($total, 1),
                $r['flagged'],
                $r['flagged'] + $r['passed'],
                $extra
            );
        }
    }
} else {
    fwrite(STDERR, "Note: ext-yaml is not installed; skipping OWASP CRS YAML regression suite.\n");
}

if ($showMisses > 0) {
    foreach (array_merge($crsFalse, $libFalse) as $line) {
        echo "  false positive: {$line}\n";
    }
    foreach (array_slice(array_merge($crsMisses, $libMisses), 0, $showMisses) as $line) {
        echo "  missed: {$line}\n";
    }
}

if (!$require) {
    exit(0);
}

$measured = [
    'libinjection_detection' => $lib['caught'] / max($attacks, 1),
    'libinjection_false_positives' => $lib['flagged'],
];
if ($crsAvailable) {
    $pl1 = $crsResults[1] ?? ['caught' => 0, 'missed' => 0, 'flagged' => 0];
    $pl2 = $crsResults[2] ?? ['caught' => 0, 'missed' => 0, 'flagged' => 0];
    $measured['crs_pl1_detection'] = $pl1['caught'] / max($pl1['caught'] + $pl1['missed'], 1);
    $measured['crs_pl1_false_positives'] = $pl1['flagged'];
    $measured['crs_pl2_detection'] = $pl2['caught'] / max($pl2['caught'] + $pl2['missed'], 1);
    $measured['crs_pl2_false_positives'] = $pl2['flagged'];
}

$failures = [];
foreach ($measured as $name => $value) {
    $floor = BENCH_FLOORS[$name];
    if ((str_ends_with($name, 'false_positives') && $value > $floor) || (str_ends_with($name, 'detection') && $value < $floor)) {
        $failures[] = sprintf('%s is %.3f, limit %s', $name, $value, (string) $floor);
    }
}
foreach ($failures as $failure) {
    fwrite(STDERR, "FAIL: {$failure}\n");
}
exit($failures === [] ? 0 : 1);
