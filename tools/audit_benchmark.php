#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Score AIWAF-PHP's injection audit on an OWASP Benchmark checkout —
 * PHP port of scripts/audit_benchmark.py.
 *
 * Usage:
 *   php tools/audit_benchmark.php --source=/path/to/BenchmarkPHP
 *   php tools/audit_benchmark.php --source=/path/to/BenchmarkPHP --report=audit.json --json
 */

require_once __DIR__ . '/../vendor/autoload.php';

use AIWAF\Core\InjectionAnalysis;

const AUDIT_CATEGORIES = [
    'cmdi' => ['command'],
    'codeinj' => ['code', 'template'],
    'deserialization' => ['deserialization'],
    'ldapi' => ['ldap'],
    'pathtraver' => ['path'],
    'redirect' => ['redirect'],
    'sqli' => ['sql', 'nosql'],
    'xpathi' => ['xpath'],
    'xss' => ['xss'],
    'xxe' => ['xxe'],
];

$source = null;
$expectedPath = null;
$reportPath = null;
$asJson = false;

foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--source=')) {
        $source = rtrim(substr($arg, 9), '/\\');
    } elseif (str_starts_with($arg, '--expected=')) {
        $expectedPath = substr($arg, 11);
    } elseif (str_starts_with($arg, '--report=')) {
        $reportPath = substr($arg, 9);
    } elseif ($arg === '--json') {
        $asJson = true;
    } elseif ($arg === '--help' || $arg === '-h') {
        echo "Usage: php tools/audit_benchmark.php --source=DIR [--expected=CSV] [--report=JSON] [--json]\n";
        exit(0);
    } else {
        fwrite(STDERR, "Unknown argument: {$arg}\n");
        exit(2);
    }
}

if ($source === null || !is_dir($source)) {
    fwrite(STDERR, "Pass a valid --source=DIR pointing to an OWASP Benchmark checkout.\n");
    exit(2);
}

if ($expectedPath === null) {
    $candidates = glob($source . '/expectedresults-*.csv') ?: [];
    sort($candidates);
    $expectedPath = $candidates !== [] ? end($candidates) : null;
}
if ($expectedPath === null || !is_file($expectedPath)) {
    fwrite(STDERR, "No expectedresults CSV found; pass --expected=CSV.\n");
    exit(2);
}

if ($reportPath !== null) {
    $report = json_decode((string) file_get_contents($reportPath), true);
    if (!is_array($report)) {
        fwrite(STDERR, "Invalid JSON audit report: {$reportPath}\n");
        exit(2);
    }
} else {
    $report = InjectionAnalysis::analyzePath($source);
}

$expected = [];
$handle = fopen($expectedPath, 'r');
if ($handle !== false) {
    while (($row = fgetcsv($handle)) !== false) {
        if ($row === [] || str_starts_with((string) ($row[0] ?? ''), '#') || count($row) < 3) {
            continue;
        }
        $expected[trim((string) $row[0])] = [
            trim((string) $row[1]),
            strtolower(trim((string) $row[2])) === 'true',
        ];
    }
    fclose($handle);
}

$reported = [];
foreach ((array) ($report['findings'] ?? []) as $finding) {
    if (!is_array($finding)) {
        continue;
    }
    foreach (['entry_file', 'file'] as $field) {
        $value = (string) ($finding[$field] ?? '');
        if (preg_match('/(BenchmarkTest\d+)/', $value, $m) === 1) {
            $sink = (string) ($finding['sink'] ?? '');
            if ($sink !== '') {
                $reported[$m[1]][$sink] = true;
            }
            break;
        }
    }
}

$table = [];
foreach ($expected as $name => [$category, $vulnerable]) {
    if (!isset(AUDIT_CATEGORIES[$category])) {
        continue;
    }
    $table[$category] ??= ['tp' => 0, 'fn' => 0, 'fp' => 0, 'tn' => 0];
    $found = false;
    foreach (AUDIT_CATEGORIES[$category] as $sink) {
        if (isset($reported[$name][$sink])) {
            $found = true;
            break;
        }
    }
    $key = $vulnerable ? ($found ? 'tp' : 'fn') : ($found ? 'fp' : 'tn');
    $table[$category][$key]++;
}

$total = ['tp' => 0, 'fn' => 0, 'fp' => 0, 'tn' => 0];
foreach ($table as $row) {
    foreach ($total as $k => $v) {
        $total[$k] += $row[$k];
    }
}
$table['all'] = $total;

foreach ($table as $category => &$row) {
    $pos = $row['tp'] + $row['fn'];
    $neg = $row['fp'] + $row['tn'];
    $row['tpr'] = $pos > 0 ? $row['tp'] / $pos : 0.0;
    $row['fpr'] = $neg > 0 ? $row['fp'] / $neg : 0.0;
    $row['score'] = $row['tpr'] - $row['fpr'];
}
unset($row);

if ($asJson) {
    echo json_encode($table, JSON_PRETTY_PRINT) . "\n";
    exit(0);
}

$keys = array_keys($table);
usort($keys, static fn(string $a, string $b): int => ($a === 'all') <=> ($b === 'all') ?: strcmp($a, $b));
printf("%-16s %6s %7s %13s %7s\n", 'category', 'cases', 'found', 'false alarms', 'score');
foreach ($keys as $category) {
    $row = $table[$category];
    $cases = $row['tp'] + $row['fn'] + $row['fp'] + $row['tn'];
    printf(
        "%-16s %6d %6.1f%% %12.1f%% %+7.1f\n",
        $category,
        $cases,
        $row['tpr'] * 100.0,
        $row['fpr'] * 100.0,
        $row['score'] * 100.0
    );
}
