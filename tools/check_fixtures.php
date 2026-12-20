#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Verify shared fixture SHA-256 hashes against tests/fixtures/manifest.json
 * (and optionally against a local checkout of the aiwaf monorepo, including
 * RCE rule ID parity with rust/crates/aiwaf_core/src/rce.rs).
 *
 * Usage:
 *   php tools/check_fixtures.php
 *   php tools/check_fixtures.php --monorepo=/path/to/aiwaf
 */

$root = dirname(__DIR__);
$fixturesDir = $root . '/tests/fixtures';
$manifestPath = $fixturesDir . '/manifest.json';

$monorepo = null;
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--monorepo=')) {
        $monorepo = rtrim(substr($arg, strlen('--monorepo=')), '/\\');
    } elseif ($arg === '--help' || $arg === '-h') {
        echo "Usage: php tools/check_fixtures.php [--monorepo=/path/to/aiwaf]\n";
        exit(0);
    } else {
        fwrite(STDERR, "Unknown argument: {$arg}\n");
        exit(2);
    }
}

$raw = @file_get_contents($manifestPath);
$manifest = is_string($raw) ? json_decode($raw, true) : null;
if (!is_array($manifest) || !is_array($manifest['fixtures'] ?? null)) {
    fwrite(STDERR, "Invalid fixture manifest: {$manifestPath}\n");
    exit(1);
}

$failures = 0;
foreach ($manifest['fixtures'] as $name => $expectedHash) {
    $local = $fixturesDir . '/' . $name;
    if (!is_file($local)) {
        fwrite(STDERR, "MISSING local fixture: {$name}\n");
        $failures++;
        continue;
    }
    $actual = hash_file('sha256', $local);
    if ($actual !== $expectedHash) {
        fwrite(STDERR, "MISMATCH {$name}: expected {$expectedHash}, got {$actual}\n");
        $failures++;
    } else {
        echo "OK   {$name}\n";
    }
    if ($monorepo !== null) {
        $upstream = $monorepo . '/tests/fixtures/' . $name;
        if (!is_file($upstream)) {
            fwrite(STDERR, "MISSING upstream fixture: {$upstream}\n");
            $failures++;
        } else {
            $upstreamHash = hash_file('sha256', $upstream);
            if ($upstreamHash !== $actual) {
                fwrite(STDERR, "DRIFT {$name}: local {$actual} != upstream {$upstreamHash}\n");
                $failures++;
            }
        }
    }
}

if ($monorepo !== null) {
    $syncScript = $monorepo . '/scripts/sync_rce_rules.py';
    $phpGenerated = $root . '/src/Core/RceRulesGenerated.php';
    if (!is_file($syncScript)) {
        fwrite(STDERR, "MISSING upstream RCE sync script: {$syncScript}\n");
        $failures++;
    } else {
        $cmd = 'python3 ' . escapeshellarg($syncScript)
            . ' --php-out ' . escapeshellarg($phpGenerated)
            . ' --check 2>&1';
        $output = [];
        $code = 0;
        exec($cmd, $output, $code);
        if ($code !== 0) {
            fwrite(STDERR, "DRIFT RceRulesGenerated.php: " . implode("\n", $output) . "\n");
            $failures++;
        } else {
            echo "OK   RceRulesGenerated.php (exact match with rce.rs via sync_rce_rules.py)\n";
        }
    }
}

if ($failures > 0) {
    fwrite(STDERR, "\n{$failures} fixture/rule check(s) failed.\n");
    exit(1);
}

echo "\nAll shared fixtures match pinned monorepo commit " . ($manifest['commit'] ?? 'unknown') . ".\n";
