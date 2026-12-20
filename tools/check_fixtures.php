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
    $rustRce = $monorepo . '/rust/crates/aiwaf_core/src/rce.rs';
    $phpRce = $root . '/src/Core/RcePolicy.php';
    if (!is_file($rustRce)) {
        fwrite(STDERR, "MISSING upstream RCE rules: {$rustRce}\n");
        $failures++;
    } else {
        $rustSource = (string) file_get_contents($rustRce);
        $start = strpos($rustSource, '// RULES START');
        $end = strpos($rustSource, '// RULES END');
        if ($start === false || $end === false || $end <= $start) {
            fwrite(STDERR, "Could not locate RULES START/END block in {$rustRce}\n");
            $failures++;
        } else {
            $block = substr($rustSource, $start, $end - $start);
            preg_match_all('/rule\(\s*"([a-z0-9_]+)"/', $block, $rustMatches);
            $rustRuleIds = array_values(array_unique($rustMatches[1] ?? []));
            $phpSource = (string) file_get_contents($phpRce);
            foreach ($rustRuleIds as $ruleId) {
                if (strpos($phpSource, "'" . $ruleId . "'") === false) {
                    fwrite(STDERR, "MISSING RCE rule in RcePolicy.php: {$ruleId}\n");
                    $failures++;
                }
            }
            if ($failures === 0) {
                echo 'OK   RCE rule IDs (' . count($rustRuleIds) . " rules match rce.rs)\n";
            }
        }
    }
}

if ($failures > 0) {
    fwrite(STDERR, "\n{$failures} fixture/rule check(s) failed.\n");
    exit(1);
}

echo "\nAll shared fixtures match pinned monorepo commit " . ($manifest['commit'] ?? 'unknown') . ".\n";
