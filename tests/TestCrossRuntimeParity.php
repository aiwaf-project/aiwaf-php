<?php

declare(strict_types=1);

use AIWAF\AIWAF;
use AIWAF\Core\HeaderValidation;
use AIWAF\Core\IsolationForestAlgorithm;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\TrainingEvidence;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

final class TestCrossRuntimeParity extends TestCase
{
    public function testPythonWrittenTrainingEvidenceLedgerReplaysIdenticallyInPhp(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_xrt_' . bin2hex(random_bytes(4));
        mkdir($dir, 0700, true);
        try {
            $ip = '198.51.100.7';
            $stamp = '2026-12-19T12:34:56';
            $path = '/wp-login.php';
            $status = '404';

            // Exact receipt tuple format used by Python/Rust:
            // sha256(json.dumps([ip, stamp, path, status], separators=(",", ":"), ensure_ascii=False))
            $expectedReceipt = hash(
                'sha256',
                json_encode([$ip, $stamp, $path, $status], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)
            );
            $pythonCheck = @shell_exec('python3 -c ' . escapeshellarg(
                'import hashlib, json; print(hashlib.sha256(json.dumps(["198.51.100.7","2026-12-19T12:34:56","/wp-login.php","404"], separators=(",",":"), ensure_ascii=False).encode("utf-8")).hexdigest())'
            ));
            if (is_string($pythonCheck) && trim($pythonCheck) !== '') {
                self::assertSame(trim($pythonCheck), $expectedReceipt);
            }

            file_put_contents($dir . '/training_evidence.json', json_encode([
                'version' => 1,
                'ips' => [
                    $ip => [$expectedReceipt],
                ],
            ]));

            $ledger = new TrainingEvidence($dir);
            try {
                $fresh = $ledger->freshIndices([
                    ['ip' => $ip, 'timestamp' => $stamp, 'path' => $path, 'status' => $status],
                    ['ip' => $ip, 'timestamp' => '2026-12-19T12:35:00', 'path' => '/.env', 'status' => $status],
                ]);
                self::assertSame([1], $fresh);
            } finally {
                $ledger->close();
            }
        } finally {
            @unlink($dir . '/training_evidence.json');
            @unlink($dir . '/training_evidence.lock');
            @rmdir($dir);
        }
    }

    public function testRequiredHeadersSupportsJsonPerMethodMap(): void
    {
        $prev = getenv('AIWAF_REQUIRED_HEADERS');
        putenv('AIWAF_REQUIRED_HEADERS={"DEFAULT":["User-Agent"],"POST":["User-Agent","X-Csrf-Token"]}');
        try {
            $config = new RuntimeConfig([], null, true);
            $required = $config->get('required_headers');
            self::assertIsArray($required);
            self::assertSame(['User-Agent'], $required['DEFAULT']);
            self::assertSame(['User-Agent', 'X-Csrf-Token'], $required['POST']);

            $server = [
                'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
                'HTTP_ACCEPT' => 'text/html',
                'HTTP_ACCEPT_LANGUAGE' => 'en-US',
                'HTTP_ACCEPT_ENCODING' => 'gzip',
            ];
            self::assertNull(HeaderValidation::validate($server, $required, 3, 'GET'));
            self::assertSame(
                'Missing required headers: x-csrf-token',
                HeaderValidation::validate($server, $required, 3, 'POST')
            );
        } finally {
            putenv($prev === false ? 'AIWAF_REQUIRED_HEADERS' : 'AIWAF_REQUIRED_HEADERS=' . $prev);
        }
    }

    public function testExtendedRequestInfoCaptureListAndMaxBytes(): void
    {
        $prevHeaders = getenv('AIWAF_EXTENDED_REQUEST_INFO_HEADERS');
        $prevMax = getenv('AIWAF_EXTENDED_REQUEST_INFO_MAX_BYTES');
        $oldServer = $_SERVER;
        putenv('AIWAF_EXTENDED_REQUEST_INFO_HEADERS=User-Agent,X-Custom');
        putenv('AIWAF_EXTENDED_REQUEST_INFO_MAX_BYTES=60');
        $_SERVER = [
            'HTTP_USER_AGENT' => str_repeat('U', 40),
            'HTTP_X_CUSTOM' => str_repeat('C', 40),
            'HTTP_X_IGNORED' => 'should-not-appear',
            'HTTP_HOST' => 'example.test',
        ];
        try {
            $config = new RuntimeConfig([], null, true);
            $info = AIWAF::extendedRequestInfo($config);
            self::assertArrayNotHasKey('X-Ignored', $info['headers']);
            self::assertLessThanOrEqual(60, strlen((string) json_encode($info)));

            putenv('AIWAF_EXTENDED_REQUEST_INFO_MAX_BYTES=0');
            $unbounded = new RuntimeConfig([], null, true);
            $full = AIWAF::extendedRequestInfo($unbounded);
            self::assertSame(['User-Agent', 'X-Custom'], array_keys($full['headers']));
        } finally {
            $_SERVER = $oldServer;
            putenv($prevHeaders === false ? 'AIWAF_EXTENDED_REQUEST_INFO_HEADERS' : 'AIWAF_EXTENDED_REQUEST_INFO_HEADERS=' . $prevHeaders);
            putenv($prevMax === false ? 'AIWAF_EXTENDED_REQUEST_INFO_MAX_BYTES' : 'AIWAF_EXTENDED_REQUEST_INFO_MAX_BYTES=' . $prevMax);
        }
    }

    public function testLaravelConfigRespectsExemptPathsEnv(): void
    {
        $prev = getenv('AIWAF_EXEMPT_PATHS');
        $configFile = __DIR__ . '/../src/Frameworks/Laravel/config/aiwaf.php';
        try {
            putenv('AIWAF_EXEMPT_PATHS=/live,/ready');
            $cfg = require $configFile;
            self::assertSame(['/live', '/ready'], $cfg['exempt_paths']);

            putenv('AIWAF_EXEMPT_PATHS=');
            $emptyCfg = require $configFile;
            self::assertSame([], $emptyCfg['exempt_paths']);
        } finally {
            putenv($prev === false ? 'AIWAF_EXEMPT_PATHS' : 'AIWAF_EXEMPT_PATHS=' . $prev);
        }
    }

    public function testIsolationForestPortableStateMatchesRustFixtureAndRoundTrips(): void
    {
        $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/model_parity_cases.json'), true);
        self::assertIsArray($fixture);
        $state = $fixture['model']['model_state'] ?? null;
        self::assertIsArray($state);
        $model = IsolationForestAlgorithm::fromState($state);
        $scores = $model->scoreSamples($fixture['rows']);
        foreach ($fixture['scores'] as $idx => $expected) {
            self::assertEqualsWithDelta($expected, $scores[$idx], 1e-12, "Score mismatch at row {$idx}");
        }

        // Round-trip a PHP-trained model through portable model_state JSON.
        $trained = IsolationForestAlgorithm::train($fixture['rows'], [
            'n_estimators' => 50,
            'max_samples' => 64,
            'contamination' => 0.05,
            'random_state' => 42,
        ]);
        $roundTripped = IsolationForestAlgorithm::fromState(json_decode(json_encode($trained->toState()), true));
        self::assertSame($trained->scoreSamples($fixture['rows']), $roundTripped->scoreSamples($fixture['rows']));
    }

    public function testSqlTokenizerHandlesMalformedUtf8WithoutRegexFailure(): void
    {
        self::assertSame('sql_breakout_single_quote', \AIWAF\Core\SqlTokenizer::classify("1' OR 1=1 -- \xff\xfe"));
        self::assertNull(\AIWAF\Core\SqlTokenizer::classify("hello \xff world"));
    }
}
