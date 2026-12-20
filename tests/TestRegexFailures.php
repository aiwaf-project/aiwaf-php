<?php

declare(strict_types=1);

use AIWAF\Core\HeaderValidation;
use AIWAF\Core\KeywordPolicy;
use AIWAF\Core\ProbePathPolicy;
use AIWAF\Core\RegexFailure;
use AIWAF\Core\SqlTokenizer;
use AIWAF\Core\WebSocketGuard;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * A regex engine failure (backtracking or recursion limit) is never read as "no match".
 */
final class TestRegexFailures extends TestCase
{
    public function testPcreFailureIsNotTreatedAsNoMatch(): void
    {
        $previous = ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '1');
        try {
            $this->expectException(RegexFailure::class);
            SqlTokenizer::classify(str_repeat('a', 100) . '!');
        } finally {
            ini_set('pcre.backtrack_limit', (string) $previous);
        }
    }

    public function testWebSocketGuardCatchesRegexFailure(): void
    {
        $logs = [];
        $logger = static function (string $line) use (&$logs): void {
            $logs[] = $line;
        };
        $blockGuard = new WebSocketGuard('block', 65536, 'balanced', [], 0, null, 0, 10.0, null, $logger);
        $monitorGuard = new WebSocketGuard('monitor', 65536, 'monitor', [], 0, null, 0, 10.0, null, $logger);
        $previous = ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '1');
        try {
            $payload = str_repeat('a', 100) . '!';
            $blocked = $blockGuard->checkMessage('conn-1', '/ws', $payload);
            self::assertSame(['allowed' => false, 'close_code' => 1011, 'rule' => 'regex_failure'], $blocked);

            $allowed = $monitorGuard->checkMessage('conn-2', '/ws', $payload);
            self::assertSame(['allowed' => true, 'close_code' => null, 'rule' => 'regex_failure'], $allowed);
            self::assertCount(2, $logs);
            self::assertStringContainsString('"rule":"regex_failure"', $logs[0]);
            self::assertStringContainsString('"mode":"monitor"', $logs[1]);
        } finally {
            ini_set('pcre.backtrack_limit', (string) $previous);
        }
    }

    public function testHeaderKeywordAndProbeChecksFailClosedOnRegexFailure(): void
    {
        $previous = ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '1');
        try {
            $server = [
                'REQUEST_METHOD' => 'GET',
                'HTTP_USER_AGENT' => str_repeat('a', 200) . '!',
                'HTTP_ACCEPT' => 'text/html',
            ];
            $options = ['custom_suspicious_patterns' => ['/(a+)+$/']];
            try {
                HeaderValidation::validate($server, ['HTTP_USER_AGENT', 'HTTP_ACCEPT'], 0, 'GET', $options);
                self::fail('Expected RegexFailure from HeaderValidation::validate');
            } catch (RegexFailure $e) {
                self::assertStringContainsString('PCRE inspection failed', $e->getMessage());
            }

            try {
                KeywordPolicy::evaluate(['path' => '/' . str_repeat('a', 200) . '.php', 'path_exists' => false]);
                self::fail('Expected RegexFailure from KeywordPolicy::evaluate');
            } catch (RegexFailure $e) {
                self::assertStringContainsString('PCRE inspection failed', $e->getMessage());
            }

            try {
                ProbePathPolicy::isProbe('/' . str_repeat('a', 200) . '.php', false);
                self::fail('Expected RegexFailure from ProbePathPolicy::isProbe');
            } catch (RegexFailure $e) {
                self::assertStringContainsString('PCRE inspection failed', $e->getMessage());
            }
        } finally {
            ini_set('pcre.backtrack_limit', (string) $previous);
        }
    }
}
