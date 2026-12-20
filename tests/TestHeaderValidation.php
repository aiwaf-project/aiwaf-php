<?php

declare(strict_types=1);

use AIWAF\Core\HeaderValidation;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Header validation of HTTP_* names.
 */
final class TestHeaderValidation extends TestCase
{
    public function testHeaderValidationNormalizesHttpHeaderNames(): void
    {
        $server = [
            'REQUEST_METHOD' => 'GET',
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
            'HTTP_ACCEPT' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'HTTP_ACCEPT_LANGUAGE' => 'en-US,en;q=0.9',
            'HTTP_ACCEPT_ENCODING' => 'gzip, deflate, br',
            'HTTP_CONNECTION' => 'keep-alive',
        ];
        self::assertNull(HeaderValidation::validate($server, ['User-Agent', 'Accept'], 3, 'GET'));
        $issue = HeaderValidation::validate($server, ['User-Agent', 'X-Required-Token'], 3, 'GET');
        self::assertSame('Missing required headers: x-required-token', $issue);
    }
}
