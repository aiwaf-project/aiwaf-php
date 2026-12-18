<?php

use AIWAF\Core\BodySizePolicy;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestBodySizePolicy extends TestCase
{
    public function testChecksStreamAtExactLimit(): void
    {
        $stream = fopen('php://temp', 'w+');
        fwrite($stream, '12345');
        rewind($stream);
        $this->assertFalse(BodySizePolicy::exceeds($stream, 5));
        rewind($stream);
        $this->assertTrue(BodySizePolicy::exceeds($stream, 4));
        fclose($stream);
    }

    public function testReadsOnlyThroughLimitPlusOne(): void
    {
        $stream = fopen('php://temp', 'w+');
        fwrite($stream, str_repeat('x', 10000));
        rewind($stream);
        $this->assertTrue(BodySizePolicy::exceeds($stream, 32));
        $this->assertSame(33, ftell($stream));
        fclose($stream);
    }
}
