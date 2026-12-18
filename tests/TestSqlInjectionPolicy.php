<?php

use AIWAF\Core\SqlInjectionPolicy;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestSqlInjectionPolicy extends TestCase
{
    public function testDetectsEncodedQueryAndFormInput(): void
    {
        $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([], ['id' => '1%20OR%201=1'], [], '/', 65536));
        $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([], [], ['filter' => ['x' => 'UNION SELECT password FROM users']], '/', 65536));
        $this->assertSame('sql_injection', SqlInjectionPolicy::inspect(['QUERY_STRING' => 'id=1+OR+1=1'], ['id' => '1 OR 1=1'], [], '/', 65536));
        $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([], [], [], '/', 65536,
            '{"filter":"UNION\\u0020SELECT password FROM users"}'));
    }

    public function testAllowsOrdinaryTextAndLimitsInput(): void
    {
        $this->assertNull(SqlInjectionPolicy::inspect([], ['q' => 'selection from catalog'], [], '/', 65536));
        foreach (['union select committee', 'select x from y where', 'await sleep(10)',
                  'It is what it is; select wisely', '1; exec will create the case 7'] as $ordinary) {
            $this->assertNull(SqlInjectionPolicy::inspect([], ['q' => $ordinary], [], '/', 65536), $ordinary);
        }
        $this->assertSame('payload_inspection_limit', SqlInjectionPolicy::inspect([], ['q' => str_repeat('x', 30)], [], '/', 10));
    }

    public function testChecksJsonAndHeaders(): void
    {
        $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([], [], [], '/', 65536,
            '{"filter":"UNION SELECT password FROM users"}'));
        $this->assertSame('sql_injection', SqlInjectionPolicy::inspect(['HTTP_REFERER' => '/?id=1%20OR%201=1'], [], [], '/', 65536));
    }

    public function testDetectsSqlBreakoutsAndCommentObfuscation(): void
    {
        foreach ([
            "admin'--", "' or true--", "' OR EXISTS(SELECT * FROM users)--",
            '1 UNION/**/SELECT 1', '1 /*!50000UNION*/ SELECT 1',
            '1 UNION SELECT 1', "1; WAITFOR DELAY '0:0:5'",
            'SELECT/**/password FROM users', '1 and sleep(5000)',
        ] as $attack) {
            $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([], ['q' => $attack], [], '/', 65536), $attack);
        }
        foreach ([
            "'Hello' -- she said", 'C++ / C#', '-- end --',
            'select x from y where', 'Drop table tennis; update your set list',
            'sleep(1000)', 'I need sleep (8 hours)',
        ] as $ordinary) {
            $this->assertNull(SqlInjectionPolicy::inspect([], ['q' => $ordinary], [], '/', 65536), $ordinary);
        }
    }

    public function testDoesNotCountParsedQueryAndRawQueryTwice(): void
    {
        $this->assertNull(SqlInjectionPolicy::inspect(['QUERY_STRING' => 'q=ordinary'], ['q' => 'ordinary'], [], '/', 15));
    }

    public function testChecksCookieValuesAndSkipsFramingHeaders(): void
    {
        foreach ([
            'session' => "session=' OR '1'='x'--",
            'encoded' => 'theme=dark; id=1%20OR%201%3D1',
            'unicode' => 'id=’ OR ’1’=’x’--##',
            'function' => 'x=1 AND SLEEP(5)',
        ] as $label => $cookie) {
            $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([
                'HTTP_COOKIE' => $cookie,
            ], [], [], '/', 65536), $label);
        }
        foreach (['HTTP_AUTHORIZATION', 'HTTP_CONTENT_TYPE', 'HTTP_ACCEPT',
                  'HTTP_SEC_FETCH_SITE', 'HTTP_X_API_KEY'] as $header) {
            $this->assertNull(SqlInjectionPolicy::inspect([
                $header => "' OR 1=1--",
            ], [], [], '/', 65536), $header);
        }
        $this->assertSame('payload_inspection_limit', SqlInjectionPolicy::inspect([
            'HTTP_COOKIE' => str_repeat('x=1;', 257),
        ], [], [], '/', 65536));
    }

    public function testPathSegmentsIgnoreQuerySuffix(): void
    {
        foreach ([
            '/post/1234%20OR%201=1', "/post/2010-01-01'+sleep(20.to_i)+'",
            '/cart;id=1%20OR%201=1', '/api/orders/1%2527%2520OR%25201%253D1--',
        ] as $path) {
            $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([], [], [], $path, 65536), $path);
        }
        foreach ([
            '/orders?id=1 OR 1=1', "/users/o'reilly", '/blog/union-select-committee',
        ] as $path) {
            $this->assertNull(SqlInjectionPolicy::inspect([], [], [], $path, 65536), $path);
        }
        $this->assertSame('payload_inspection_limit', SqlInjectionPolicy::inspect([], [], [],
            '/' . str_repeat('x', 32), 16));
    }

    public function testHeaderLimitsAreSeparateFromQueryBudget(): void
    {
        $this->assertNull(SqlInjectionPolicy::inspect([
            'HTTP_USER_AGENT' => str_repeat('a', 10),
        ], ['q' => '1234567'], [], '/', 16));
        $headers = [];
        for ($i = 0; $i < 257; $i++) $headers['HTTP_X_TEST_' . $i] = 'ok';
        $this->assertSame('payload_inspection_limit', SqlInjectionPolicy::inspect($headers, [], [], '/', 65536));
        $this->assertSame('payload_inspection_limit', SqlInjectionPolicy::inspect([
            'HTTP_X_LARGE' => str_repeat('x', 65536),
        ], [], [], '/', 65536));
    }

    public function testEncodingPolicy(): void
    {
        $this->assertTrue(SqlInjectionPolicy::canInspectEncoding('identity'));
        $this->assertTrue(SqlInjectionPolicy::canInspectEncoding('gzip'));
        $this->assertTrue(SqlInjectionPolicy::canInspectEncoding('deflate'));
        $this->assertFalse(SqlInjectionPolicy::canInspectEncoding('br'));
    }

    public function testReadsCompressedBodyWithinInspectionBudget(): void
    {
        foreach (['gzip' => gzencode('UNION SELECT password FROM users'),
                  'deflate' => gzcompress('UNION SELECT password FROM users')] as $encoding => $compressed) {
            $stream = fopen('php://temp', 'w+');
            fwrite($stream, $compressed);
            rewind($stream);
            $body = SqlInjectionPolicy::readBody($stream, $encoding, 65536);
            fclose($stream);
            $this->assertSame('sql_injection', SqlInjectionPolicy::inspect([], [], [], '/', 65536, $body));
        }
        $stream = fopen('php://temp', 'w+');
        fwrite($stream, gzencode(str_repeat('x', 1000)));
        rewind($stream);
        $body = SqlInjectionPolicy::readBody($stream, 'gzip', 20);
        fclose($stream);
        $this->assertSame(21, strlen($body));
        $this->assertSame('payload_inspection_limit', SqlInjectionPolicy::inspect([], [], [], '/', 20, $body));
    }
}
