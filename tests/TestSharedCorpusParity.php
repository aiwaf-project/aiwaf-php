<?php

declare(strict_types=1);

use AIWAF\Core\RcePolicy;
use AIWAF\Core\RouteRisks;
use AIWAF\Core\SqlInjectionPolicy;
use AIWAF\Core\SqlTokenizer;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestSharedCorpusParity extends TestCase
{
    public function testSqlInjectionSharedCorpus(): void
    {
        $cases = $this->loadFixture('sql_injection_cases.json');
        foreach ($cases['attacks'] as $value) {
            $this->assertNotNull(SqlTokenizer::classify($value), 'Missed SQL attack: ' . $value);
        }
        foreach ($cases['ordinary'] as $value) {
            $this->assertNull(SqlTokenizer::classify($value), 'False positive on ordinary value: ' . $value);
        }
    }

    public function testSqlPathAndHeaderSharedCorpora(): void
    {
        $pathCases = $this->loadFixture('sql_path_cases.json');
        foreach ($pathCases['attacks'] as $path) {
            $this->assertNotNull(SqlInjectionPolicy::inspectPath($path, 65536), 'Missed SQL path: ' . $path);
        }
        foreach ($pathCases['ordinary'] as $path) {
            $this->assertNull(SqlInjectionPolicy::inspectPath($path, 65536), 'False positive SQL path: ' . $path);
        }

        $headerCases = $this->loadFixture('sql_header_cases.json');
        foreach ($headerCases['attacks'] as [$name, $value]) {
            $this->assertNotNull(SqlInjectionPolicy::inspectHeaders([[$name, $value]], 65536), "Missed SQL header $name: $value");
        }
        foreach ($headerCases['ordinary'] as [$name, $value]) {
            $this->assertNull(SqlInjectionPolicy::inspectHeaders([[$name, $value]], 65536), "False positive SQL header $name: $value");
        }
    }

    public function testRceSharedCorpus(): void
    {
        $cases = $this->loadFixture('rce_cases.json');
        foreach ($cases['attacks'] as [$value, $rule]) {
            $this->assertSame($rule, RcePolicy::classify($value), 'RCE attack mismatch: ' . $value);
        }
        foreach ($cases['ordinary'] as $value) {
            $this->assertNull(RcePolicy::classify($value), 'RCE ordinary false positive: ' . $value);
        }
        foreach (['form_attacks' => 'ordinary_forms', 'json_attacks' => 'ordinary_json', 'multipart_attacks' => 'ordinary_multipart'] as $atkKey => $ordKey) {
            foreach ($cases[$atkKey] as [$payload, $rule]) {
                $found = SqlInjectionPolicy::inspectSql('', $payload, 65536, false);
                $this->assertSame($rule, $found[0] ?? null, "RCE $atkKey mismatch: $payload");
            }
            foreach ($cases[$ordKey] as $payload) {
                $this->assertNull(SqlInjectionPolicy::inspectSql('', $payload, 65536, false), "RCE $ordKey false positive: $payload");
            }
        }
    }

    public function testOrdinaryTextSharedCorpus(): void
    {
        $ordinary = $this->loadFixture('ordinary_text.json');
        foreach ($ordinary['values'] as $value) {
            $this->assertNull(SqlTokenizer::classifyFields($value), 'Ordinary text flagged as SQL: ' . $value);
            $this->assertNull(RcePolicy::classify($value), 'Ordinary text flagged as RCE: ' . $value);
            foreach (RouteRisks::SINKS as $sink) {
                $this->assertNull(RouteRisks::ruleFor($sink, $value), "Ordinary text flagged as $sink: $value");
            }
        }
    }

    public function testRouteRiskAndSchemaSharedCorpora(): void
    {
        $rr = $this->loadFixture('route_risk_cases.json');
        foreach ($rr['rules'] as $c) {
            $this->assertSame($c['rule'], RouteRisks::ruleFor($c['sink'], $c['value']), json_encode($c));
        }
        foreach ($rr['routes'] as $c) {
            $compiled = RouteRisks::compileRoute($c['route']);
            $matched = preg_match($compiled['pattern'], $c['path'], $m) === 1;
            if ($c['values'] === null) {
                $this->assertFalse($matched, json_encode($c));
            } else {
                $this->assertTrue($matched, json_encode($c));
                $vals = [];
                foreach ($compiled['names'] as $i => $name) {
                    if ($name !== '') {
                        $vals[$name] = $m[$i + 1];
                    }
                }
                $this->assertEquals($c['values'], $vals, json_encode($c));
            }
        }

        $rs = $this->loadFixture('route_schema_cases.json');
        $risks = new RouteRisks($rs['manifest']);
        $outcome = static function (RouteRisks $r, string $method, string $path, string $query, string $body): array {
            $found = SqlInjectionPolicy::inspectSql($query, $body, 65536, false);
            $rule = $found ? $found[0] : null;
            $rev = $r->reviewMethod($method, $path, $query, $body, 65536, $rule);
            if ($rev !== null) {
                if ($rev['action'] === 'mismatch' || $rev['action'] === 'unexpected') {
                    return [$rev['action'], $rev['input']];
                }
                if ($rev['action'] === 'relax') {
                    return ['relax', ''];
                }
            }
            return [$rule !== null ? 'block' : 'pass', ''];
        };

        foreach ($rs['cases'] as $c) {
            $this->assertSame(
                [$c['expect'], $c['input'] ?? ''],
                $outcome($risks, '', $c['path'] ?? '', $c['query'] ?? '', $c['body'] ?? ''),
                json_encode($c)
            );
        }
        foreach ($rs['path_cases'] as $c) {
            $found = SqlInjectionPolicy::inspectPath($c['path'], 65536);
            $rule = $found ? $found[0] : null;
            $rev = $risks->reviewFound($c['path'], '', '', 65536, $rule, 'path');
            $got = $rev !== null ? [$rev['action'], $rev['input'] ?? ''] : [$rule !== null ? 'block' : 'pass', ''];
            $this->assertSame([$c['expect'], $c['input'] ?? ''], $got, json_encode($c));
        }

        $strictManifest = $rs['manifest'];
        $strictManifest['strict_inputs'] = [
            'allow' => $rs['strict_cases']['allow'],
            'exempt' => $rs['strict_cases']['exempt'],
        ];
        $strict = new RouteRisks($strictManifest);
        foreach ($rs['strict_cases']['cases'] as $c) {
            $this->assertSame(
                [$c['expect'], $c['input'] ?? ''],
                $outcome($strict, $c['method'] ?? '', $c['path'] ?? '', $c['query'] ?? '', $c['body'] ?? ''),
                json_encode($c)
            );
        }
    }

    public function testBinarySerializedXmlAndUtf16Payloads(): void
    {
        foreach ([
            "\xac\xed\x00\x05sr\x00\x11java.util.HashMap",
            "\x80\x04\x95\x1f\x00\x00\x00\x00\x00\x00\x00\x8c\x05posix\x94",
            "\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00",
            "\x04\x08o:\x08Foo\x00",
        ] as $bin) {
            $found = SqlInjectionPolicy::inspectSql('', $bin, 65536, false);
            $this->assertSame('rce_serialized_object', $found[0] ?? null);
        }

        $utf16 = "\xff\xfe" . mb_convert_encoding('{"a":"x\' OR 1=1--"}', 'UTF-16LE', 'UTF-8');
        $this->assertSame('sql_breakout_single_quote', SqlInjectionPolicy::inspectSql('', $utf16, 65536, false)[0] ?? null);

        $xml = '<item probe="1234 OR 1=1">hello</item>';
        $this->assertSame('sql_breakout_numeric', SqlInjectionPolicy::inspectSql('', $xml, 65536, false)[0] ?? null);

        $gz = gzencode(gzencode('q=%24%7Bjndi%3Aldap%3A%2F%2Fx%7D'));
        $this->assertSame('rce_jndi_lookup', SqlInjectionPolicy::inspectSql('', $gz, 65536, false)[0] ?? null);
    }

    private function loadFixture(string $name): array
    {
        $path = __DIR__ . '/fixtures/' . $name;
        $data = json_decode((string) file_get_contents($path), true);
        $this->assertIsArray($data, 'Failed loading fixture: ' . $name);
        return $data;
    }
}
