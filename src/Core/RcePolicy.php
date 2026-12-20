<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Remote code execution signatures and disguise normalization ported from aiwaf_core::rce.
 */
final class RcePolicy
{
    private const MAX_CHARS = 16384;

    private const ENTITIES = [
        'dollar' => '$', 'lbrace' => '{', 'rbrace' => '}', 'lcub' => '{', 'rcub' => '}',
        'lpar' => '(', 'rpar' => ')', 'colon' => ':', 'sol' => '/', 'bsol' => '\\',
        'lt' => '<', 'gt' => '>', 'quot' => '"', 'apos' => "'", 'amp' => '&',
        'semi' => ';', 'vert' => '|', 'verbar' => '|', 'grave' => '`', 'num' => '#',
        'percnt' => '%', 'period' => '.', 'lsqb' => '[', 'rsqb' => ']', 'excl' => '!',
        'quest' => '?', 'equals' => '=', 'commat' => '@', 'lowbar' => '_',
    ];

    private const DOCUMENT_MARKERS = [
        '@type', '$type', '__type', 'dataSourceName', '<java', '<object', '<sorted-set', '<dynamic-proxy',
        'java.beans', '<%', '<?', '["', '\\u',
    ];

    private const UPLOAD_RULES = ['rce_php', 'rce_webshell'];

    public static function classify(string $value): ?string
    {
        if (RegexGuard::match('/(?:^|[&\[]|name=[\'"])__proto__(?:[\[\]]|\.|[\'"]\s*:)/i', $value) === 1
            || RegexGuard::match('/(?:^|&)constructor(?:\.|%2e|\[)prototype(?:\.|%2e|\[|=)/i', $value) === 1) {
            return 'rce_prototype_pollution';
        }
        $json = json_decode($value, true);
        if (is_array($json) && self::prototypeJson($json)) {
            return 'rce_prototype_pollution';
        }

        $text = strlen($value) <= self::MAX_CHARS ? $value : self::mbTake($value, self::MAX_CHARS);
        $normalized = null;
        if (self::mayMatch($text)) {
            if (($rule = self::check($text)) !== null) {
                return $rule;
            }
            $normalized = self::normalize($text);
            if ($normalized !== null && ($rule = self::check($normalized)) !== null) {
                return $rule;
            }
        }
        if (($rule = self::base64Layers($normalized ?? $text, 3)) !== null) {
            return $rule;
        }
        if (strpos($value, '&') !== false && strpos($value, '=') !== false) {
            if (($rule = self::classifyFields($value)) !== null) {
                return $rule;
            }
        }
        return null;
    }

    public static function classifyDocument(string $text): ?string
    {
        foreach (self::DOCUMENT_MARKERS as $marker) {
            if (strpos($text, $marker) !== false) {
                return self::classify($text);
            }
        }
        return null;
    }

    public static function classifyUpload(string $content): ?string
    {
        if (($rule = self::classifyBinary($content)) !== null) {
            return $rule;
        }
        $text = substr($content, 0, self::MAX_CHARS);
        if (strpos($text, '<') === false && strpos($text, '$') === false && strpos($text, '(') === false) {
            return null;
        }
        foreach (self::patterns() as $rule => $patterns) {
            if (!in_array($rule, self::UPLOAD_RULES, true)) {
                continue;
            }
            foreach ($patterns as $pattern) {
                if (RegexGuard::match($pattern, $text) === 1) {
                    return $rule;
                }
            }
        }
        return null;
    }

    public static function classifyBinary(string $raw): ?string
    {
        $trimmed = ltrim($raw, " \t\n\r\x0b\x0c");
        if ($trimmed === '') {
            return null;
        }
        if (strncmp($trimmed, "\xac\xed\x00\x05", 4) === 0) {
            return 'rce_serialized_object';
        }
        if (strlen($trimmed) >= 8 && ord($trimmed[0]) === 0x80 && ord($trimmed[1]) >= 2 && ord($trimmed[1]) <= 5) {
            return 'rce_serialized_object';
        }
        if (strncmp($trimmed, "\x00\x01\x00\x00\x00\xff\xff\xff\xff", 9) === 0) {
            return 'rce_serialized_object';
        }
        if (strncmp($trimmed, "\x04\x08", 2) === 0) {
            $head = substr($trimmed, 0, 256);
            if (strpos($head, 'o:') !== false || strpos($head, 'Gem::') !== false) {
                return 'rce_serialized_object';
            }
        }
        return null;
    }

    public static function pollutingKey(string $name): bool
    {
        if (strpos($name, '__proto__') === false && strpos($name, 'prototype') === false) {
            return false;
        }
        $parts = array_values(array_filter(preg_split('/[\[\].]/', $name) ?: [], static function (string $p): bool {
            return $p !== '';
        }));
        if (in_array('__proto__', $parts, true)) {
            return true;
        }
        $count = count($parts);
        for ($i = 0; $i + 1 < $count; $i++) {
            if ($parts[$i] === 'constructor' && $parts[$i + 1] === 'prototype') {
                return true;
            }
        }
        return false;
    }

    public static function classifyFields(string $text): ?string
    {
        if (strpos($text, '&') === false && strpos($text, '=') === false) {
            return null;
        }
        $fields = explode('&', $text);
        $count = 0;
        foreach ($fields as $field) {
            if ($count >= 1024) {
                break;
            }
            $count++;
            $eq = strpos($field, '=');
            if ($eq !== false) {
                $name = substr($field, 0, $eq);
                $value = substr($field, $eq + 1);
            } else {
                $name = $field;
                $value = '';
            }
            if (self::pollutingKey(self::decodeBytes($name, true))) {
                return 'rce_prototype_pollution';
            }
            $raw = self::decodeBytes($value, true);
            if (($rule = self::classifyBinary($raw)) !== null) {
                return $rule;
            }
            if (($rule = self::classify($raw)) !== null) {
                return $rule;
            }
        }
        return null;
    }

    public static function zlibHeader(string $raw): bool
    {
        if (strlen($raw) < 2) {
            return false;
        }
        $b0 = ord($raw[0]);
        $b1 = ord($raw[1]);
        return ($b0 & 0x0f) === 8 && ($b0 >> 4) <= 7 && ((($b0 << 8) | $b1) % 31) === 0;
    }

    public static function inflate(string $raw, int $limit): ?string
    {
        if ($limit <= 0) {
            return '';
        }
        if (strncmp($raw, "\x1f\x8b", 2) === 0) {
            $ctx = @inflate_init(\ZLIB_ENCODING_GZIP);
            if ($ctx === false) {
                return null;
            }
            return self::inflateBounded($ctx, $raw, $limit);
        }
        if (self::zlibHeader($raw)) {
            $ctx = @inflate_init(\ZLIB_ENCODING_DEFLATE);
            if ($ctx === false) {
                return null;
            }
            return self::inflateBounded($ctx, $raw, $limit);
        }
        return null;
    }

    public static function decodeBytes(string $bytes, bool $plusIsSpace): string
    {
        $len = strlen($bytes);
        $out = '';
        $i = 0;
        while ($i < $len) {
            $ch = $bytes[$i];
            if ($ch === '%' && $i + 5 < $len && ($bytes[$i + 1] === 'u' || $bytes[$i + 1] === 'U')) {
                $hex = substr($bytes, $i + 2, 4);
                if (ctype_xdigit($hex)) {
                    $code = hexdec($hex);
                    $utf8 = self::codepointToUtf8((int) $code);
                    if ($utf8 !== null) {
                        $out .= $utf8;
                        $i += 6;
                        continue;
                    }
                }
            }
            if ($ch === '%' && $i + 2 < $len) {
                $hex = substr($bytes, $i + 1, 2);
                if (ctype_xdigit($hex)) {
                    $out .= chr((int) hexdec($hex));
                    $i += 3;
                    continue;
                }
            }
            $out .= ($plusIsSpace && $ch === '+') ? ' ' : $ch;
            $i++;
        }
        return $out;
    }

    private static function inflateBounded($ctx, string $raw, int $limit): ?string
    {
        $out = '';
        $len = strlen($raw);
        for ($offset = 0; $offset < $len; $offset += 1024) {
            $chunk = substr($raw, $offset, 1024);
            $part = @inflate_add($ctx, $chunk, ZLIB_NO_FLUSH);
            if ($part === false) {
                return null;
            }
            $out .= $part;
            if (strlen($out) >= $limit) {
                return substr($out, 0, $limit);
            }
        }
        $tail = @inflate_add($ctx, '', ZLIB_FINISH);
        if ($tail === false) {
            return null;
        }
        $out .= $tail;
        return strlen($out) > $limit ? substr($out, 0, $limit) : $out;
    }

    private static function check(string $text): ?string
    {
        if (self::jndi($text)) {
            return 'rce_jndi_lookup';
        }
        foreach (self::patterns() as $rule => $patterns) {
            foreach ($patterns as $pattern) {
                if (RegexGuard::match($pattern, $text) === 1) {
                    return $rule;
                }
            }
        }
        return null;
    }

    private static function mayMatch(string $text): bool
    {
        if (strpbrk($text, "()[]{}<>$!\"'%#@._|:=/-;&\n\r`\\") !== false) {
            return true;
        }
        $len = strlen($text);
        for ($i = 0; $i < $len; $i++) {
            if (ord($text[$i]) >= 0x80) {
                return true;
            }
        }
        $trimmed = ltrim($text);
        foreach (['rO0AB', 'aced0005', 'gASV', 'AAEAAAD'] as $prefix) {
            if (strncmp($trimmed, $prefix, strlen($prefix)) === 0) {
                return true;
            }
        }
        return false;
    }

    private static function normalize(string $text): ?string
    {
        if (strpbrk($text, '\\&%') === false) {
            $hasNonAscii = false;
            $len = strlen($text);
            for ($i = 0; $i < $len; $i++) {
                if (ord($text[$i]) >= 0x80) {
                    $hasNonAscii = true;
                    break;
                }
            }
            if (!$hasNonAscii) {
                return null;
            }
        }

        $chars = preg_split('//u', $text, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($chars)) {
            return null;
        }

        $out = '';
        $count = count($chars);
        $i = 0;
        while ($i < $count) {
            $c = $chars[$i];
            $next = $chars[$i + 1] ?? null;

            if (($c === '\\' || $c === '%') && ($next === 'u' || $next === 'U')) {
                if ($c === '\\' && ($chars[$i + 2] ?? null) === '{') {
                    $end = null;
                    for ($k = 0; $k < 7 && ($i + 3 + $k) < $count; $k++) {
                        if ($chars[$i + 3 + $k] === '}') {
                            $end = $k;
                            break;
                        }
                    }
                    if ($end !== null) {
                        $hex = implode('', array_slice($chars, $i + 3, $end));
                        if ($hex !== '' && ctype_xdigit($hex)) {
                            $utf8 = self::codepointToUtf8((int) hexdec($hex));
                            if ($utf8 !== null) {
                                $out .= $utf8;
                                $i += 4 + $end;
                                continue;
                            }
                        }
                    }
                } elseif ($i + 6 <= $count) {
                    $hex = implode('', array_slice($chars, $i + 2, 4));
                    if (strlen($hex) === 4 && ctype_xdigit($hex)) {
                        $utf8 = self::codepointToUtf8((int) hexdec($hex));
                        if ($utf8 !== null) {
                            $out .= $utf8;
                            $i += 6;
                            continue;
                        }
                    }
                }
            }

            if ($c === '\\' && ($next === 'x' || $next === 'X') && $i + 4 <= $count) {
                $hex = implode('', array_slice($chars, $i + 2, 2));
                if (strlen($hex) === 2 && ctype_xdigit($hex)) {
                    $utf8 = self::codepointToUtf8((int) hexdec($hex));
                    if ($utf8 !== null) {
                        $out .= $utf8;
                        $i += 4;
                        continue;
                    }
                }
            }

            if ($c === '&') {
                $end = null;
                for ($k = 0; $k < 12 && ($i + 1 + $k) < $count; $k++) {
                    if ($chars[$i + 1 + $k] === ';') {
                        $end = $k;
                        break;
                    }
                }
                if ($end !== null) {
                    $body = implode('', array_slice($chars, $i + 1, $end));
                    $decoded = null;
                    if (strncmp($body, '#', 1) === 0) {
                        $num = substr($body, 1);
                        if (strncmp($num, 'x', 1) === 0 || strncmp($num, 'X', 1) === 0) {
                            $hex = substr($num, 1);
                            if ($hex !== '' && ctype_xdigit($hex)) {
                                $decoded = self::codepointToUtf8((int) hexdec($hex));
                            }
                        } elseif ($num !== '' && ctype_digit($num)) {
                            $decoded = self::codepointToUtf8((int) $num);
                        }
                    } elseif (isset(self::ENTITIES[$body])) {
                        $decoded = self::ENTITIES[$body];
                    }
                    if ($decoded !== null) {
                        $out .= $decoded;
                        $i += $end + 2;
                        continue;
                    }
                }
            }

            $cp = self::utf8Ord($c);
            if ($cp >= 0xFF01 && $cp <= 0xFF5E) {
                $out .= chr($cp - 0xFEE0);
            } elseif (in_array($cp, [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD], true)) {
                // Skip invisible characters.
            } else {
                $out .= $c;
            }
            $i++;
        }

        return $out === $text ? null : $out;
    }

    private static function base64Layers(string $text, int $layers): ?string
    {
        $bytes = self::base64Bytes($text);
        if ($bytes === null) {
            return null;
        }
        if (($rule = self::classifyBinary($bytes)) !== null) {
            return $rule;
        }
        $inflated = self::inflate($bytes, self::MAX_CHARS * 4);
        if ($inflated !== null) {
            if (($rule = self::classifyBinary($inflated)) !== null) {
                return $rule;
            }
            $bytes = $inflated;
        }
        $decoded = self::readableText($bytes);
        if ($decoded === null) {
            return null;
        }
        $normalized = self::normalize($decoded);
        if (($rule = self::check($decoded)) !== null) {
            return $rule;
        }
        if ($normalized !== null && ($rule = self::check($normalized)) !== null) {
            return $rule;
        }
        if ($layers > 1) {
            return self::base64Layers($normalized ?? $decoded, $layers - 1);
        }
        return null;
    }

    private static function base64Bytes(string $text): ?string
    {
        $value = trim($text);
        $len = strlen($value);
        if ($len < 16 || $len > self::MAX_CHARS || ($len % 4) === 1) {
            return null;
        }
        $bits = 0;
        $count = 0;
        $bytes = '';
        for ($i = 0; $i < $len; $i++) {
            $b = ord($value[$i]);
            if ($b >= 65 && $b <= 90) {
                $digit = $b - 65;
            } elseif ($b >= 97 && $b <= 122) {
                $digit = $b - 97 + 26;
            } elseif ($b >= 48 && $b <= 57) {
                $digit = $b - 48 + 52;
            } elseif ($b === 43 || $b === 45) {
                $digit = 62;
            } elseif ($b === 47 || $b === 95) {
                $digit = 63;
            } elseif ($b === 61) {
                break;
            } else {
                return null;
            }
            $bits = ($bits << 6) | $digit;
            $count += 6;
            if ($count >= 8) {
                $count -= 8;
                $bytes .= chr(($bits >> $count) & 0xff);
                $bits &= (1 << $count) - 1;
            }
        }
        return $bytes;
    }

    private static function readableText(string $bytes): ?string
    {
        if (!preg_match('//u', $bytes)) {
            return null;
        }
        $chars = preg_split('//u', $bytes, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($chars) || $chars === []) {
            return '';
        }
        $total = count($chars);
        $readable = 0;
        foreach ($chars as $ch) {
            $cp = self::utf8Ord($ch);
            $isControl = ($cp >= 0 && $cp <= 0x1F) || $cp === 0x7F || ($cp >= 0x80 && $cp <= 0x9F);
            $isWs = ($ch === ' ' || $ch === "\t" || $ch === "\n" || $ch === "\r" || $ch === "\x0b" || $ch === "\x0c");
            if (!$isControl || $isWs) {
                $readable++;
            }
        }
        return ($readable * 10 >= $total * 9) ? $bytes : null;
    }

    private static function prototypeJson(array $data): bool
    {
        foreach ($data as $key => $value) {
            if ($key === '__proto__' || ($key === 'constructor' && is_array($value)
                && array_key_exists('prototype', $value))) {
                return true;
            }
            if (is_array($value) && self::prototypeJson($value)) {
                return true;
            }
        }
        return false;
    }

    private static function jndi(string $value): bool
    {
        if (strpos($value, '${') === false) {
            return false;
        }
        for ($i = 0; $i < 8; $i++) {
            $next = RegexGuard::replace('/\$\{(?:(?:lower|upper)\s*:|[^${}]*?:-)([^${}]*)\}/i', '$1', $value);
            $next = RegexGuard::replace('/\$\{\s*date\s*:\s*\'([^\']*)\'\s*\}/i', '$1', (string) $next);
            if ($next === $value) {
                break;
            }
            $value = $next;
        }
        return RegexGuard::match('/\$\{\s*jndi\s*:\s*(?:ldaps?|rmi|dns|iiop|corba|nis|nds|https?)\s*:/i', $value) === 1;
    }

    private static function mbTake(string $value, int $maxChars): string
    {
        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $maxChars, 'UTF-8');
        }
        return substr($value, 0, $maxChars);
    }

    private static function codepointToUtf8(int $cp): ?string
    {
        if ($cp < 0 || $cp > 0x10FFFF || ($cp >= 0xD800 && $cp <= 0xDFFF)) {
            return null;
        }
        if ($cp < 0x80) {
            return chr($cp);
        }
        if ($cp < 0x800) {
            return chr(0xC0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3F));
        }
        if ($cp < 0x10000) {
            return chr(0xE0 | ($cp >> 12)) . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
        }
        return chr(0xF0 | ($cp >> 18)) . chr(0x80 | (($cp >> 12) & 0x3F))
            . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
    }

    private static function utf8Ord(string $ch): int
    {
        $len = strlen($ch);
        if ($len === 1) {
            return ord($ch[0]);
        }
        if ($len === 2) {
            return ((ord($ch[0]) & 0x1F) << 6) | (ord($ch[1]) & 0x3F);
        }
        if ($len === 3) {
            return ((ord($ch[0]) & 0x0F) << 12) | ((ord($ch[1]) & 0x3F) << 6) | (ord($ch[2]) & 0x3F);
        }
        if ($len === 4) {
            return ((ord($ch[0]) & 0x07) << 18) | ((ord($ch[1]) & 0x3F) << 12)
                | ((ord($ch[2]) & 0x3F) << 6) | (ord($ch[3]) & 0x3F);
        }
        return 0;
    }

    /**
     * @return array<string, array<int, string>>
     */
    private static function patterns(): array
    {
        static $patterns = null;
        if ($patterns !== null) {
            return $patterns;
        }
        $patterns = [
            'rce_shellshock' => ['/\(\s*\)\s*\{[^}]*;\s*\}\s*;/'],
            'rce_serialized_object' => [
                '/^\s*(?:rO0AB|aced0005|\xac\xed\x00\x05|gASV|AAEAAAD\/\/\/\/\/)/',
                '/^\s*[OC]:\d+:"[A-Za-z_\\\\][A-Za-z0-9_\\\\]*":\d+:\{/',
                '/_\$\$ND_FUNC\$\$_/',
                '/!!(?:python\/(?:object|name|module|apply)|javax?\.|ruby\/object)/',
                '/"(?:\$|__)type"\s*:\s*"System\.(?:Windows\.Data|Diagnostics|Configuration\.Install|Activities|Security\.Claims|Web\.UI|IO\.FileInfo)/',
            ],
            'rce_gadget' => [
                '~"@type"\s*:\s*"(?:com\.sun\.rowset\.JdbcRowSetImpl|(?:com\.sun\.org\.apache|org\.apache)\.xalan(?:\.internal)?\.xsltc\.trax\.TemplatesImpl|java\.lang\.(?:Class|AutoCloseable|Runtime|ProcessBuilder|Thread)|java\.net\.(?:Inet[46]?Address|URL)|org\.apache\.(?:commons\.(?:configuration2?|collections4?|beanutils)|xbean|shiro\.jndi|tomcat\.dbcp|ibatis|ignite|hadoop)|com\.mchange\.v2\.c3p0|ch\.qos\.logback|oracle\.jdbc|javax\.(?:naming|swing|management|script)|com\.zaxxer\.hikari|org\.springframework\.(?:beans\.factory|context\.support|aop))~',
                '~\[\s*"(?:com\.sun\.rowset\.JdbcRowSetImpl|org\.springframework\.context\.support\.(?:ClassPath|FileSystem)XmlApplicationContext|ch\.qos\.logback\.core\.db\.(?:JNDIConnectionSource|DriverManagerConnectionSource)|com\.zaxxer\.hikari\.HikariConfig|org\.apache\.xbean\.propertyeditor\.JndiConverter)"\s*,~',
                '/<(?:java\.lang\.ProcessBuilder|dynamic-proxy|java\.beans\.EventHandler)\b/',
                '/<object\s+class\s*=\s*["\']java\.lang\.(?:ProcessBuilder|Runtime)["\']/',
                '~"dataSourceName"\s*:\s*"(?:ldaps?|rmi)://~',
                '/^\s*(?:com\.sun\.rowset\.JdbcRowSetImpl|(?:com\.sun\.org\.apache|org\.apache)\.xalan(?:\.internal)?\.xsltc\.trax\.TemplatesImpl|ch\.qos\.logback\.core\.db\.(?:JNDIConnectionSource|DriverManagerConnectionSource)|org\.apache\.xbean\.propertyeditor\.JndiConverter|org\.springframework\.context\.support\.(?:ClassPath|FileSystem)XmlApplicationContext|com\.zaxxer\.hikari\.HikariConfig|org\.apache\.shiro\.jndi\.JndiObjectFactory|com\.mchange\.v2\.c3p0\.(?:JndiRefForwardingDataSource|WrapperConnectionPoolDataSource))\s*$/',
            ],
            'rce_expression' => [
                '/%\{\s*\(\s*\#|\#_memberAccess|@java\.lang\.(?:Runtime|ProcessBuilder|System)@|@ognl\.OgnlContext@/i',
                '/\#context\s*\[\s*[\'"]xwork|\#(?:cmd|cmds|iswin|ros)\s*=/i',
                '/\bT\s*\(\s*java\.lang\.(?:Runtime|ProcessBuilder|System|Class)\s*\)/i',
                '/java\.lang\.Runtime[\s\S]*\.getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bRuntime\.getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(/i',
                '/\bnew\s+(?:java\.lang\.)?ProcessBuilder\s*\(|javax\.script\.ScriptEngineManager/i',
                '/[\'"]{2}\s*\.\s*getClass\s*\(\s*\)\s*\.\s*forName\s*\(|\.getClass\s*\(\s*\)\s*\.\s*forName\s*\(\s*[\'"]java\.lang/i',
                '/\bClass\.forName\s*\(\s*[\'"]java\.lang\.(?:Runtime|ProcessBuilder)/i',
                '/__\$\{[\s\S]*\}__\s*::/i',
                '/\bclass\.(?:module\.)?classLoader\b|freemarker\.template\.utility\.(?:Execute|ObjectConstructor)/i',
            ],
            'rce_template_escape' => [
                '/__(?:class|mro|base|bases)__\s*(?:\.|\[)[\s\S]*__subclasses__\s*\(/',
                '/__subclasses__\s*\(\s*\)\s*\[/',
                '/\b(?:lipsum|cycler|joiner|namespace|url_for|get_flashed_messages|request\.application|config)\s*\.\s*__(?:globals|init__)/',
                '/__builtins__\s*(?:\.|\[)\s*[\'"]?(?:__import__|eval|exec|open)/',
                '/__import__\s*\(\s*[\'"](?:os|subprocess|pty|socket|commands|builtins)[\'"]\s*\)/',
                '/_self\.env\.registerUndefinedFilterCallback/',
                '/\|\s*(?:filter|map|reduce|sort)\s*\(\s*[\'"](?:system|passthru|exec|shell_exec|popen|proc_open)[\'"]/',
                '/\{(?:php\}|system\s*\()/',
                '/\$class\.inspect\s*\(|\#set\s*\(\s*\$\w+\s*=\s*\$\w+\.getClass\s*\(\s*\)/',
                '/<%\s*import\s+(?:os|subprocess)\b/',
                '/<%=?\s*(?:system|exec|spawn|IO\.popen|Kernel\.(?:system|exec|spawn))\s*[\(\'"`]|<%=?\s*(?:`|%x)/',
                '/\brequire\s*\(\s*[\'"](?:node:)?child_process[\'"]\s*\)/',
                '/\bprocess\s*\.\s*mainModule\b|\bglobal\s*\.\s*process\s*\.\s*(?:binding|mainModule)/',
                '/\bconstructor\s*\.\s*constructor\s*\(\s*[\'"]|\bFunction\s*\(\s*[\'"]return\s+process\b/',
            ],
            'rce_webshell' => [
                '/\bRuntime\.getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(\s*request\.getParameter/i',
                '/<%@\s*page\b[^>]*\bimport\s*=\s*["\'][^"\']*java\.(?:io|lang\.Process)/i',
                '/\bProcess\.Start\s*\(\s*(?:Request|new\s+ProcessStartInfo)/i',
                '/<%\s*eval\s*\(?\s*request\b|\beval\s*\(\s*Request(?:\.Item)?\s*\[/i',
                '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(/i',
                '/\bcreate_function\s*\(|\bpreg_replace\s*\(\s*[\'"]\/[^\'"]*\/[a-z]*e[a-z]*[\'"]\s*,/i',
                '/\bbase64_decode\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i',
                '/\b(?:assert|eval)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
            ],
            'rce_script_upload' => [
                '/\bfilename\s*=\s*"?[^"\r\n;]*\.(?:php[3-8]?|phtml|phar|pht|phps|jspx?|jsw|jsv|jspf|aspx?|ashx|asmx|asa|cer|cshtml|cgi|shtml|htaccess)"?\s*(?:;|\r?\n|$)/i',
            ],
            'rce_command_injection' => [
                '/(?:;|\|\|?|&&|\n)(?:id|\s*(?:whoami|uname\s+-[a-z]+|ifconfig|ipconfig(?:\s+\/all)?|hostname|sleep\s+[0-9]{1,3}|ping\s+-[cn]\s*[0-9]{1,3}\s+[\w.\-]+|nslookup\s+[\w.\-]+|net\s+user|cat\s+\/proc\/self\/environ))\s*(?:[;&|\#]\s*)*$/i',
                '/[\w\'"\)\]]`(?:id|whoami|uname\s+-a|sleep\s+[0-9]{1,3}|hostname)`/i',
                '/\$\(\s*(?:sleep\s+[0-9]{1,3}|ping\s+-[cn]|nslookup\s|hostname|ifconfig)[^)]*\)/i',
            ],
            'rce_shell_payload' => [
                '~\/dev\/(?:tcp|udp)\/[A-Za-z0-9.\-]+\/\d+~i',
                '/\b(?:ba|z|da)?sh\s+-i\s*(?:[<>]|2\s*>)/i',
                '~\bnc(?:at)?\s+(?:-[a-z]+\s+)*-e\s+/bin/~i',
                '~\bmkfifo\s+/tmp/~i',
                '/\bpython[23]?\s+-c\s+[\'"]\s*import\s+(?:socket|pty|os|subprocess)/i',
                '/\b(?:curl|wget)\s+[^\s|;&]+\s*(?:-\w+\s+[^\s|;&]+\s*)*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i',
                '~\b(?:wget|curl)\s+[^\s;|&]+\s+(?:-\w+\s+)*-[oO]\s+/tmp/~i',
                '/\$\(\s*(?:curl|wget|nc|ncat|bash|sh|python[23]?|perl|whoami|id|uname)(?:\s[^)]*)?\)/i',
                '~[;&|\n`]\s*(?:/bin/)?(?:ba|z|da)?sh\s+-c\s~i',
                '~[;&|\n`]\s*(?:cat|head|tail|more|less|nl|tac)\s+/etc/(?:passwd|shadow|sudoers)\b~i',
                '~\$\{IFS\}|\bchmod\s+\+?[0-7]*x?\s+/tmp/\w~i',
                '/[;&|]\s*(?:type|more)\s+[a-z]:\\\\windows\\\\win\.ini/i',
                '/\bpowershell(?:\.exe)?\s+(?:-\w+\s+)*-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+\/=]{16}/i',
                '~\bcmd(?:\.exe)?\s+/c\s+(?:powershell|certutil|bitsadmin|mshta)\b~i',
                '/\bcertutil(?:\.exe)?\s+(?:-f\s+)?-urlcache\b|\bbitsadmin(?:\.exe)?\s+\/transfer\b/i',
                '/\bmshta(?:\.exe)?\s+(?:https?|vbscript|javascript):|\bregsvr32(?:\.exe)?\s+\/s\s+(?:\/n\s+)?(?:\/u\s+)?\/i:/i',
                '/\bIEX\s*\(|\bInvoke-Expression\b|\.DownloadString\s*\(|\bNew-Object\s+(?:System\.)?Net\.WebClient\b/i',
            ],
            'rce_php' => [
                '/<\?php/i',
                '/\b(?:system|passthru|shell_exec|proc_open|popen|pcntl_exec|assert|eval)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)/i',
                '~\b(?:php://(?:input|filter/[^\s]*resource=)|expect://|phar://)~i',
                '~\bdata://text/plain;base64,~i',
            ],
        ];
        return $patterns;
    }
}
