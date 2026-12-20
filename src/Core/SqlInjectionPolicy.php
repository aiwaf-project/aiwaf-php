<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Payload traversal, header/path SQL & RCE inspection ported from aiwaf_core::payload.
 */
final class SqlInjectionPolicy
{
    private const UNCHECKED_HEADERS = [
        'ACCEPT', 'ACCEPT_ENCODING', 'AUTHORIZATION', 'PROXY_AUTHORIZATION',
        'CACHE_CONTROL', 'CONNECTION', 'CONTENT_ENCODING', 'CONTENT_LENGTH',
        'CONTENT_MD5', 'CONTENT_TYPE', 'HOST', 'KEEP_ALIVE', 'PRAGMA', 'TE',
        'TRAILER', 'TRANSFER_ENCODING', 'UPGRADE', 'UPGRADE_INSECURE_REQUESTS',
        'DNT', 'PRIORITY', 'X_CSRF_TOKEN', 'X_CSRFTOKEN', 'X_XSRF_TOKEN',
        'X_API_KEY', 'X_AMZ_SECURITY_TOKEN', 'X_AMZ_DATE', 'X_AMZ_CONTENT_SHA256',
        'X_HUB_SIGNATURE', 'X_HUB_SIGNATURE_256', 'X_REQUEST_ID',
        'X_CORRELATION_ID', 'TRACEPARENT', 'TRACESTATE', 'BAGGAGE',
    ];

    public static function canInspectEncoding(string $encoding): bool
    {
        $encoding = strtolower(trim($encoding));
        return in_array($encoding, ['', 'identity', 'gzip', 'x-gzip', 'deflate'], true);
    }

    /** @param resource $stream */
    public static function readBody($stream, string $encoding, int $maxBytes): ?string
    {
        $encoding = strtolower(trim($encoding));
        if (!self::canInspectEncoding($encoding) || !is_resource($stream)) {
            return null;
        }
        if ($encoding === 'gzip' || $encoding === 'x-gzip' || $encoding === 'deflate') {
            $window = $encoding === 'deflate' ? 15 : 31;
            if (@stream_filter_append($stream, 'zlib.inflate', STREAM_FILTER_READ, ['window' => $window]) === false) {
                return null;
            }
        }
        $body = '';
        $limit = max(1, $maxBytes) + 1;
        while (!feof($stream) && strlen($body) < $limit) {
            $chunk = @fread($stream, min(8192, $limit - strlen($body)));
            if ($chunk === false) {
                return null;
            }
            if ($chunk === '') {
                break;
            }
            $body .= $chunk;
        }
        return $body;
    }

    public static function inspect(
        array $server,
        array $query,
        array $post,
        string $path,
        int $maxBytes,
        ?string $body = null,
        array $files = []
    ): ?string {
        $detailed = self::inspectDetailed($server, $query, $post, $path, $maxBytes, $body, $files);
        if ($detailed === null) {
            return null;
        }
        $rule = $detailed['rule'];
        if (strpos($rule, 'sql_') === 0) {
            return 'sql_injection';
        }
        return $rule;
    }

    /**
     * Detailed request inspection returning ['rule' => string, 'status' => int, 'source' => 'payload'|'headers'|'path'] or null.
     *
     * @return array{rule:string, status:int, source:string}|null
     */
    public static function inspectDetailed(
        array $server,
        array $query,
        array $post,
        string $path,
        int $maxBytes,
        ?string $body = null,
        array $files = [],
        bool $editorCode = false
    ): ?array {
        if (($uploadRule = MultipartPolicy::inspectUploads($files)) !== null) {
            return [
                'rule' => $uploadRule,
                'status' => $uploadRule === 'payload_inspection_limit' ? 413 : 403,
                'source' => 'payload',
            ];
        }

        $queryBytes = isset($server['QUERY_STRING']) ? (string) $server['QUERY_STRING'] : '';
        $bodyBytes = $body ?? '';

        if ($queryBytes !== '' || $bodyBytes !== '') {
            $found = self::walkSql($queryBytes, $bodyBytes, $maxBytes, false, true, $editorCode);
            if ($found !== null) {
                return ['rule' => $found[0], 'status' => $found[1], 'source' => 'payload'];
            }
        }

        if (!isset($server['QUERY_STRING']) && $query !== []) {
            $extra = self::inspectParsedArray($query, $maxBytes);
            if ($extra !== null) {
                return ['rule' => $extra[0], 'status' => $extra[1], 'source' => 'payload'];
            }
        }
        if ($body === null && $post !== []) {
            $extra = self::inspectParsedArray($post, $maxBytes);
            if ($extra !== null) {
                return ['rule' => $extra[0], 'status' => $extra[1], 'source' => 'payload'];
            }
        }

        if (($headerFound = self::inspectHeaders($server, $maxBytes)) !== null) {
            return ['rule' => $headerFound[0], 'status' => $headerFound[1], 'source' => 'headers'];
        }

        if (($pathFound = self::inspectPath($path, $maxBytes)) !== null) {
            return ['rule' => $pathFound[0], 'status' => $pathFound[1], 'source' => 'path'];
        }

        return null;
    }

    /**
     * Port of payload::inspect_sql(query, body, budget, exhausted).
     *
     * @return array{0:string, 1:int}|null
     */
    public static function inspectSql(string $query, string $body, int $budget, bool $exhausted = false): ?array
    {
        return self::walkSql($query, $body, $budget, $exhausted, true);
    }

    /**
     * Port of payload::inspect_sql_value.
     */
    public static function inspectValue(string $value, int $budget): ?string
    {
        $found = self::walkSql('', $value, $budget, false, false);
        return $found !== null ? $found[0] : null;
    }

    /**
     * Port of payload::inspect_sql_path(path, budget).
     *
     * @return array{0:string, 1:int}|null
     */
    public static function inspectPath(string $path, int $budget): ?array
    {
        $path = preg_split('/[?#]/', $path, 2)[0];
        if (strlen($path) > $budget) {
            return ['payload_inspection_limit', 413];
        }
        $segments = explode('/', $path);
        $checked = 0;
        foreach ($segments as $segment) {
            if ($segment === '') {
                continue;
            }
            if ($checked >= 256) {
                break;
            }
            $checked++;
            if (($found = self::walkSql('', $segment, $budget, false, false)) !== null) {
                return $found;
            }
            $sep = strpos($segment, '=');
            if ($sep !== false) {
                $val = substr($segment, $sep + 1);
                if (($found = self::walkSql('', $val, $budget, false, false)) !== null) {
                    return $found;
                }
            }
        }
        $decoded = self::decodePercent(self::decodePercent($path));
        if (strpos($decoded, '/*') !== false || strpos($decoded, '*/') !== false) {
            $trimmed = ltrim($decoded, '/');
            if (($rule = SqlTokenizer::classify($trimmed)) !== null) {
                return [$rule, 403];
            }
        }
        return null;
    }

    /**
     * Port of payload::inspect_sql_headers(headers, budget).
     * Accepts either $_SERVER-style keys (HTTP_*) or list of [name, value] pairs or header map.
     *
     * @return array{0:string, 1:int}|null
     */
    public static function inspectHeaders(array $headers, int $budget): ?array
    {
        $pairs = [];
        if (isset($headers[0]) && is_array($headers[0])) {
            $pairs = $headers;
        } else {
            $hasHttpPrefix = false;
            foreach ($headers as $k => $v) {
                if (is_string($k) && strpos($k, 'HTTP_') === 0) {
                    $hasHttpPrefix = true;
                    break;
                }
            }
            foreach ($headers as $k => $v) {
                if (!is_string($k) || !is_string($v)) {
                    continue;
                }
                if ($hasHttpPrefix && strpos($k, 'HTTP_') !== 0 && $k !== 'CONTENT_TYPE' && $k !== 'CONTENT_LENGTH') {
                    continue;
                }
                $pairs[] = [$k, $v];
            }
        }

        $total = 0;
        $index = 0;
        foreach ($pairs as [$rawName, $value]) {
            $rawName = (string) $rawName;
            $value = (string) $value;
            $normName = strtolower(trim($rawName));
            if (strpos($normName, 'http_') === 0) {
                $normName = substr($normName, 5);
            }
            $normName = str_replace('_', '-', $normName);

            $total += strlen($normName) + strlen($value);
            if ($index >= 256 || $total > max(65536, $budget)) {
                return ['payload_inspection_limit', 413];
            }
            $index++;

            if (trim($value) === '') {
                continue;
            }

            $upperKey = strtoupper(str_replace('-', '_', $normName));
            $checked = !(
                in_array($upperKey, self::UNCHECKED_HEADERS, true)
                || RegexGuard::match('/^(?:SEC_|IF_|CONTENT_|ACCESS_CONTROL_)/', $upperKey) === 1
                || strpos($normName, ':') === 0
            );

            if (!$checked) {
                $decoded = self::decode($value);
                $rce = RcePolicy::classify($value) ?? RcePolicy::classify($decoded);
                if ($rce !== null) {
                    return [$rce, 403];
                }
                continue;
            }

            $found = null;
            if ($normName === 'cookie') {
                $cookieParts = explode(';', $value);
                if (count($cookieParts) > 256) {
                    return ['payload_inspection_limit', 413];
                }
                foreach ($cookieParts as $pair) {
                    $pair = trim($pair);
                    $eq = strpos($pair, '=');
                    if ($eq !== false) {
                        $ckey = trim(substr($pair, 0, $eq));
                        $cval = trim(substr($pair, $eq + 1));
                    } else {
                        $ckey = '';
                        $cval = $pair;
                    }
                    if (($rule = SqlTokenizer::classify($ckey)) !== null) {
                        $found = [$rule, 403];
                        break;
                    }
                    $found = self::inspectSql('', $cval, $budget, false);
                    if ($found !== null) {
                        break;
                    }
                }
            } elseif (in_array($normName, ['referer', 'x-original-url', 'x-rewrite-url'], true)) {
                $qPos = strpos($value, '?');
                if ($qPos !== false) {
                    $address = substr($value, 0, $qPos);
                    $queryPart = explode('#', substr($value, $qPos + 1), 2)[0];
                } else {
                    $address = $value;
                    $queryPart = '';
                }
                $schemePos = strpos($address, '://');
                if ($schemePos !== false) {
                    $rest = substr($address, $schemePos + 3);
                    $slashPos = strpos($rest, '/');
                    $urlPath = $slashPos === false ? '' : substr($rest, $slashPos);
                } else {
                    $urlPath = $address;
                }
                $found = self::inspectSql($queryPart, '', $budget, false);
                if ($found === null && $urlPath !== '') {
                    $found = self::inspectPath($urlPath, $budget);
                }
            } else {
                $found = self::walkSql('', $value, $budget, false, false);
            }

            if ($found !== null) {
                return $found;
            }
        }

        return null;
    }

    /**
     * @return array{0:string, 1:int}|null
     */
    private static function walkSql(string $query, string $body, int $budget, bool $exhausted, bool $fields, bool $editorCode = false): ?array
    {
        if ($exhausted) {
            return ['payload_inspection_limit', 413];
        }

        // Stack items: ['type' => 'bytes'|'text'|'json', 'data' => mixed, 'depth' => int]
        $stack = [
            ['type' => 'bytes', 'data' => $query, 'depth' => 0],
            ['type' => 'bytes', 'data' => $body, 'depth' => 0, 'editor' => $editorCode],
        ];
        $bytes = 0;
        $nodes = 0;

        while ($stack !== []) {
            $item = array_pop($stack);
            $depth = $item['depth'];
            $nodes++;
            if ($nodes > 4096 || $depth > 16) {
                return ['payload_inspection_limit', 413];
            }

            if ($item['type'] === 'bytes') {
                $raw = (string) $item['data'];
                $rawLen = strlen($raw);
                if ($bytes + $rawLen > $budget) {
                    return ['payload_inspection_limit', 413];
                }

                if (strncmp($raw, "\x1f\x8b", 2) === 0 || RcePolicy::zlibHeader($raw)) {
                    $limit = $budget - $bytes + 1;
                    $inflated = RcePolicy::inflate($raw, $limit);
                    if ($inflated !== null) {
                        if (strlen($inflated) >= $limit) {
                            return ['payload_inspection_limit', 413];
                        }
                        $bytes += $rawLen;
                        $stack[] = ['type' => 'bytes', 'data' => $inflated, 'depth' => $depth];
                        continue;
                    }
                }

                $parts = MultipartPolicy::parseParts($raw);
                if ($parts !== null) {
                    foreach ($parts as $part) {
                        if (($rule = MultipartPolicy::partRule($part)) !== null) {
                            return [$rule, 403];
                        }
                        if ($part['filename'] === null) {
                            $stack[] = ['type' => 'bytes', 'data' => $part['content'], 'depth' => $depth + 2];
                        }
                    }
                    continue;
                }

                if (($binRule = RcePolicy::classifyBinary($raw)) !== null) {
                    return [$binRule, 403];
                }

                if (strpos($raw, "\0") !== false
                    || strncmp($raw, "\xef\xbb\xbf", 3) === 0
                    || strncmp($raw, "\xff\xfe", 2) === 0
                    || strncmp($raw, "\xfe\xff", 2) === 0) {
                    $text = self::bodyText($raw);
                    $parsedJson = self::parseJsonPreserveOrder($text);
                    if ($parsedJson === 'recursion_limit') {
                        return ['payload_inspection_limit', 413];
                    }
                    if ($parsedJson !== null) {
                        $bytes += $rawLen;
                        $stack[] = ['type' => 'json', 'data' => $parsedJson, 'depth' => $depth + 1, 'editor' => $item['editor'] ?? false];
                        continue;
                    }
                }

                $stack[] = ['type' => 'text', 'data' => $raw, 'depth' => $depth + 1, 'editor' => $item['editor'] ?? false];
            } elseif ($item['type'] === 'text') {
                $text = (string) $item['data'];
                $bytes += strlen($text);
                if ($bytes > $budget) {
                    return ['payload_inspection_limit', 413];
                }
                if ($text === '') {
                    continue;
                }

                $decoded = self::decode(self::decode($text));

                $trimText = ltrim($text);
                $trimDecoded = ltrim($decoded);
                $startsDoc = static function (string $s): bool {
                    return $s !== '' && ($s[0] === '{' || $s[0] === '[' || $s[0] === '<');
                };
                if ($startsDoc($trimText) || $startsDoc($trimDecoded)) {
                    $docRule = RcePolicy::classifyDocument($text);
                    if ($docRule === null && $decoded !== $text) {
                        $docRule = RcePolicy::classifyDocument($decoded);
                    }
                    if ($docRule !== null) {
                        return [$docRule, 403];
                    }
                }

                $parsed = false;
                foreach ([$text, $decoded] as $candidate) {
                    $trimmed = ltrim($candidate);
                    if ($parsed || $trimmed === '' || ($trimmed[0] !== '{' && $trimmed[0] !== '[')) {
                        continue;
                    }
                    $parsedJson = self::parseJsonPreserveOrder($candidate);
                    if ($parsedJson === 'recursion_limit') {
                        return ['payload_inspection_limit', 413];
                    }
                    if ($parsedJson !== null) {
                        $stack[] = ['type' => 'json', 'data' => $parsedJson, 'depth' => $depth + 1, 'editor' => $item['editor'] ?? false];
                        $parsed = true;
                    }
                }

                if (!$parsed && $trimDecoded !== '' && $trimDecoded[0] === '<') {
                    $xmlValues = self::xmlValues($decoded);
                    if ($xmlValues !== []) {
                        $code = [];
                        if (!empty($item['content'])) {
                            RegexGuard::matchAll('~<code>([^<>]+)</code>~i', $decoded, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
                            foreach ($matches as $match) {
                                $code[$match[1][1]] = true;
                            }
                        }
                        foreach ($xmlValues as $offset => $val) {
                            $stack[] = ['type' => 'text', 'data' => $val, 'depth' => $depth + 1, 'code' => isset($code[$offset])];
                        }
                        $parsed = true;
                    }
                }

                if (!$parsed) {
                    $kept = self::decodePercent(self::decodePercent($text));
                    $useFields = $fields && $depth <= 1;

                    $rule = ($useFields ? RcePolicy::classifyFields($text) : null)
                        ?? RcePolicy::classify($decoded)
                        ?? ($kept !== $decoded ? RcePolicy::classify($kept) : null);
                    if ($rule === null && empty($item['code'])) {
                        $rule = ($useFields ? SqlTokenizer::classifyFields($decoded) : SqlTokenizer::classify($decoded))
                        ?? ($kept !== $decoded ? ($useFields ? SqlTokenizer::classifyFields($kept) : SqlTokenizer::classify($kept)) : null);
                    }

                    if ($rule !== null) {
                        return [$rule, 403];
                    }
                }
            } elseif ($item['type'] === 'json') {
                $node = $item['data'];
                if ($node['kind'] === 'array') {
                    foreach ($node['items'] as $child) {
                        $stack[] = ['type' => 'json', 'data' => $child, 'depth' => $depth + 1];
                    }
                } elseif ($node['kind'] === 'object') {
                    foreach ($node['entries'] as [$k, $v]) {
                        if ($k === '__proto__') {
                            return ['rce_prototype_pollution', 403];
                        }
                        if ($k === 'constructor' && $v['kind'] === 'object') {
                            foreach ($v['entries'] as [$innerKey, $_unused]) {
                                if ($innerKey === 'prototype') {
                                    return ['rce_prototype_pollution', 403];
                                }
                            }
                        }
                    }
                    foreach ($node['entries'] as [$k, $v]) {
                        $stack[] = ['type' => 'text', 'data' => (string) $k, 'depth' => $depth + 1];
                        $stack[] = ['type' => 'json', 'data' => $v, 'depth' => $depth + 1,
                            'content' => !empty($item['editor']) && $k === 'content'];
                    }
                } elseif ($node['kind'] === 'text') {
                    $stack[] = ['type' => 'text', 'data' => (string) $node['value'], 'depth' => $depth, 'content' => $item['content'] ?? false];
                }
            }

            if (count($stack) > 4096) {
                return ['payload_inspection_limit', 413];
            }
        }

        return null;
    }

    /**
     * @return array{0:string, 1:int}|null
     */
    private static function inspectParsedArray(array $input, int $maxBytes): ?array
    {
        $used = 0;
        return self::walkParsedArray($input, $maxBytes, $used);
    }

    /**
     * @return array{0:string, 1:int}|null
     */
    private static function walkParsedArray(array $input, int $maxBytes, int &$used, int $depth = 0): ?array
    {
        if ($depth > 16) {
            return ['payload_inspection_limit', 413];
        }
        foreach ($input as $key => $value) {
            $keyStr = (string) $key;
            if ($keyStr === '__proto__' || RcePolicy::pollutingKey($keyStr)) {
                return ['rce_prototype_pollution', 403];
            }
            if ($keyStr === 'constructor' && is_array($value) && array_key_exists('prototype', $value)) {
                return ['rce_prototype_pollution', 403];
            }
            $used += strlen($keyStr);
            if ($used > $maxBytes) {
                return ['payload_inspection_limit', 413];
            }
            $foundKey = self::walkSql('', $keyStr, $maxBytes, false, false);
            if ($foundKey !== null) {
                return $foundKey;
            }
            if (is_array($value)) {
                $foundNested = self::walkParsedArray($value, $maxBytes, $used, $depth + 1);
                if ($foundNested !== null) {
                    return $foundNested;
                }
            } elseif (is_scalar($value)) {
                $valStr = (string) $value;
                $used += strlen($valStr);
                if ($used > $maxBytes) {
                    return ['payload_inspection_limit', 413];
                }
                $foundVal = self::walkSql('', $valStr, $maxBytes, false, false);
                if ($foundVal !== null) {
                    return $foundVal;
                }
            }
        }
        return null;
    }

    private static function decode(string $raw): string
    {
        return RcePolicy::decodeBytes($raw, true);
    }

    private static function decodePercent(string $raw): string
    {
        return RcePolicy::decodeBytes($raw, false);
    }

    private static function bodyText(string $bytes): string
    {
        $len = strlen($bytes);
        if (strncmp($bytes, "\xff\xfe\x00\x00", 4) === 0
            || strncmp($bytes, "\x00\x00\xfe\xff", 4) === 0
            || ($len >= 4 && (($bytes[0] === "\x00" && $bytes[1] === "\x00")
                || ($bytes[1] === "\x00" && $bytes[2] === "\x00" && $bytes[3] === "\x00")))) {
            $little = strncmp($bytes, "\xff\xfe", 2) === 0 || $bytes[0] !== "\x00";
            if (strncmp($bytes, "\xff\xfe\x00\x00", 4) === 0 || strncmp($bytes, "\x00\x00\xfe\xff", 4) === 0) {
                $bytes = substr($bytes, 4);
            }
            $decoded = @mb_convert_encoding($bytes, 'UTF-8', $little ? 'UTF-32LE' : 'UTF-32BE');
            return is_string($decoded) ? $decoded : $bytes;
        }
        if (strncmp($bytes, "\xff\xfe", 2) === 0 || strncmp($bytes, "\xfe\xff", 2) === 0) {
            $little = $bytes[0] === "\xff";
            $decoded = @mb_convert_encoding(substr($bytes, 2), 'UTF-8', $little ? 'UTF-16LE' : 'UTF-16BE');
            return is_string($decoded) ? $decoded : $bytes;
        }
        if ($len >= 2 && ($bytes[0] === "\x00" || $bytes[1] === "\x00")) {
            $little = $bytes[0] !== "\x00";
            $decoded = @mb_convert_encoding($bytes, 'UTF-8', $little ? 'UTF-16LE' : 'UTF-16BE');
            return is_string($decoded) ? $decoded : $bytes;
        }
        if (strncmp($bytes, "\xef\xbb\xbf", 3) === 0) {
            return substr($bytes, 3);
        }
        return $bytes;
    }

    /**
     * @return array<string, mixed>|string|null
     */
    private static function parseJsonPreserveOrder(string $text)
    {
        $normalized = self::normalizeJsonTokens($text);
        $decoded = json_decode($normalized, false, 128);
        if (json_last_error() === JSON_ERROR_DEPTH) {
            return 'recursion_limit';
        }
        if (json_last_error() !== JSON_ERROR_NONE) {
            return null;
        }
        return self::convertJsonNode($decoded);
    }

    private static function convertJsonNode($value): array
    {
        if ($value instanceof \stdClass) {
            $entries = [];
            foreach ((array) $value as $k => $v) {
                $entries[] = [(string) $k, self::convertJsonNode($v)];
            }
            return ['kind' => 'object', 'entries' => $entries];
        }
        if (is_array($value)) {
            $items = [];
            foreach ($value as $v) {
                $items[] = self::convertJsonNode($v);
            }
            return ['kind' => 'array', 'items' => $items];
        }
        if (is_string($value)) {
            return ['kind' => 'text', 'value' => $value];
        }
        return ['kind' => 'scalar'];
    }

    private static function normalizeJsonTokens(string $text): string
    {
        $len = strlen($text);
        $out = '';
        $quoted = false;
        $i = 0;
        while ($i < $len) {
            $ch = $text[$i];
            if ($ch === '"') {
                $quoted = !$quoted;
                $out .= $ch;
                $i++;
                continue;
            }
            if ($quoted && $ch === '\\') {
                $out .= $ch;
                $i++;
                if ($i < $len) {
                    $out .= $text[$i];
                    $i++;
                }
                continue;
            }
            if (!$quoted) {
                $prevBoundary = $i === 0 || strpos(" \t\r\n[:," , $text[$i - 1]) !== false;
                if ($prevBoundary) {
                    foreach (['-Infinity', 'Infinity', 'NaN'] as $tok) {
                        $tlen = strlen($tok);
                        if (substr($text, $i, $tlen) === $tok) {
                            $after = $i + $tlen;
                            if ($after === $len || strpos(" \t\r\n,]}", $text[$after]) !== false) {
                                $out .= 'null';
                                $i = $after;
                                continue 2;
                            }
                        }
                    }
                }
            }
            $out .= $ch;
            $i++;
        }
        return $out;
    }

    /**
     * @return array<int, string>
     */
    private static function xmlValues(string $text): array
    {
        if (RegexGuard::matchAll('/=\s*"([^"]*)"|=\s*\'([^\']*)\'|>([^<]+)</', $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) < 1) {
            return [];
        }
        $values = [];
        foreach ($matches as $m) {
            $offset = $m[0][1] + 1;
            $m = array_column($m, 0);
            $val = '';
            if (isset($m[1]) && $m[1] !== '') {
                $val = $m[1];
            } elseif (isset($m[2]) && $m[2] !== '') {
                $val = $m[2];
            } elseif (isset($m[3])) {
                $val = $m[3];
            }
            $val = trim($val);
            if ($val !== '') {
                $values[$offset] = $val;
                if (count($values) >= 512) {
                    break;
                }
            }
        }
        return $values;
    }

    private static function flatten(array $input, array &$values): void
    {
        foreach ($input as $key => $value) {
            $values[] = (string) $key;
            if (is_array($value)) {
                self::flatten($value, $values);
            } elseif (is_scalar($value)) {
                $values[] = (string) $value;
            }
        }
    }
}
