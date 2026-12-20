<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Tokenizer-based SQL breakout classifier ported from aiwaf_core::sql.
 */
final class SqlTokenizer
{
    private const KIND_NUMBER = 'number';
    private const KIND_STR = 'str';
    private const KIND_WORD = 'word';
    private const KIND_KEYWORD = 'keyword';
    private const KIND_FUNCTION = 'function';
    private const KIND_OPERATOR = 'operator';
    private const KIND_OPEN = 'open';
    private const KIND_CLOSE = 'close';
    private const KIND_COMMA = 'comma';
    private const KIND_SEMICOLON = 'semicolon';
    private const KIND_COMMENT = 'comment';
    private const KIND_UNKNOWN = 'unknown';
    private const KIND_UNTERMINATED = 'unterminated';

    private const KEYWORDS = [
        'all', 'alter', 'and', 'as', 'asc', 'between', 'by', 'case', 'collate', 'create', 'declare', 'delay',
        'delete', 'desc', 'distinct', 'div', 'drop', 'else', 'end', 'exec', 'execute', 'exists', 'false',
        'from', 'group', 'having', 'in', 'insert', 'into', 'is', 'join', 'like', 'limit', 'not', 'null',
        'offset', 'on', 'or', 'order', 'outfile', 'procedure', 'regexp', 'rlike', 'select', 'set', 'shutdown',
        'sounds', 'table', 'then', 'true', 'truncate', 'union', 'update', 'values', 'waitfor', 'when',
        'where', 'xor',
    ];

    private const CONNECTORS = [
        'and', 'between', 'collate', 'div', 'group', 'having', 'in', 'into', 'is', 'like', 'limit', 'or',
        'order', 'procedure', 'regexp', 'rlike', 'sounds', 'union', 'where', 'xor',
    ];

    private const BARE_STATEMENTS = ['declare', 'exec', 'execute', 'waitfor'];
    private const OPERATOR_CONNECTORS = ['=', '<>', '!=', '<=>', '||', '&&', '+'];
    private const COMPARISONS = ['=', '<>', '!=', '<', '>', '<=', '>=', '<=>'];
    private const STATEMENTS = [
        'alter', 'create', 'declare', 'delete', 'drop', 'exec', 'execute', 'insert', 'select', 'set',
        'shutdown', 'truncate', 'update', 'waitfor',
    ];
    private const STRONG_KEYWORDS = [
        'between', 'exists', 'group', 'having', 'in', 'into', 'is', 'like', 'limit', 'order', 'procedure',
        'regexp', 'rlike', 'select',
    ];
    private const VALUE_KEYWORDS = ['false', 'null', 'true'];
    private const END_KEYWORDS = ['asc', 'desc', 'end', 'false', 'null', 'true'];
    private const MULTI_OPERATORS = ['<=>', '<>', '!=', '<=', '>=', '||', '&&', '::', ':='];
    private const SINGLE_OPERATORS = '=<>+-*/%&|^~!';

    public static function clean(string $value): string
    {
        $text = RegexGuard::replace('/\/\*!\d{0,6}(.*?)\*\//s', ' $1 ', $value);
        $text = RegexGuard::replace('/\/\*.*?\*\//s', ' ', $text);
        $text = str_replace(
            [
                "\0", "\t", "\n", "\r", "\x0b", "\x0c",
                "\xc2\xa0", "\xe1\x9a\x80", "\xe2\x80\x80", "\xe2\x80\x81", "\xe2\x80\x82", "\xe2\x80\x83",
                "\xe2\x80\x84", "\xe2\x80\x85", "\xe2\x80\x86", "\xe2\x80\x87", "\xe2\x80\x88", "\xe2\x80\x89",
                "\xe2\x80\x8a", "\xe2\x80\xa8", "\xe2\x80\xa9", "\xe2\x80\xaf", "\xe2\x81\x9f", "\xe3\x80\x80",
                "\xef\xbb\xbf",
            ],
            ' ',
            $text
        );
        return str_replace(["\xe2\x80\x98", "\xe2\x80\x99", "\xca\xbc", "\xef\xbc\x87"], "'", $text);
    }

    public static function classify(string $value): ?string
    {
        if (self::plainWord($value)) {
            return self::sqlOnlyName($value) ? 'sql_function' : null;
        }
        $cleaned = self::clean($value);
        $chars = self::chars($cleaned);
        $tokens = self::lex($chars);

        if ($tokens !== [] && ($tokens[0]['kind'] === self::KIND_CLOSE || $tokens[0]['kind'] === self::KIND_SEMICOLON)
            && self::breaksOut($tokens, true, true)) {
            return 'sql_breakout_numeric';
        }

        $start = (count($tokens) > 1 && $tokens[0]['kind'] === self::KIND_OPERATOR
            && ($tokens[0]['text'] === '-' || $tokens[0]['text'] === '+')) ? 1 : 0;

        if (isset($tokens[$start]) && $tokens[$start]['kind'] === self::KIND_NUMBER) {
            while (isset($tokens[$start + 1], $tokens[$start + 2])
                && $tokens[$start + 1]['kind'] === self::KIND_OPERATOR
                && strpos('+-*/%', $tokens[$start + 1]['text']) !== false
                && $tokens[$start + 2]['kind'] === self::KIND_NUMBER) {
                $start += 2;
            }
            if (self::breaksOut(array_slice($tokens, $start + 1), true, true)) {
                return 'sql_breakout_numeric';
            }
            $after = array_slice($tokens, $start + 1);
            if (isset($after[0], $after[1], $after[2])
                && $after[0]['kind'] === self::KIND_OPERATOR && strpos('+-*/%', $after[0]['text']) !== false
                && $after[1]['kind'] === self::KIND_OPEN
                && self::isKeyword($after[2], ['select'])
                && self::valid(array_slice($after, 1))) {
                return 'sql_breakout_numeric';
            }
        }

        if (self::startsWithConnector($tokens) || self::statementValue($tokens) || self::statementShape($cleaned)) {
            return 'sql_breakout_numeric';
        }

        if (isset($tokens[0]) && $tokens[0]['kind'] === self::KIND_WORD && self::wordBreaksOut(array_slice($tokens, 1))) {
            return 'sql_breakout_numeric';
        }

        if (isset($tokens[0], $tokens[1], $tokens[2], $tokens[3])
            && $tokens[0]['kind'] === self::KIND_WORD
            && $tokens[1]['kind'] === self::KIND_OPERATOR && in_array($tokens[1]['text'], ['+', '-', '||'], true)
            && $tokens[2]['kind'] === self::KIND_OPEN
            && self::isKeyword($tokens[3], ['select'])
            && self::valid(array_slice($tokens, 2))) {
            foreach (array_slice($tokens, 3) as $t) {
                if (self::isKeyword($t, ['from', 'where'])
                    || ($t['kind'] === self::KIND_OPERATOR && in_array($t['text'], self::COMPARISONS, true))) {
                    return 'sql_breakout_numeric';
                }
            }
        }

        foreach (["'" => 'sql_breakout_single_quote', '"' => 'sql_breakout_double_quote'] as $quote => $rule) {
            if (!in_array($quote, $chars, true)) {
                continue;
            }
            $quoteCount = 0;
            $firstNonWs = null;
            foreach ($chars as $idx => $ch) {
                if ($ch === $quote) {
                    $quoteCount++;
                }
                if ($firstNonWs === null && trim($ch) !== '') {
                    $firstNonWs = $idx;
                }
            }
            $odd = ($quoteCount % 2) === 1;
            if ($odd && $firstNonWs !== null && $chars[$firstNonWs] === $quote) {
                $whole = $chars;
                $whole[] = $quote;
                $wholeTokens = self::lex($whole);
                if (isset($wholeTokens[0]) && $wholeTokens[0]['kind'] === self::KIND_STR
                    && self::breaksOut(array_slice($wholeTokens, 1), false, true)) {
                    return $rule;
                }
                $afterStr = ltrim(strtolower(implode('', array_slice($chars, $firstNonWs + 1))));
                foreach (['union', 'alter'] as $w) {
                    if (strpos($afterStr, $w) === 0) {
                        $restChar = substr($afterStr, strlen($w), 1);
                        if ($restChar !== '' && (ctype_space($restChar) || $restChar === '/')) {
                            return $rule;
                        }
                    }
                }
            }

            $modes = in_array('\\', $chars, true) ? [true, false] : [false];
            foreach ($modes as $backslash) {
                $end = self::closingQuote($chars, $quote, $backslash);
                if ($end === null || self::quotedWord($chars, $end, $quote)) {
                    continue;
                }
                $tail = array_slice($chars, $end + 1);
                $tail[] = $quote;
                $tailTokens = self::lex($tail);
                if (self::breaksOut($tailTokens, false, $odd)) {
                    return $rule;
                }
                $glued = isset($chars[$end + 1]) && self::isAlpha($chars[$end + 1]);
                if ($glued
                    && isset($tailTokens[0])
                    && self::isKeyword($tailTokens[0], ['or', 'and', 'xor', 'like', 'rlike', 'regexp'])
                    && self::valid(array_slice($tailTokens, 1))
                    && count($tailTokens) > 2) {
                    $hasUnterm = false;
                    foreach ($tailTokens as $tt) {
                        if ($tt['kind'] === self::KIND_UNTERMINATED) {
                            $hasUnterm = true;
                            break;
                        }
                    }
                    if (!$hasUnterm) {
                        return $rule;
                    }
                }
                if ($odd && !($end > 0 && ctype_digit($chars[$end - 1]))) {
                    $rest = self::lex(array_slice($chars, $end + 1));
                    $hasSemi = false;
                    $allSemiOrComment = true;
                    foreach ($rest as $rt) {
                        if ($rt['kind'] === self::KIND_SEMICOLON) {
                            $hasSemi = true;
                        } elseif ($rt['kind'] !== self::KIND_COMMENT) {
                            $allSemiOrComment = false;
                            break;
                        }
                    }
                    if ($hasSemi && $allSemiOrComment) {
                        return $rule;
                    }
                }
                if ($odd && self::breaksOut(self::lex(array_slice($chars, $end + 1)), true, false)) {
                    return $rule;
                }
            }
        }

        if (self::sqlOnlyName($cleaned) || self::postgresCast($cleaned) || self::sleepCall($cleaned)) {
            return 'sql_function';
        }
        if (self::commentObfuscation($value)) {
            return 'sql_comment';
        }
        return null;
    }

    public static function classifyFields(string $value): ?string
    {
        if (($rule = self::classify($value)) !== null) {
            return $rule;
        }
        if (strpos($value, '=') === false) {
            return null;
        }
        $parts = explode('&', $value);
        $count = 0;
        foreach ($parts as $part) {
            if ($count >= 512) {
                break;
            }
            $count++;
            $eq = strpos($part, '=');
            if ($eq !== false) {
                $name = substr($part, 0, $eq);
                $field = substr($part, $eq + 1);
                if (($r = self::classify($name)) !== null) {
                    return $r;
                }
                if (($r = self::classify($field)) !== null) {
                    return $r;
                }
            } else {
                if (($r = self::classify($part)) !== null) {
                    return $r;
                }
            }
        }
        return null;
    }

    private static function plainWord(string $value): bool
    {
        return $value !== '' && RegexGuard::match('/^[A-Za-z0-9_.@]+$/', $value) === 1;
    }

    private static function sqlOnlyName(string $text): bool
    {
        static $pattern = null;
        if ($pattern === null) {
            $pattern = '~(?i)'
                . '\b(?:pg_sleep|load_file|extractvalue|updatexml|dbms_pipe\.\w+|utl_inaddr\.\w+|utl_http\.\w+|sys_eval|sys_exec)\s*\('
                . '|\b(?:randomblob|generate_series)\s*\(|\bpg_sleep\b|\blo_(?:import|export|get|put|from_bytea)\s*\('
                . '|\bxp_cmdshell\b|\bselect\s+(?:sleep|benchmark|pg_sleep)\s*\('
                . '|\bbenchmark\s*\(\s*\d'
                . '|\binformation_schema\b|\bpg_catalog\b|\bmysql\.user\b|\bsysobjects\b|\b(?:from|join)\s+sys\.(?:objects|tables|columns)\b'
                . '|\bwaitfor\s+delay\s*\''
                . '|\binto\s+(?:out|dump)file\b'
                . '|@@version\b'
                . '|\b(?:group_concat|concat_ws|name_const|make_set|unhex|uncompress)\s*\('
                . '|\bn?(?:char|chr)\(\s*\d'
                . '|\b(?:database|db_name|current_user|session_user|system_user|schema_name)\(\s*(?:\)|$)'
                . '|\bselect(?:\s+\(?|\s*\()\s*(?:char|chr|cast|concat|convert|count|version|user|database|substring|ascii|if)\s*\('
                . '|\b(?:if|iif|elt)\(\s*\(*\s*\d+\s*=(?:[^=]|$)|\bcase\s+when\s+\(?\s*\d+\s*=\s*\d+\s*\)?\s+then\b|\bselect\s*\(\s*case\b|\bdrop\s+function\s+\w|\bin\s+boolean\s+mode\s*\)'
                . '|\d\.e\(|\d\.e\.[a-z_]{2,}'
                . '|@[\w.]*\s*:?=\s*\(\s*select\b'
                . '|\b(?:tempdb|msdb|sysdatabases|syscolumns|pg_shadow|pg_user|mysql\.db)\b|\bmaster\.(?:\.|dbo\b)|\bexec\s+master\.|\bmsysaccessobjects\b'
                . '|\b(?:xp_dirtree|xp_regread|xp_fileexist|xp_servicecontrol|xp_availablemedia|sp_password|sp_executesql|sp_oacreate|sp_makewebtask)\b'
                . '|\b(?:utl_http|utl_inaddr|dbms_pipe|dbms_lock|dbms_xmlgen|user_lock)\b'
                . '|\bdeclare\s+@\w|\bexec\s*\(\s*@|\bprocedure\s+analyse\b'
                . '|\[\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|not|nor|or|and|expr|elemMatch|size|type|all|mod|text)\]'
                . '|^\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|not|nor|or|and|expr|elemMatch|size|type|all|mod|text|function|accumulator)$'
                . '~';
        }
        return RegexGuard::match($pattern, $text) === 1;
    }

    private static function sleepCall(string $text): bool
    {
        if (RegexGuard::matchAll('/(await\s+|[.\w])?sleep\(\s*(\d+)(\s*\))?/i', $text, $matches, PREG_SET_ORDER) < 1) {
            return false;
        }
        $trimmedLen = strlen(trim($text));
        foreach ($matches as $m) {
            $prefix = $m[1] ?? '';
            $digits = $m[2] ?? '';
            $close = $m[3] ?? '';
            if ($prefix === '' && !($close !== '' && strlen($digits) > 3 && $trimmedLen === strlen($m[0]))) {
                return true;
            }
        }
        return false;
    }

    private static function postgresCast(string $text): bool
    {
        return RegexGuard::match('/::(?:int|integer|bigint|smallint|text|bool|boolean|jsonb?|varchar|numeric|regclass|bytea|float[48]?|double\s+precision)\b/', $text) === 1;
    }

    private static function commentObfuscation(string $raw): bool
    {
        static $pattern = null;
        if ($pattern === null) {
            $kw = 'select|union|from|where|and|or|drop|insert|update|delete|exec|order|group|having|into|values|table';
            $pattern = '~(?i)\b(?:' . $kw . ')/\*|\*/(?:' . $kw . ')\b|/\*!\d{5}|^\s*\d+\s+(?:or|and|xor)\s+/\*~';
        }
        return RegexGuard::match($pattern, $raw) === 1;
    }

    /**
     * @return array<int, string>
     */
    private static function chars(string $text): array
    {
        if ($text === '') {
            return [];
        }
        $split = preg_split('//u', $text, -1, PREG_SPLIT_NO_EMPTY);
        if ($split !== false) {
            return $split;
        }
        return str_split($text);
    }

    private static function isAlpha(string $c): bool
    {
        if (strlen($c) === 1 && ord($c) >= 0x80) {
            return false;
        }
        return RegexGuard::match('/^\p{L}$/u', $c) === 1;
    }

    private static function isDigit(string $c): bool
    {
        return strlen($c) === 1 && $c >= '0' && $c <= '9';
    }

    private static function isWordChar(string $c): bool
    {
        return self::isAlpha($c) || self::isDigit($c) || $c === '_' || $c === '$' || $c === '@' || $c === '.';
    }

    /**
     * @param array<int, string> $chars
     */
    private static function startsWithChars(array $chars, int $index, string $text): bool
    {
        $len = strlen($text);
        for ($i = 0; $i < $len; $i++) {
            if (!isset($chars[$index + $i]) || $chars[$index + $i] !== $text[$i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param array<int, string> $chars
     */
    private static function findChars(array $chars, int $from, string $text): ?int
    {
        $total = count($chars);
        for ($i = $from; $i < $total; $i++) {
            if (self::startsWithChars($chars, $i, $text)) {
                return $i;
            }
        }
        return null;
    }

    /**
     * @param array<int, string> $chars
     * @return array<int, array{kind:string, text:string}>
     */
    private static function lex(array $chars): array
    {
        $tokens = [];
        $length = count($chars);
        $index = 0;

        while ($index < $length) {
            $c = $chars[$index];
            if ($c === ' ') {
                $index++;
            } elseif ($c === "'" || $c === '"' || $c === '`') {
                $end = $index + 1;
                while ($end < $length) {
                    if ($chars[$end] === '\\' && $c !== '`') {
                        $end += 2;
                    } elseif ($chars[$end] === $c && $end + 1 < $length && $chars[$end + 1] === $c) {
                        $end += 2;
                    } elseif ($chars[$end] === $c) {
                        break;
                    } else {
                        $end++;
                    }
                }
                if ($end >= $length) {
                    $tokens[] = ['kind' => self::KIND_UNTERMINATED, 'text' => ''];
                    return $tokens;
                }
                $text = implode('', array_slice($chars, $index + 1, $end - $index - 1));
                $tokens[] = ['kind' => $c === '`' ? self::KIND_WORD : self::KIND_STR, 'text' => $text];
                $index = $end + 1;
            } elseif ($c === '#' || self::startsWithChars($chars, $index, '--') || self::startsWithChars($chars, $index, '/*')) {
                $block = ($c === '/');
                $end = $block ? self::findChars($chars, $index + 2, '*/') : self::findChars($chars, $index, "\n");
                $stop = $end ?? $length;
                $tokens[] = ['kind' => self::KIND_COMMENT, 'text' => implode('', array_slice($chars, $index, $stop - $index))];
                $index = $end === null ? $length : $end + ($block ? 2 : 1);
            } elseif (self::isDigit($c) || ($c === '.' && $index + 1 < $length && self::isDigit($chars[$index + 1]))) {
                $end = $index + 1;
                if ($c === '0' && $end < $length && ($chars[$end] === 'x' || $chars[$end] === 'X')) {
                    $end++;
                    while ($end < $length && ctype_xdigit($chars[$end])) {
                        $end++;
                    }
                } else {
                    while ($end < $length && (self::isDigit($chars[$end]) || $chars[$end] === '.')) {
                        $end++;
                    }
                    if ($end + 1 < $length
                        && ($chars[$end] === 'e' || $chars[$end] === 'E')
                        && (self::isDigit($chars[$end + 1]) || $chars[$end + 1] === '+' || $chars[$end + 1] === '-')) {
                        $end += 2;
                        while ($end < $length && self::isDigit($chars[$end])) {
                            $end++;
                        }
                    }
                }
                if ($end < $length && (self::isAlpha($chars[$end]) || $chars[$end] === '_')) {
                    while ($end < $length && self::isWordChar($chars[$end])) {
                        $end++;
                    }
                    $tokens[] = [
                        'kind' => self::KIND_WORD,
                        'text' => strtolower(implode('', array_slice($chars, $index, $end - $index))),
                    ];
                } else {
                    $tokens[] = [
                        'kind' => self::KIND_NUMBER,
                        'text' => implode('', array_slice($chars, $index, $end - $index)),
                    ];
                }
                $index = $end;
            } elseif (self::isAlpha($c) || $c === '_' || $c === '$' || $c === '@') {
                $end = $index + 1;
                while ($end < $length && self::isWordChar($chars[$end])) {
                    $end++;
                }
                $word = strtolower(implode('', array_slice($chars, $index, $end - $index)));
                if (in_array($word, self::KEYWORDS, true)) {
                    $kind = self::KIND_KEYWORD;
                } elseif ($end < $length && $chars[$end] === '(') {
                    $kind = self::KIND_FUNCTION;
                } else {
                    $kind = self::KIND_WORD;
                }
                $tokens[] = ['kind' => $kind, 'text' => $word];
                $index = $end;
            } elseif ($c === '(') {
                $tokens[] = ['kind' => self::KIND_OPEN, 'text' => '('];
                $index++;
            } elseif ($c === ')') {
                $tokens[] = ['kind' => self::KIND_CLOSE, 'text' => ')'];
                $index++;
            } elseif ($c === ',') {
                $tokens[] = ['kind' => self::KIND_COMMA, 'text' => ','];
                $index++;
            } elseif ($c === ';') {
                $tokens[] = ['kind' => self::KIND_SEMICOLON, 'text' => ';'];
                $index++;
            } else {
                $matchedOp = null;
                foreach (self::MULTI_OPERATORS as $op) {
                    if (self::startsWithChars($chars, $index, $op)) {
                        $matchedOp = $op;
                        break;
                    }
                }
                if ($matchedOp !== null) {
                    $tokens[] = ['kind' => self::KIND_OPERATOR, 'text' => $matchedOp];
                    $index += strlen($matchedOp);
                } elseif (strlen($c) === 1 && strpos(self::SINGLE_OPERATORS, $c) !== false) {
                    $tokens[] = ['kind' => self::KIND_OPERATOR, 'text' => $c];
                    $index++;
                } else {
                    $tokens[] = ['kind' => self::KIND_UNKNOWN, 'text' => $c];
                    $index++;
                }
            }
        }

        return $tokens;
    }

    private static function isKeyword(array $token, array $words): bool
    {
        return $token['kind'] === self::KIND_KEYWORD && in_array($token['text'], $words, true);
    }

    private static function isAtom(array $token): bool
    {
        return in_array($token['kind'], [self::KIND_NUMBER, self::KIND_STR, self::KIND_WORD], true)
            || self::isKeyword($token, self::VALUE_KEYWORDS);
    }

    private static function valid(array $tokens): bool
    {
        $last = null;
        $previousAtom = false;
        $depth = 0;
        foreach ($tokens as $token) {
            if ($token['kind'] === self::KIND_COMMENT) {
                break;
            }
            if ($token['kind'] === self::KIND_OPEN) {
                $depth++;
            } elseif ($token['kind'] === self::KIND_CLOSE) {
                $depth--;
            }
            if ($token['kind'] === self::KIND_UNKNOWN || $token['kind'] === self::KIND_UNTERMINATED) {
                return false;
            }
            if ($last !== null && $last['kind'] === self::KIND_FUNCTION && $token['kind'] !== self::KIND_OPEN) {
                return false;
            }
            $atom = self::isAtom($token);
            if ($atom && $previousAtom && $depth <= 0) {
                return false;
            }
            $previousAtom = $atom || $token['kind'] === self::KIND_CLOSE;
            $last = $token;
        }
        if ($last === null) {
            return false;
        }
        if (in_array($last['kind'], [self::KIND_OPERATOR, self::KIND_OPEN, self::KIND_COMMA, self::KIND_FUNCTION, self::KIND_SEMICOLON], true)) {
            return false;
        }
        if ($last['kind'] === self::KIND_KEYWORD && !in_array($last['text'], self::END_KEYWORDS, true)) {
            return false;
        }
        return true;
    }

    private static function wordBreaksOut(array $tokens): bool
    {
        $index = 0;
        $count = count($tokens);
        while ($index < $count && $tokens[$index]['kind'] === self::KIND_CLOSE) {
            $index++;
        }
        if (!isset($tokens[$index])) {
            return false;
        }
        $first = $tokens[$index];
        $rest = array_slice($tokens, $index + 1);
        if ($first['kind'] === self::KIND_SEMICOLON) {
            return isset($rest[0]) && self::isKeyword($rest[0], self::STATEMENTS) && self::statement($rest);
        }
        if ($first['kind'] !== self::KIND_KEYWORD || !in_array($first['text'], self::CONNECTORS, true)) {
            return false;
        }
        if (self::hasUnionSelect(array_slice($tokens, $index))) {
            return true;
        }
        if ($first['text'] === 'union' || !self::valid($rest)) {
            return false;
        }
        foreach ($rest as $t) {
            if ($t['kind'] === self::KIND_FUNCTION || $t['kind'] === self::KIND_SEMICOLON
                || ($t['kind'] === self::KIND_OPERATOR && in_array($t['text'], self::COMPARISONS, true))
                || self::isKeyword($t, ['select'])) {
                return true;
            }
        }
        return false;
    }

    private static function endsWithHidingComment(array $tokens): bool
    {
        foreach ($tokens as $t) {
            if ($t['kind'] === self::KIND_COMMENT) {
                return self::commentEndsValue($t['text']);
            }
        }
        return false;
    }

    private static function startsWithConnector(array $tokens): bool
    {
        if (count($tokens) < 3 || !self::isKeyword($tokens[0], ['or', 'and', 'xor', 'having'])) {
            return false;
        }
        $rest = array_slice($tokens, 1);
        if (!in_array($rest[0]['kind'], [self::KIND_NUMBER, self::KIND_STR, self::KIND_WORD, self::KIND_OPEN, self::KIND_FUNCTION], true)) {
            return false;
        }
        $compares = false;
        foreach ($rest as $t) {
            if ($t['kind'] === self::KIND_UNKNOWN) {
                return false;
            }
            if (($t['kind'] === self::KIND_OPERATOR && in_array($t['text'], self::COMPARISONS, true))
                || $t['kind'] === self::KIND_FUNCTION
                || self::isKeyword($t, ['select'])) {
                $compares = true;
            }
        }
        return $compares;
    }

    private static function statementStart(array $tokens): bool
    {
        if (!isset($tokens[0], $tokens[1])) {
            return false;
        }
        $a = $tokens[0];
        $b = $tokens[1];
        return (self::isKeyword($a, ['insert']) && self::isKeyword($b, ['into']))
            || (self::isKeyword($a, ['delete']) && self::isKeyword($b, ['from']))
            || (self::isKeyword($a, ['drop', 'alter', 'truncate', 'create']) && self::isKeyword($b, ['table']))
            || (self::isKeyword($a, ['update']) && $b['kind'] === self::KIND_WORD && isset($tokens[2]) && self::isKeyword($tokens[2], ['set']));
    }

    private static function statementShape(string $text): bool
    {
        static $pattern = null;
        if ($pattern === null) {
            $pattern = '~(?i)^\s*(?:not\s+)?in\s*\(\s*select\b.*\bfrom\b'
                . '|^\s*union\s+(?:all\s+|distinct\s+)?select\s+\S.*\bfrom\b'
                . '|^\s*(?:except|intersect)\s+(?:select[\s.(]+(?:\d|\*|null\b)|values\s*\()'
                . '|^\s*alter\s+table\s+\S+\s+(?:add|change|drop|modify|rename)\b'
                . '|^\s*create\s+table\s+\S+\s*\(~';
        }
        return RegexGuard::match($pattern, $text) === 1;
    }

    private static function statementValue(array $tokens): bool
    {
        if ($tokens === []) {
            return false;
        }
        $first = $tokens[0];
        if ($first['kind'] === self::KIND_SEMICOLON) {
            return self::statementStart(array_slice($tokens, 1));
        }
        if (self::isKeyword($first, ['select'])) {
            $from = null;
            $hasExtra = false;
            foreach ($tokens as $i => $t) {
                if ($from === null && self::isKeyword($t, ['from'])) {
                    $from = $i;
                }
                if ($t['kind'] === self::KIND_UNKNOWN || $t['kind'] === self::KIND_UNTERMINATED) {
                    return false;
                }
                if (in_array($t['kind'], [self::KIND_OPEN, self::KIND_FUNCTION, self::KIND_COMMENT], true)
                    || ($t['kind'] === self::KIND_OPERATOR && ($t['text'] === '*' || in_array($t['text'], self::COMPARISONS, true)))
                    || self::isKeyword($t, ['union'])) {
                    $hasExtra = true;
                }
            }
            return $from !== null && $from > 1 && $hasExtra;
        }
        if (self::statementStart($tokens) || self::isKeyword($first, ['exec', 'execute'])) {
            $semi = null;
            foreach ($tokens as $i => $t) {
                if ($t['kind'] === self::KIND_SEMICOLON) {
                    $semi = $i;
                    break;
                }
            }
            if ($semi === null || $semi <= 1 || !self::valid(array_slice($tokens, 0, $semi))) {
                return false;
            }
            foreach (array_slice($tokens, $semi + 1) as $t) {
                if ($t['kind'] !== self::KIND_COMMENT) {
                    return false;
                }
            }
            return true;
        }
        if (self::isKeyword($first, ['drop', 'truncate']) && count($tokens) === 4) {
            return $tokens[1]['kind'] === self::KIND_WORD
                && $tokens[2]['kind'] === self::KIND_SEMICOLON
                && $tokens[3]['kind'] === self::KIND_COMMENT
                && self::commentEndsValue($tokens[3]['text']);
        }
        return false;
    }

    private static function commentEndsValue(string $text): bool
    {
        $last = substr($text, -1);
        if ($last === "'" || $last === '"') {
            $text = substr($text, 0, -1);
        }
        if (strpos($text, '--') === 0) {
            $after = substr($text, 2);
            if ($after === '') {
                return true;
            }
            $ch = $after[0];
            return ctype_space($ch) || $ch === '-' || $ch === '+';
        }
        if (strpos($text, '#') === 0) {
            return trim(substr($text, 1)) === '';
        }
        return true;
    }

    private static function strong(array $tokens): bool
    {
        foreach ($tokens as $t) {
            if (in_array($t['kind'], [self::KIND_FUNCTION, self::KIND_COMMENT, self::KIND_SEMICOLON], true)
                || ($t['kind'] === self::KIND_OPERATOR && in_array($t['text'], self::COMPARISONS, true))
                || self::isKeyword($t, self::STRONG_KEYWORDS)) {
                return true;
            }
        }
        return false;
    }

    private static function hasUnionSelect(array $tokens): bool
    {
        $count = count($tokens);
        for ($i = 0; $i < $count; $i++) {
            if (!self::isKeyword($tokens[$i], ['union'])) {
                continue;
            }
            $j = $i + 1;
            while ($j < $count && ($tokens[$j]['kind'] === self::KIND_OPEN || $tokens[$j]['text'] === 'all' || $tokens[$j]['text'] === 'distinct')) {
                $j++;
            }
            if (isset($tokens[$j], $tokens[$j + 1]) && self::isKeyword($tokens[$j], ['select']) && $tokens[$j + 1]['kind'] !== self::KIND_COMMENT) {
                return true;
            }
        }
        return false;
    }

    private static function statement(array $tokens): bool
    {
        if ($tokens === []) {
            return false;
        }
        $first = $tokens[0];
        if (self::isKeyword($first, ['set'])) {
            $hasAssign = false;
            foreach ($tokens as $t) {
                if ($t['kind'] === self::KIND_OPERATOR && ($t['text'] === '=' || $t['text'] === ':=')) {
                    $hasAssign = true;
                    break;
                }
            }
            return $hasAssign && self::valid($tokens);
        }
        if (self::isKeyword($first, ['exec', 'execute'])) {
            $nameOk = isset($tokens[1]) && in_array($tokens[1]['kind'], [self::KIND_WORD, self::KIND_FUNCTION], true);
            $thenOk = !isset($tokens[2]) || $tokens[2]['kind'] !== self::KIND_KEYWORD;
            return $nameOk && $thenOk && self::valid($tokens);
        }
        return self::valid($tokens);
    }

    private static function breaksOut(array $tokens, bool $numeric, bool $commentOk): bool
    {
        $index = 0;
        $count = count($tokens);
        while ($index < $count && $tokens[$index]['kind'] === self::KIND_CLOSE) {
            $index++;
        }
        if (!isset($tokens[$index])) {
            return false;
        }
        $first = $tokens[$index];
        $rest = array_slice($tokens, $index + 1);

        if ($first['kind'] === self::KIND_COMMENT) {
            return !$numeric && $commentOk && self::commentEndsValue($first['text']);
        }
        if ($first['kind'] === self::KIND_SEMICOLON) {
            return isset($rest[0]) && self::isKeyword($rest[0], self::STATEMENTS) && self::statement($rest);
        }
        if ($first['kind'] === self::KIND_KEYWORD && in_array($first['text'], self::BARE_STATEMENTS, true)) {
            return self::statement(array_slice($tokens, $index));
        }
        if ($first['kind'] === self::KIND_KEYWORD && $first['text'] === 'as') {
            return isset($rest[0], $rest[1])
                && self::isKeyword($rest[1], ['from'])
                && ($rest[0]['kind'] === self::KIND_STR || ($rest[0]['kind'] === self::KIND_WORD && (!$numeric || $index > 0)));
        }
        if ($first['kind'] === self::KIND_KEYWORD && $first['text'] === 'not'
            && isset($rest[0]) && self::isKeyword($rest[0], self::CONNECTORS)) {
            return self::breaksOut($rest, $numeric, $commentOk);
        }
        if ($first['kind'] === self::KIND_KEYWORD && in_array($first['text'], self::CONNECTORS, true)) {
            // Fall through to connector evaluation.
        } elseif ($first['kind'] === self::KIND_OPERATOR && !$numeric && in_array($first['text'], self::OPERATOR_CONNECTORS, true)) {
            // Fall through to connector evaluation.
        } elseif ($first['kind'] === self::KIND_OPERATOR
            && !$numeric && $commentOk
            && $first['text'] !== '~' && $first['text'] !== '!'
            && isset($rest[0]) && in_array($rest[0]['kind'], [self::KIND_WORD, self::KIND_NUMBER, self::KIND_STR, self::KIND_FUNCTION, self::KIND_OPEN], true)
            && self::endsWithHidingComment($rest)
            && self::valid($rest)) {
            return true;
        } else {
            return false;
        }

        if (self::hasUnionSelect($rest)) {
            return true;
        }
        if ($first['text'] === 'union') {
            $next = null;
            foreach ($rest as $t) {
                if ($t['kind'] !== self::KIND_OPEN && $t['text'] !== 'all' && $t['text'] !== 'distinct') {
                    $next = $t;
                    break;
                }
            }
            if ($next === null || !self::isKeyword($next, ['select'])) {
                return false;
            }
            $nonComment = 0;
            foreach ($rest as $t) {
                if ($t['kind'] !== self::KIND_COMMENT) {
                    $nonComment++;
                }
            }
            return $nonComment >= 2;
        }
        if (($first['text'] === 'order' || $first['text'] === 'group')
            && !(isset($rest[0]) && self::isKeyword($rest[0], ['by']))) {
            return false;
        }
        if ($first['text'] === 'order' && isset($rest[1]) && $rest[1]['kind'] === self::KIND_NUMBER && self::valid($rest)) {
            return true;
        }
        return self::valid($rest) && self::strong($numeric ? $rest : array_slice($tokens, $index));
    }

    /**
     * @param array<int, string> $chars
     */
    private static function closingQuote(array $chars, string $quote, bool $backslash): ?int
    {
        $index = 0;
        $count = count($chars);
        while ($index < $count) {
            $c = $chars[$index];
            if ($backslash && $c === '\\') {
                $index += 2;
            } elseif ($c === $quote && $index + 1 < $count && $chars[$index + 1] === $quote) {
                $index += 2;
            } elseif ($c === $quote) {
                return $index;
            } else {
                $index++;
            }
        }
        return null;
    }

    /**
     * @param array<int, string> $chars
     */
    private static function quotedWord(array $chars, int $end, string $quote): bool
    {
        if ($end > 0 && strpos(' +([{,:=`', $chars[$end - 1]) === false) {
            return false;
        }
        $stop = $end + 1;
        $count = count($chars);
        while ($stop < $count && self::isAlpha($chars[$stop])) {
            $stop++;
        }
        if ($stop >= $count || $chars[$stop] !== $quote) {
            return false;
        }
        $next = $chars[$stop + 1] ?? null;
        $followedByText = $next === null || trim($next) === '' || strpos('),.;:!?]}+`', $next) !== false;
        if (!$followedByText) {
            return false;
        }
        $word = strtolower(implode('', array_slice($chars, $end + 1, $stop - $end - 1)));
        return in_array($word, self::KEYWORDS, true);
    }
}
