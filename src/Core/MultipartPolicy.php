<?php

declare(strict_types=1);

namespace AIWAF\Core;

final class MultipartPolicy
{
    public static function inspectUploads(array $files): ?string
    {
        foreach ($files as $field => $file) {
            if (is_string($field) && RcePolicy::pollutingKey($field)) {
                return 'rce_prototype_pollution';
            }
            if (!is_array($file) || !isset($file['name'], $file['tmp_name'])) {
                continue;
            }
            $rule = self::inspectUploadEntry($file['name'], $file['tmp_name'], $file['error'] ?? 0);
            if ($rule !== null) {
                return $rule;
            }
        }
        return null;
    }

    private static function inspectUploadEntry($name, $temp, $error): ?string
    {
        if (is_array($name) && is_array($temp)) {
            foreach ($name as $key => $item) {
                if (!array_key_exists($key, $temp)) {
                    continue;
                }
                $rule = self::inspectUploadEntry($item, $temp[$key], is_array($error) ? ($error[$key] ?? 0) : $error);
                if ($rule !== null) {
                    return $rule;
                }
            }
            return null;
        }
        if (!is_string($name) || !is_string($temp) || (int) $error !== UPLOAD_ERR_OK) {
            return null;
        }
        $rule = RcePolicy::classify('filename="' . basename($name) . '"');
        if ($rule !== null) {
            return $rule;
        }
        if ($temp === '' || !is_file($temp)) {
            return 'payload_inspection_limit';
        }
        $stream = @fopen($temp, 'rb');
        if ($stream === false) {
            return 'payload_inspection_limit';
        }
        try {
            $prefix = fread($stream, 16384);
        } finally {
            fclose($stream);
        }
        if ($prefix === false) {
            return 'payload_inspection_limit';
        }
        return RcePolicy::classifyUpload($prefix);
    }

    /**
     * Parse multipart/form-data parts matching payload.rs::multipart_parts.
     *
     * @return array<int, array{headers:string, name:string, filename:?string, content:string}>|null
     */
    public static function parseParts(string $raw): ?array
    {
        $body = ltrim($raw, "\r\n");
        if (strncmp($body, '--', 2) !== 0) {
            return null;
        }
        $lineEnd = strpos($body, "\n");
        if ($lineEnd === false) {
            return null;
        }
        $boundary = rtrim(substr($body, 2, $lineEnd - 2), "\r");
        $bLen = strlen($boundary);
        if ($bLen === 0 || $bLen > 200) {
            return null;
        }
        for ($i = 0; $i < $bLen; $i++) {
            if (ord($boundary[$i]) < 0x20) {
                return null;
            }
        }

        $delimiter = "\n--" . $boundary;
        $delimiterLen = strlen($delimiter);
        $bodyLen = strlen($body);
        $parts = [];
        $at = $lineEnd + 1;

        while (count($parts) < 1024 && $at < $bodyLen) {
            $end = strpos($body, $delimiter, $at);
            if ($end === false) {
                $end = $bodyLen;
            }
            $chunk = substr($body, $at, $end - $at);
            $split = strpos($chunk, "\r\n\r\n");
            $width = 4;
            if ($split === false) {
                $split = strpos($chunk, "\n\n");
                $width = 2;
            }
            if ($split !== false) {
                $head = substr($chunk, 0, $split);
                $content = substr($chunk, $split + $width);
            } else {
                $head = $chunk;
                $content = '';
            }
            if ($parts === [] && stripos($head, 'content-disposition') === false) {
                return null;
            }
            $content = rtrim($content, "\r");
            $parts[] = [
                'headers' => $head,
                'name' => self::dispositionParam($head, 'name') ?? '',
                'filename' => self::dispositionParam($head, 'filename*') ?? self::dispositionParam($head, 'filename'),
                'content' => $content,
            ];
            if ($end >= $bodyLen || strncmp(substr($body, $end + $delimiterLen, 2), '--', 2) === 0) {
                break;
            }
            $nextLine = strpos($body, "\n", $end + $delimiterLen);
            $at = $nextLine === false ? $bodyLen : $nextLine + 1;
        }

        return $parts === [] ? null : $parts;
    }

    public static function partRule(array $part): ?string
    {
        if (RcePolicy::pollutingKey((string) ($part['name'] ?? ''))) {
            return 'rce_prototype_pollution';
        }
        $headerRule = RcePolicy::classify((string) ($part['headers'] ?? ''));
        if ($headerRule !== null) {
            return $headerRule;
        }
        if (($part['filename'] ?? null) !== null) {
            return RcePolicy::classifyUpload((string) ($part['content'] ?? ''));
        }
        return null;
    }

    public static function inspectRaw(string $body, int $maxBytes): ?string
    {
        $parts = self::parseParts($body);
        if ($parts === null) {
            return null;
        }
        foreach ($parts as $part) {
            if (($rule = self::partRule($part)) !== null) {
                return $rule;
            }
            if ($part['filename'] === null) {
                $found = SqlInjectionPolicy::inspectValue($part['content'], $maxBytes);
                if ($found !== null) {
                    return strpos($found, 'sql_') === 0 ? 'sql_injection' : $found;
                }
            }
        }
        return null;
    }

    private static function dispositionParam(string $headers, string $key): ?string
    {
        $lines = preg_split('/\r?\n/', $headers) ?: [];
        $targetLine = null;
        foreach ($lines as $line) {
            if (stripos(ltrim($line), 'content-disposition') === 0) {
                $targetLine = $line;
                break;
            }
        }
        if ($targetLine === null) {
            return null;
        }
        $lowered = strtolower($targetLine);
        $keyLower = strtolower($key);
        $keyLen = strlen($keyLower);
        $at = 0;
        while (($found = strpos($lowered, $keyLower, $at)) !== false) {
            $at = $found + $keyLen;
            if ($found > 0 && !in_array($lowered[$found - 1], [';', ' ', "\t"], true)) {
                continue;
            }
            $rest = ltrim(substr($targetLine, $at));
            if (strncmp($rest, '=', 1) !== 0) {
                continue;
            }
            $rest = ltrim(substr($rest, 1));
            if (strncmp($rest, '"', 1) === 0) {
                $rest = substr($rest, 1);
                $endQuote = strpos($rest, '"');
                return $endQuote === false ? $rest : substr($rest, 0, $endQuote);
            }
            $semi = strpos($rest, ';');
            return trim($semi === false ? $rest : substr($rest, 0, $semi));
        }
        return null;
    }
}
