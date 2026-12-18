<?php

namespace AIWAF\Core;

/**
 * Pure-PHP MaxMind DB (.mmdb) v2 reader requiring zero external extensions or libraries.
 */
final class MmdbReader
{
    private const METADATA_MARKER = "\xab\xcd\xefMaxMind.com";

    private string $buffer;
    private int $fileSize;
    private int $nodeCount;
    private int $recordSize;
    private int $nodeByteSize;
    private int $searchTreeSize;
    private int $dataSectionStart;
    private int $ipVersion;
    private ?int $ipv4StartNode = null;

    public function __construct(string $path)
    {
        if (!is_file($path)) {
            throw new \RuntimeException('MMDB file not found: ' . $path);
        }
        $data = @file_get_contents($path);
        if (!is_string($data) || $data === '') {
            throw new \RuntimeException('Unable to read MMDB file: ' . $path);
        }

        $this->buffer = $data;
        $this->fileSize = strlen($data);

        $metaOffset = $this->findMetadataOffset();
        [$metadata] = $this->decodeAt($metaOffset, false);
        if (!is_array($metadata)) {
            throw new \RuntimeException('Invalid MMDB metadata');
        }

        $this->nodeCount = (int) ($metadata['node_count'] ?? 0);
        $this->recordSize = (int) ($metadata['record_size'] ?? 24);
        $this->ipVersion = (int) ($metadata['ip_version'] ?? 4);
        $this->nodeByteSize = (int) (($this->recordSize * 2) / 8);
        $this->searchTreeSize = $this->nodeCount * $this->nodeByteSize;
        $this->dataSectionStart = $this->searchTreeSize + 16;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get(string $ip): ?array
    {
        $packed = @inet_pton($ip);
        if (!is_string($packed)) {
            return null;
        }

        $isV4 = strlen($packed) === 4;
        if ($isV4 && $this->ipVersion === 6) {
            $node = $this->findIpV4StartNode();
        } elseif (!$isV4 && $this->ipVersion === 4) {
            return null;
        } else {
            $node = 0;
        }

        $bitCount = strlen($packed) * 8;
        for ($i = 0; $i < $bitCount; $i++) {
            if ($node >= $this->nodeCount) {
                break;
            }
            $byteIndex = $i >> 3;
            $bitOffset = 7 - ($i & 7);
            $bit = (ord($packed[$byteIndex]) >> $bitOffset) & 1;
            $node = $this->readRecord($node, $bit);
        }

        if ($node === $this->nodeCount) {
            return null;
        }
        if ($node > $this->nodeCount) {
            $offset = $this->resolveDataPointer($node);
            [$decoded] = $this->decodeAt($offset, true);
            return is_array($decoded) ? $decoded : null;
        }

        return null;
    }

    private function findMetadataOffset(): int
    {
        $maxScan = min($this->fileSize, 131072);
        $start = $this->fileSize - $maxScan;
        $pos = strrpos($this->buffer, self::METADATA_MARKER, $start);
        if ($pos === false) {
            throw new \RuntimeException('MMDB metadata marker not found');
        }
        return $pos + strlen(self::METADATA_MARKER);
    }

    private function findIpV4StartNode(): int
    {
        if ($this->ipv4StartNode !== null) {
            return $this->ipv4StartNode;
        }
        $node = 0;
        for ($i = 0; $i < 96 && $node < $this->nodeCount; $i++) {
            $node = $this->readRecord($node, 0);
        }
        $this->ipv4StartNode = $node;
        return $node;
    }

    private function readRecord(int $nodeNumber, int $bit): int
    {
        $base = $nodeNumber * $this->nodeByteSize;
        if ($this->recordSize === 24) {
            $offset = $base + ($bit * 3);
            return (ord($this->buffer[$offset]) << 16)
                | (ord($this->buffer[$offset + 1]) << 8)
                | ord($this->buffer[$offset + 2]);
        }

        if ($this->recordSize === 28) {
            $middle = ord($this->buffer[$base + 3]);
            if ($bit === 0) {
                $high = ($middle & 0xF0) >> 4;
                return ($high << 24)
                    | (ord($this->buffer[$base]) << 16)
                    | (ord($this->buffer[$base + 1]) << 8)
                    | ord($this->buffer[$base + 2]);
            }
            $high = $middle & 0x0F;
            return ($high << 24)
                | (ord($this->buffer[$base + 4]) << 16)
                | (ord($this->buffer[$base + 5]) << 8)
                | ord($this->buffer[$base + 6]);
        }

        if ($this->recordSize === 32) {
            $offset = $base + ($bit * 4);
            return (ord($this->buffer[$offset]) << 24)
                | (ord($this->buffer[$offset + 1]) << 16)
                | (ord($this->buffer[$offset + 2]) << 8)
                | ord($this->buffer[$offset + 3]);
        }

        throw new \RuntimeException('Unsupported MMDB record size: ' . $this->recordSize);
    }

    private function resolveDataPointer(int $record): int
    {
        return ($record - $this->nodeCount - 16) + $this->dataSectionStart;
    }

    /**
     * @return array{0:mixed, 1:int}
     */
    private function decodeAt(int $offset, bool $useDataBase): array
    {
        $ctrl = ord($this->buffer[$offset]);
        $offset++;

        $type = $ctrl >> 5;
        if ($type === 1) {
            $ptrSize = (($ctrl >> 3) & 0x03);
            $first = $ctrl & 0x07;
            $base = $useDataBase ? $this->dataSectionStart : 0;

            if ($ptrSize === 0) {
                $ptr = (($first << 8) | ord($this->buffer[$offset]));
                $offset += 1;
            } elseif ($ptrSize === 1) {
                $ptr = (($first << 16) | (ord($this->buffer[$offset]) << 8) | ord($this->buffer[$offset + 1])) + 2048;
                $offset += 2;
            } elseif ($ptrSize === 2) {
                $ptr = (($first << 24)
                    | (ord($this->buffer[$offset]) << 16)
                    | (ord($this->buffer[$offset + 1]) << 8)
                    | ord($this->buffer[$offset + 2])) + 526336;
                $offset += 3;
            } else {
                $ptr = (ord($this->buffer[$offset]) << 24)
                    | (ord($this->buffer[$offset + 1]) << 16)
                    | (ord($this->buffer[$offset + 2]) << 8)
                    | ord($this->buffer[$offset + 3]);
                $offset += 4;
            }

            [$value] = $this->decodeAt($base + $ptr, $useDataBase);
            return [$value, $offset];
        }

        if ($type === 0) {
            $type = ord($this->buffer[$offset]) + 7;
            $offset++;
        }

        [$size, $offset] = $this->decodeSize($ctrl, $offset);

        switch ($type) {
            case 2: // utf8 string
                $val = $size > 0 ? substr($this->buffer, $offset, $size) : '';
                return [$val, $offset + $size];

            case 3: // double (8 bytes big endian)
                $raw = strrev(substr($this->buffer, $offset, 8));
                $unpacked = unpack('d', $raw);
                return [(float) ($unpacked[1] ?? 0.0), $offset + 8];

            case 4: // bytes
                $val = $size > 0 ? substr($this->buffer, $offset, $size) : '';
                return [$val, $offset + $size];

            case 5: // uint16
            case 6: // uint32
            case 9: // uint64
            case 10: // uint128
                $val = 0;
                for ($i = 0; $i < $size; $i++) {
                    $val = ($val << 8) | ord($this->buffer[$offset + $i]);
                }
                return [$val, $offset + $size];

            case 8: // int32
                $val = 0;
                for ($i = 0; $i < $size; $i++) {
                    $val = ($val << 8) | ord($this->buffer[$offset + $i]);
                }
                if ($size === 4 && ($val & 0x80000000) !== 0) {
                    $val -= 0x100000000;
                }
                return [$val, $offset + $size];

            case 7: // map
                $map = [];
                for ($i = 0; $i < $size; $i++) {
                    [$key, $offset] = $this->decodeAt($offset, $useDataBase);
                    [$val, $offset] = $this->decodeAt($offset, $useDataBase);
                    $map[(string) $key] = $val;
                }
                return [$map, $offset];

            case 11: // array
                $arr = [];
                for ($i = 0; $i < $size; $i++) {
                    [$val, $offset] = $this->decodeAt($offset, $useDataBase);
                    $arr[] = $val;
                }
                return [$arr, $offset];

            case 14: // boolean
                return [$size !== 0, $offset];

            case 15: // float (4 bytes big endian)
                $raw = strrev(substr($this->buffer, $offset, 4));
                $unpacked = unpack('f', $raw);
                return [(float) ($unpacked[1] ?? 0.0), $offset + 4];

            default:
                return [null, $offset + $size];
        }
    }

    /**
     * @return array{0:int, 1:int}
     */
    private function decodeSize(int $ctrl, int $offset): array
    {
        $size = $ctrl & 0x1F;
        if ($size < 29) {
            return [$size, $offset];
        }
        if ($size === 29) {
            return [29 + ord($this->buffer[$offset]), $offset + 1];
        }
        if ($size === 30) {
            return [285 + ((ord($this->buffer[$offset]) << 8) | ord($this->buffer[$offset + 1])), $offset + 2];
        }
        return [
            65821 + ((ord($this->buffer[$offset]) << 16)
                | (ord($this->buffer[$offset + 1]) << 8)
                | ord($this->buffer[$offset + 2])),
            $offset + 3,
        ];
    }
}
