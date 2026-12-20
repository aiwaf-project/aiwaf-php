<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Psr15;

use Psr\Http\Message\StreamInterface;

/**
 * A request body AIWAF has read the start of: the bytes it read, then the rest of the original
 * stream, read as the app asks for it. Used for bodies that can't be rewound, so the app gets
 * the whole body without AIWAF holding it all in memory.
 *
 * Parameters are untyped and return types declared, so this works with psr/http-message 1.x
 * and 2.x alike.
 */
final class PrefixedStream implements StreamInterface
{
    private string $prefix;
    private StreamInterface $rest;
    private int $position = 0;

    public function __construct(string $prefix, StreamInterface $rest)
    {
        $this->prefix = $prefix;
        $this->rest = $rest;
    }

    public function __toString(): string
    {
        try {
            return $this->getContents();
        } catch (\Throwable $e) {
            return '';
        }
    }

    public function close(): void
    {
        $this->prefix = '';
        $this->rest->close();
    }

    /**
     * The original resource is already past the bytes AIWAF read, so it is not handed out. The
     * rest of the body is copied after those bytes into a new temporary resource instead (memory,
     * then a file in the temp folder past 2 MB). A copy that can't be written in full, such as on
     * a full disk, throws rather than hand the app a cut body.
     */
    public function detach()
    {
        $copy = fopen('php://temp', 'w+b');
        if ($copy === false) {
            throw new \RuntimeException('Could not create a temporary copy of the request body.');
        }
        self::writeAll($copy, $this->prefix);
        $this->prefix = '';
        while (!$this->rest->eof()) {
            $chunk = $this->rest->read(65536);
            if ($chunk === '') {
                break;
            }
            self::writeAll($copy, $chunk);
        }
        $this->rest->close();
        rewind($copy);
        return $copy;
    }

    /** @param resource $copy */
    private static function writeAll($copy, string $bytes): void
    {
        while ($bytes !== '') {
            $written = @fwrite($copy, $bytes);
            if ($written === false || $written === 0) {
                fclose($copy);
                throw new \RuntimeException('Could not copy the request body to a temporary file; the temp folder may be full.');
            }
            $bytes = (string) substr($bytes, $written);
        }
    }

    /** The whole body's size, as the original stream reports it (it already counts the prefix). */
    public function getSize(): ?int
    {
        return $this->rest->getSize();
    }

    public function tell(): int
    {
        return $this->position;
    }

    public function eof(): bool
    {
        return $this->prefix === '' && $this->rest->eof();
    }

    public function isSeekable(): bool
    {
        return false;
    }

    public function seek($offset, $whence = SEEK_SET): void
    {
        throw new \RuntimeException('This request body cannot be rewound.');
    }

    public function rewind(): void
    {
        $this->seek(0);
    }

    public function isWritable(): bool
    {
        return false;
    }

    public function write($string): int
    {
        throw new \RuntimeException('This request body is read-only.');
    }

    public function isReadable(): bool
    {
        return true;
    }

    public function read($length): string
    {
        $length = (int) $length;
        if ($this->prefix !== '') {
            $chunk = substr($this->prefix, 0, $length);
            $this->prefix = (string) substr($this->prefix, strlen($chunk));
        } else {
            $chunk = $this->rest->read($length);
        }
        $this->position += strlen($chunk);
        return $chunk;
    }

    public function getContents(): string
    {
        $contents = $this->prefix . $this->rest->getContents();
        $this->prefix = '';
        $this->position += strlen($contents);
        return $contents;
    }

    public function getMetadata($key = null)
    {
        return $this->rest->getMetadata($key);
    }
}
