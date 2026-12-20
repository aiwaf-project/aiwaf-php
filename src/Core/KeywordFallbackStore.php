<?php
namespace AIWAF\Core;

class KeywordFallbackStore
{
    private string $storagePath;

    public function __construct(string $storagePath)
    {
        $this->storagePath = $storagePath;
    }

    public function add(string $keyword, int $count = 1): void
    {
        // Locked from the read to the write, so a keyword another request adds meanwhile isn't lost.
        AtomicFile::locked($this->storagePath, function () use ($keyword, $count): void {
            $keywords = $this->load();
            if (!isset($keywords[$keyword])) {
                $keywords[$keyword] = 0;
            }
            $keywords[$keyword] += $count;
            $this->save($keywords);
        });
    }

    public function remove(string $keyword): void
    {
        AtomicFile::locked($this->storagePath, function () use ($keyword): void {
            $keywords = $this->load();
            unset($keywords[$keyword]);
            $this->save($keywords);
        });
    }

    public function all(): array
    {
        return $this->load();
    }

    public function top(int $n = 10): array
    {
        $keywords = $this->load();
        arsort($keywords);
        return array_slice($keywords, 0, $n, true);
    }

    private function load(): array
    {
        if (!file_exists($this->storagePath)) {
            return [];
        }

        $raw = file_get_contents($this->storagePath);
        $decoded = json_decode((string) $raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    /** Called with the lock held. */
    private function save(array $keywords): void
    {
        if (!AtomicFile::write($this->storagePath, (string) json_encode($keywords, JSON_PRETTY_PRINT))) {
            throw new \RuntimeException('Unable to write keyword store ' . $this->storagePath);
        }
    }
}
