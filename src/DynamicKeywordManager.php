<?php
namespace AIWAF;

use AIWAF\Core\StorageBackend;

class DynamicKeywordManager
{
    // Not "admin": it names real routes (/wp-admin/, /author/admin/, /admin/) and the Python package
    // lists it as a legitimate word; seeding it here refused every unknown path containing it.
    private const DEFAULT_KEYWORDS = ['.env', '.git'];

    public static function detect(string $path): int
    {
        $count = 0;
        foreach (self::getKeywords() as $keyword) {
            if (strpos($path, $keyword) !== false) {
                $count++;
            }
        }
        return $count;
    }

    public static function learn(string $path): void
    {
        if (!in_array($path, self::getKeywords(), true)) {
            StorageBackend::resolve()->addKeyword($path);
        }
    }

    public static function addKeywords(array $newKeywords): bool
    {
        $existing = self::getKeywords();
        $store = StorageBackend::resolve();
        foreach ($newKeywords as $keyword) {
            $kw = (string) $keyword;
            if ($kw !== '' && !in_array($kw, $existing, true)) {
                $store->addKeyword($kw);
                $existing[] = $kw;
            }
        }
        return true;
    }

    public static function removeKeywords(array $keywordsToRemove): bool
    {
        $store = StorageBackend::resolve();
        foreach ($keywordsToRemove as $keyword) {
            $store->removeKeyword((string) $keyword);
        }

        return true;
    }

    public static function resetKeywords(): void
    {
        StorageBackend::resolve()->resetKeywords();
    }

    public static function getKeywords(): array
    {
        $stored = StorageBackend::resolve()->readKeywords();
        return array_values(array_unique(array_merge(self::DEFAULT_KEYWORDS, $stored)));
    }

    public static function topKeywords(int $n = 10): array
    {
        $counts = StorageBackend::resolve()->readKeywordCounts();
        arsort($counts);
        return array_slice($counts, 0, $n, true);
    }
}
