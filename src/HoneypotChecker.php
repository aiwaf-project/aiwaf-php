<?php
namespace AIWAF;

class HoneypotChecker
{
    public const OBVIOUS_POST_ONLY_SUFFIXES = [
        '/create/',
        '/submit/',
        '/upload/',
        '/delete/',
        '/process/',
    ];

    public static function hasTriggered(array $postData): bool
    {
        return !empty($postData['aiwaf_honeytrap']);
    }

    public static function shouldBlockGetToPostOnlyEndpoint(string $path, bool $acceptsGet): bool
    {
        if ($acceptsGet) {
            return false;
        }
        $normalized = strtolower(trim($path));
        $withSlash = rtrim($normalized, '/') . '/';
        foreach (self::OBVIOUS_POST_ONLY_SUFFIXES as $suffix) {
            if (substr($withSlash, -strlen($suffix)) === $suffix) {
                return true;
            }
        }
        $postOnlyMarkers = ['/login', '/signin', '/auth/login', '/upload', '/api/token'];
        foreach ($postOnlyMarkers as $marker) {
            if (strpos($normalized, $marker) !== false) {
                return true;
            }
        }
        return false;
    }
}
