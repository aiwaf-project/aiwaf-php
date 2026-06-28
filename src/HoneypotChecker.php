<?php
namespace AIWAF;

class HoneypotChecker
{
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
        $postOnlyMarkers = ['/login', '/signin', '/auth/login', '/upload', '/api/token'];
        foreach ($postOnlyMarkers as $marker) {
            if (strpos($normalized, $marker) !== false) {
                return true;
            }
        }
        return false;
    }
}
