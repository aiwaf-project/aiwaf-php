<?php
namespace AIWAF\Core;

final class ProbePathPolicy
{
    public static function isProbe(string $path, bool $knownPath): bool
    {
        if ($knownPath) return false;
        $decoded = strtolower(rawurldecode($path));
        return RegexGuard::match('~(^|/)\.(?:env|git|htaccess|htpasswd)(?:/|$)|\.(?:php|asp|aspx|jsp|cgi|bak|sql)(?:/|$)|xmlrpc\.php~i', $decoded) === 1;
    }
}
