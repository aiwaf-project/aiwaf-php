<?php
namespace AIWAF;

class HoneypotChecker
{
    public const FIELD_NAME = 'aiwaf_honeytrap';

    public const OBVIOUS_POST_ONLY_SUFFIXES = [
        '/create/',
        '/submit/',
        '/upload/',
        '/delete/',
        '/process/',
    ];

    /** The field name AIWAF checks: honeypot.field_name (AIWAF_HONEYPOT_FIELD_NAME), else FIELD_NAME. */
    public static function fieldName(): string
    {
        try {
            $configured = trim((string) Config::toRuntimeConfig()->get('honeypot.field_name', self::FIELD_NAME));
        } catch (\Throwable $e) {
            $configured = '';
        }
        return $configured !== '' ? $configured : self::FIELD_NAME;
    }

    /**
     * Render the hidden honeypot field for HTML forms (Blade/Twig/PHP). The name always comes from
     * configuration, so the field rendered is the one AIWAF checks; set honeypot.field_name
     * (AIWAF_HONEYPOT_FIELD_NAME) to change it. $attributes may add attributes but not rename it.
     *
     * @param array<string, string> $attributes
     */
    public static function renderField(array $attributes = []): string
    {
        $name = self::fieldName();
        unset($attributes['name']);
        $defaults = [
            'type' => 'text',
            'name' => $name,
            'value' => '',
            'autocomplete' => 'off',
            'tabindex' => '-1',
            'aria-hidden' => 'true',
            'style' => 'position:absolute;left:-9999px;width:1px;height:1px;opacity:0;pointer-events:none;',
        ];
        $merged = array_merge($defaults, $attributes);
        $parts = [];
        foreach ($merged as $k => $v) {
            $parts[] = htmlspecialchars((string) $k, ENT_QUOTES, 'UTF-8')
                . '="' . htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8') . '"';
        }
        // The wrapper's hidden attribute keeps the field out of sight even where a
        // Content-Security-Policy ignores inline style attributes.
        return '<div hidden aria-hidden="true"><input ' . implode(' ', $parts) . '></div>';
    }

    public static function hasTriggered(array $postData, ?string $fieldName = null): bool
    {
        $name = ($fieldName !== null && trim($fieldName) !== '') ? trim($fieldName) : self::FIELD_NAME;
        return !empty($postData[$name]);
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
