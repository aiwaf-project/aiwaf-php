<?php

namespace AIWAF\Frameworks\Symfony\Twig;

use AIWAF\HoneypotChecker;

/**
 * Shared body of the Twig extension exposing `aiwaf_honeypot()` (`is_safe: ['html']`).
 */
trait AiwafTwigFunctions
{
    /**
     * @param array<string, string> $attributes
     */
    public static function renderHoneypot(array $attributes = []): string
    {
        return HoneypotChecker::renderField($attributes);
    }

    /**
     * @return array<int, object>
     */
    public function getFunctions(): array
    {
        if (!class_exists('Twig\\TwigFunction')) {
            return [];
        }
        $fnClass = 'Twig\\TwigFunction';
        return [
            new $fnClass('aiwaf_honeypot', [self::class, 'renderHoneypot'], ['is_safe' => ['html']]),
        ];
    }
}

// Twig only accepts extensions that implement its ExtensionInterface (and Symfony only autotags
// those), so the class extends AbstractExtension whenever Twig is installed. Without Twig it is a
// plain class, so renderHoneypot() still works and loading it doesn't fail.
if (class_exists('Twig\\Extension\\AbstractExtension')) {
    final class AiwafTwigExtension extends \Twig\Extension\AbstractExtension
    {
        use AiwafTwigFunctions;
    }
} else {
    final class AiwafTwigExtension
    {
        use AiwafTwigFunctions;
    }
}
