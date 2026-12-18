<?php
namespace AIWAF\Core;

final class RouteSchemaPolicy
{
    /**
     * A simple schema check over manifest routes. On a path with several handlers it uses the one
     * handler serving $method, and checks nothing when that isn't exactly one; it doesn't know the
     * request's host or matched route.
     *
     * @deprecated Use RouteRisks::reviewFoundMethod(), which AIWAF::protect() uses and which also
     *             picks the handler by host or by the route the framework matched.
     */
    public static function inspect(array $routes, string $path, string $method, array $query, array $form,
        ?string $body, bool $strict, array $allow = [], array $exempt = []): ?array
    {
        $entry = self::routeEntry($routes, $path);
        if (is_array($entry) && PathManifest::hasSeparateHandlers($entry)) {
            $serving = array_values(array_filter($entry['handlers'], static function ($h) use ($method): bool {
                return is_array($h) && in_array(strtoupper($method), array_map('strtoupper', (array) ($h['methods'] ?? [])), true);
            }));
            $entry = count($serving) === 1 ? $serving[0] : null;
        }
        if (!is_array($entry) || !isset($entry['inputs']) || !is_array($entry['inputs'])) return null;
        $inputs = $entry['inputs'];
        $method = strtoupper($method);
        $methodInputs = $entry['inputs_by_method'][$method] ?? $entry['_input_methods'][$method] ?? null;
        if (is_array($methodInputs)) $inputs = array_intersect_key($inputs, array_flip($methodInputs));
        $methodTypes = $entry['inputs_types_by_method'][$method] ?? [];
        if (is_array($methodTypes)) $inputs = array_merge($inputs, $methodTypes);
        if ($strict && $exempt !== [] && Exemptions::isPathExempt($path, $exempt, true, true)) $strict = false;
        $locationTypes = $entry['inputs_types_by_location'][$method] ?? [];
        $nested = $entry['inputs_nested'] ?? [];
        $bodyValues = $form;
        if ($body !== null && $body !== '') {
            $json = json_decode($body);
            if ($json instanceof \stdClass) $bodyValues = array_merge($bodyValues, (array) json_decode($body, true));
        }
        foreach (['query' => $query, 'body' => $bodyValues] as $location => $source) {
            foreach ($source as $name => $value) {
                $name = (string) $name;
                if (isset($inputs[$name])) {
                    $type = $locationTypes[$location][$name] ?? $inputs[$name];
                    if (!self::matchesType($value, (string) $type)) {
                        return ['rule' => 'schema_type_mismatch', 'input' => $name];
                    }
                    if ($strict && !empty($entry['inputs_complete']) && is_array($nested)) {
                        $unexpected = self::unexpectedNested($value, $name, $nested, $allow);
                        if ($unexpected !== null) return ['rule' => 'schema_unexpected_input', 'input' => $unexpected];
                    }
                } elseif ($strict && !empty($entry['inputs_complete']) && !self::allowed($name, $allow)) {
                    return ['rule' => 'schema_unexpected_input', 'input' => $name];
                }
            }
        }
        return null;
    }

    private static function unexpectedNested($value, string $path, array $nested, array $allow): ?string
    {
        if (!is_array($value)) return null;
        if (array_values($value) === $value) {
            foreach ($value as $item) {
                $result = self::unexpectedNested($item, $path . '[]', $nested, $allow);
                if ($result !== null) return $result;
            }
            return null;
        }
        if (!isset($nested[$path]) || !is_array($nested[$path])) return null;
        foreach ($value as $name => $child) {
            $name = (string) $name;
            if (!in_array($name, $nested[$path], true) && !self::allowed($name, $allow)) return $path . '.' . $name;
            $result = self::unexpectedNested($child, $path . '.' . $name, $nested, $allow);
            if ($result !== null) return $result;
        }
        return null;
    }

    private static function routeEntry(array $routes, string $path): ?array
    {
        $normalized = rtrim($path, '/') ?: '/';
        foreach ([$path, $normalized, $normalized . '/'] as $candidate) {
            if (isset($routes[$candidate]) && is_array($routes[$candidate])) return $routes[$candidate];
        }
        foreach ($routes as $template => $entry) {
            if (!is_string($template) || !is_array($entry)) continue;
            $parts = explode('/', trim($template, '/'));
            $regex = [];
            foreach ($parts as $part) {
                if (preg_match('/^(?:<(?:(?:int|uuid|path|string|slug):)?[a-z_][a-z0-9_]*>|\{[a-z_][a-z0-9_]*(?::(?:int|uuid|string))?\}|:[a-z_][a-z0-9_]*)$/i', $part)) {
                    $regex[] = '[^/]+';
                } else {
                    $regex[] = preg_quote($part, '~');
                }
            }
            if (preg_match('~^/' . implode('/', $regex) . '/?$~', $path) === 1) return $entry;
        }
        return null;
    }

    private static function matchesType($value, string $type): bool
    {
        if ($type === 'text') return true;
        if (!is_scalar($value)) return false;
        $text = (string) $value;
        if ($type === 'int') return preg_match('/^[+-]?[0-9]+$/', $text) === 1;
        if ($type === 'float') return is_numeric($text) && is_finite((float) $text);
        if ($type === 'bool') return in_array(strtolower($text), ['true', 'false', '1', '0', 'yes', 'no', 'on', 'off'], true);
        if ($type === 'uuid') return preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $text) === 1;
        return true;
    }

    private static function allowed(string $name, array $custom): bool
    {
        $patterns = array_merge(['csrfmiddlewaretoken', '_token', 'utm_*', 'fbclid', 'gclid', 'msclkid', '_'], $custom);
        foreach ($patterns as $pattern) {
            $pattern = (string) $pattern;
            if (substr($pattern, -1) === '*' && strpos($name, substr($pattern, 0, -1)) === 0) return true;
            if ($name === $pattern) return true;
        }
        return false;
    }
}
