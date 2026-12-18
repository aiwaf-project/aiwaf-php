<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Loads OpenAPI specs, recorded inputs, and declared input schemas.
 * Mirrors Python's aiwaf.core.input_sources.
 */
final class InputSources
{
    /**
     * @return array<string, array<string, mixed>>
     */
    public static function sourcesFromEnvironment(): array
    {
        $sources = [];
        $openApi = getenv('AIWAF_OPENAPI_PATH');
        if ($openApi !== false && trim($openApi) !== '' && is_file($openApi)) {
            $sources['openapi'] = self::loadOpenApi($openApi);
        }
        // Read the file the recorder writes: AIWAF_RECORDED_INPUTS_PATH, a path in
        // AIWAF_RECORD_INPUTS, or the default in the runtime folder.
        $recorded = getenv('AIWAF_RECORDED_INPUTS_PATH');
        if ($recorded === false || trim($recorded) === '') {
            $recorded = InputRecorder::destination('1');
            $setting = InputRecorder::destination();
            if ($setting !== null) {
                $recorded = $setting;
            }
        }
        if (is_string($recorded) && trim($recorded) !== '' && is_file($recorded)) {
            $sources['recorded'] = self::loadRecordedInputs($recorded);
        }
        $declared = getenv('AIWAF_DECLARED_INPUTS_PATH');
        if ($declared !== false && trim($declared) !== '' && is_file($declared)) {
            $sources['declared'] = self::loadDeclaredInputs($declared);
        }
        return $sources;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public static function loadOpenApi(string $path): array
    {
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return [];
        }
        $doc = json_decode($raw, true);
        if (!is_array($doc) || !isset($doc['paths']) || !is_array($doc['paths'])) {
            return [];
        }

        $routes = [];
        $schemas = (array) ($doc['components']['schemas'] ?? $doc['definitions'] ?? []);

        foreach ($doc['paths'] as $routePath => $pathItem) {
            if (!is_string($routePath) || !is_array($pathItem)) {
                continue;
            }
            $normPath = Exemptions::normalizePath($routePath, null);
            $inputs = [];
            $byMethod = [];
            $typesByLocation = [];
            $nested = [];

            $pathParams = (array) ($pathItem['parameters'] ?? []);
            foreach (['get', 'post', 'put', 'patch', 'delete', 'head', 'options'] as $method) {
                if (!isset($pathItem[$method]) || !is_array($pathItem[$method])) {
                    continue;
                }
                $upper = strtoupper($method);
                $op = $pathItem[$method];
                $methodInputs = [];

                $params = array_merge($pathParams, (array) ($op['parameters'] ?? []));
                foreach ($params as $param) {
                    if (!is_array($param) || empty($param['name'])) {
                        continue;
                    }
                    $name = (string) $param['name'];
                    $in = (string) ($param['in'] ?? 'query');
                    $schema = (array) ($param['schema'] ?? $param);
                    $kind = self::schemaToInputType($schema, $schemas);
                    $inputs[$name] = self::mergeKind($inputs[$name] ?? null, $kind);
                    $methodInputs[] = $name;
                    if ($in === 'query') {
                        $typesByLocation[$upper]['query'][$name] = $kind;
                    }
                }

                $reqBody = $op['requestBody']['content'] ?? null;
                if (is_array($reqBody)) {
                    foreach ($reqBody as $media => $mediaSpec) {
                        if (!is_array($mediaSpec) || !isset($mediaSpec['schema'])) {
                            continue;
                        }
                        $bodySchema = self::resolveSchema((array) $mediaSpec['schema'], $schemas);
                        $props = (array) ($bodySchema['properties'] ?? []);
                        foreach ($props as $propName => $propSpec) {
                            if (!is_array($propSpec)) {
                                continue;
                            }
                            $propName = (string) $propName;
                            $resolved = self::resolveSchema($propSpec, $schemas);
                            $kind = self::schemaToInputType($resolved, $schemas);
                            $inputs[$propName] = self::mergeKind($inputs[$propName] ?? null, $kind);
                            $methodInputs[] = $propName;
                            $typesByLocation[$upper]['body'][$propName] = $kind;
                            self::collectNestedSchema($propName, $resolved, $schemas, $nested, 0);
                        }
                    }
                }

                if ($methodInputs !== []) {
                    $byMethod[$upper] = array_values(array_unique($methodInputs));
                }
            }

            $routes[$normPath] = [
                'inputs' => $inputs,
                'inputs_by_method' => $byMethod,
                'inputs_types_by_location' => $typesByLocation,
                'inputs_nested' => $nested,
                'inputs_complete' => true,
            ];
        }

        return $routes;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public static function loadRecordedInputs(string $path): array
    {
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return [];
        }
        $records = json_decode($raw, true);
        if (is_array($records) && (isset($records['path']) || isset($records['route']))) {
            $records = [$records];
        } elseif (!is_array($records)) {
            $records = [];
            foreach (preg_split('/\r?\n/', trim($raw)) ?: [] as $line) {
                $line = trim($line);
                if ($line === '') {
                    continue;
                }
                $row = json_decode($line, true);
                if (is_array($row)) {
                    $records[] = $row;
                }
            }
        }

        $routes = [];
        foreach ($records as $record) {
            if (!is_array($record)) {
                continue;
            }
            $rawPath = $record['path'] ?? ($record['route'] ?? null);
            if (!is_string($rawPath) || $rawPath === '') {
                continue;
            }
            $normPath = Exemptions::normalizePath($rawPath, null);
            $method = strtoupper((string) ($record['method'] ?? 'GET'));
            if (!isset($routes[$normPath])) {
                $routes[$normPath] = [
                    'inputs' => [],
                    'inputs_by_method' => [],
                    'inputs_types_by_location' => [],
                ];
            }

            // Support Python's {"route", "method", "key"} format alongside PHP's {"path", "method", "query", "body"} format.
            if (isset($record['key']) && is_string($record['key']) && $record['key'] !== '') {
                $key = $record['key'];
                if ($key === '*') {
                    $routes[$normPath]['inputs_complete'] = false;
                } else {
                    $routes[$normPath]['inputs'][$key] = self::mergeKind($routes[$normPath]['inputs'][$key] ?? null, 'text');
                    $routes[$normPath]['inputs_by_method'][$method][] = $key;
                }
                continue;
            }

            foreach (['query' => (array) ($record['query'] ?? []), 'body' => (array) ($record['body'] ?? [])] as $loc => $values) {
                foreach ($values as $name => $val) {
                    $name = (string) $name;
                    $kind = self::inferValueType($val);
                    $routes[$normPath]['inputs'][$name] = self::mergeKind($routes[$normPath]['inputs'][$name] ?? null, $kind);
                    $routes[$normPath]['inputs_types_by_location'][$method][$loc][$name] = self::mergeKind(
                        $routes[$normPath]['inputs_types_by_location'][$method][$loc][$name] ?? null,
                        $kind
                    );
                    $routes[$normPath]['inputs_by_method'][$method][] = $name;
                }
            }
        }

        foreach ($routes as &$entry) {
            foreach ($entry['inputs_by_method'] as $m => $names) {
                $entry['inputs_by_method'][$m] = array_values(array_unique($names));
            }
        }
        unset($entry);

        return $routes;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public static function loadDeclaredInputs(string $path): array
    {
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return [];
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return [];
        }
        $routes = $data['routes'] ?? $data;
        return is_array($routes) ? $routes : [];
    }

    private static function schemaToInputType(array $schema, array $allSchemas): string
    {
        $schema = self::resolveSchema($schema, $allSchemas);
        $type = strtolower((string) ($schema['type'] ?? 'string'));
        $format = strtolower((string) ($schema['format'] ?? ''));
        if ($format === 'uuid') {
            return 'uuid';
        }
        if ($type === 'integer') {
            return 'int';
        }
        if ($type === 'number') {
            return 'float';
        }
        if ($type === 'boolean') {
            return 'bool';
        }
        return 'text';
    }

    private static function resolveSchema(array $schema, array $allSchemas, int $depth = 0): array
    {
        if ($depth > 8 || empty($schema['$ref']) || !is_string($schema['$ref'])) {
            return $schema;
        }
        $parts = explode('/', $schema['$ref']);
        $name = end($parts);
        if (is_string($name) && isset($allSchemas[$name]) && is_array($allSchemas[$name])) {
            return self::resolveSchema($allSchemas[$name], $allSchemas, $depth + 1);
        }
        return $schema;
    }

    private static function collectNestedSchema(string $path, array $schema, array $allSchemas, array &$nested, int $depth): void
    {
        if ($depth > 5) {
            return;
        }
        $schema = self::resolveSchema($schema, $allSchemas);
        if (($schema['type'] ?? '') === 'object' && isset($schema['properties']) && is_array($schema['properties'])) {
            $keys = array_map('strval', array_keys($schema['properties']));
            if ($keys !== []) {
                $nested[$path] = $keys;
            }
            foreach ($schema['properties'] as $k => $child) {
                if (is_array($child)) {
                    self::collectNestedSchema($path . '.' . $k, $child, $allSchemas, $nested, $depth + 1);
                }
            }
        } elseif (($schema['type'] ?? '') === 'array' && isset($schema['items']) && is_array($schema['items'])) {
            self::collectNestedSchema($path . '[]', $schema['items'], $allSchemas, $nested, $depth + 1);
        }
    }

    private static function inferValueType($value): string
    {
        if (is_int($value)) {
            return 'int';
        }
        if (is_float($value)) {
            return 'float';
        }
        if (is_bool($value)) {
            return 'bool';
        }
        if (is_string($value)) {
            if (UuidTamper::isValidUuid($value)) {
                return 'uuid';
            }
            if (preg_match('/^[+-]?[0-9]+$/', $value) === 1) {
                return 'int';
            }
            if (is_numeric($value)) {
                return 'float';
            }
        }
        return 'text';
    }

    private static function mergeKind(?string $existing, string $kind): string
    {
        if ($existing === null) {
            return $kind;
        }
        return $existing === $kind ? $kind : 'text';
    }
}
