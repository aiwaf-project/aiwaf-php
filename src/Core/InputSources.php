<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Loads OpenAPI specs, recorded inputs, and declared input schemas.
 * Mirrors Python's aiwaf.core.input_sources.
 */
final class InputSources
{
    /** Each source's setting: the environment variable, and its key under Laravel's config('aiwaf'). */
    public const SETTINGS = [
        'openapi' => ['AIWAF_OPENAPI_PATH', 'input_sources.openapi_path'],
        'recorded' => ['AIWAF_RECORDED_INPUTS_PATH', 'input_sources.recorded_path'],
        'declared' => ['AIWAF_DECLARED_INPUTS_PATH', 'input_sources.declared_path'],
    ];

    /**
     * The sources that load; a configured one that doesn't is left out. Use load() to hear about it.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function sourcesFromEnvironment(): array
    {
        return self::load()[0];
    }

    /**
     * The sources, an error for each one that was set but can't be loaded (a missing or
     * unreadable file, or one that isn't the expected JSON), so init can refuse to build a policy
     * that silently lacks it, and warnings that don't stop it.
     *
     * $paths names a source's file by kind ('openapi', 'recorded', 'declared'), as Laravel's
     * config does; a kind not given is read from its environment variable. $labels names where a
     * path was set, for messages (default: the environment variable). A relative path is relative
     * to the project root, wherever the command runs.
     *
     * The recorded file is also where the recorder writes (AIWAF_RECORD_INPUTS), so it may not
     * exist yet: that is a warning, as are lines in it that aren't JSON, unless none is. Without
     * a setting, the recorder's own file is read when it's there.
     *
     * $recorderFile is the recorder's own file to read when no recorded path is set, as
     * InputRecorder::fromConfig($config, true) gives it; default: from the environment.
     *
     * @param array<string, string|null> $paths
     * @param array<string, string> $labels
     * @return array{0: array<string, array<string, mixed>>, 1: array<int, string>, 2: array<int, string>}
     */
    public static function load(array $paths = [], array $labels = [], ?string $recorderFile = null): array
    {
        $sources = [];
        $errors = [];
        $warnings = [];
        foreach (self::SETTINGS as $kind => [$env]) {
            $path = trim((string) ($paths[$kind] ?? ''));
            if ($path === '') {
                $alias = $kind === 'openapi' ? 'AIWAF_OPENAPI_SPEC' : ($kind === 'recorded' ? 'AIWAF_OBSERVED_INPUTS' : 'AIWAF_INPUTS_FILE');
                $path = trim((string) ($alias === null ? '' : \AIWAF\Core\Env::get($alias)));
                if ($path !== '' && trim((string) \AIWAF\Core\Env::get($env)) === '') {
                    $env = $alias;
                } else {
                    $path = trim((string) \AIWAF\Core\Env::get($env));
                }
            }
            $configured = $path !== '';
            if (!$configured && $kind === 'recorded') {
                $path = $recorderFile ?? InputRecorder::destination() ?? (string) InputRecorder::destination('1');
            }
            if ($path === '') {
                continue;
            }
            $path = self::fromProjectRoot($path);
            $label = ($labels[$kind] ?? $env) . ' is ' . $path . ', but ';
            if (!is_file($path)) {
                if ($configured && $kind === 'recorded') {
                    $warnings[] = $label . 'nothing has been recorded there yet, so no recorded inputs were used';
                } elseif ($configured) {
                    $errors[] = $label . 'there is no file there';
                }
                continue;
            }
            $raw = @file_get_contents($path);
            if ($raw === false) {
                if ($configured) {
                    $errors[] = $label . "it can't be read";
                }
                continue;
            }
            if ($kind === 'recorded') {
                $lines = 0;
                $skipped = 0;
                $data = self::parseRecordedInputs($raw, $lines, $skipped);
                if ($skipped > 0 && $skipped === $lines) {
                    if ($configured) {
                        $errors[] = $label . 'it has no recorded inputs (JSON or JSON lines with a "path" or "route")';
                    }
                    continue;
                }
                if ($skipped > 0) {
                    $warnings[] = $label . $skipped . ' of its ' . $lines . " entries aren't recorded inputs and were skipped";
                }
            } elseif ($kind === 'openapi') {
                $data = self::parseOpenApi($raw);
                if ($data === null) {
                    if ($configured) {
                        $errors[] = $label . 'it is not an OpenAPI JSON document (with a "paths" object)';
                    }
                    continue;
                }
            } else {
                $data = self::parseDeclaredInputs($raw, $problem);
                if ($data === null) {
                    if ($configured) {
                        $errors[] = $label . $problem;
                    }
                    continue;
                }
            }
            $sources[$kind] = $data;
        }
        return [$sources, $errors, $warnings];
    }

    /**
     * A relative path in the project root, or in the current folder when only that has the file
     * (aiwaf run from another project, or installed globally); PathManifest::locate().
     */
    public static function fromProjectRoot(string $path): string
    {
        return PathManifest::locate($path);
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public static function loadOpenApi(string $path): array
    {
        $raw = @file_get_contents($path);
        return $raw === false ? [] : (self::parseOpenApi($raw) ?? []);
    }

    /**
     * @return array<string, array<string, mixed>>|null null when $raw isn't an OpenAPI JSON document
     */
    private static function parseOpenApi(string $raw): ?array
    {
        $doc = json_decode($raw, true);
        if (!is_array($doc) || !isset($doc['paths']) || !is_array($doc['paths'])) {
            return null;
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
        $lines = 0;
        $skipped = 0;
        return $raw === false ? [] : self::parseRecordedInputs($raw, $lines, $skipped);
    }

    /**
     * Lines that aren't JSON (a write cut off when the disk filled, say) are skipped and counted.
     *
     * @return array<string, array<string, mixed>>
     */
    private static function parseRecordedInputs(string $raw, int &$lines, int &$skipped): array
    {
        $lines = 0;
        $skipped = 0;
        $records = json_decode($raw, true);
        if (is_array($records) && (isset($records['path']) || isset($records['route']))) {
            $records = [$records];
        } elseif (!is_array($records)) {
            $records = [];
            foreach (preg_split('/\r?\n/', trim($raw)) ?: [] as $line) {
                $line = trim($line);
                if ($line !== '') {
                    $records[] = json_decode($line, true);
                }
            }
        }

        // An entry that isn't a record with a path (not JSON, a cut-off write, or another kind of
        // file such as an OpenAPI document) is skipped and counted.
        $lines = count($records);
        $routes = [];
        foreach ($records as $record) {
            $rawPath = is_array($record) ? ($record['path'] ?? ($record['route'] ?? null)) : null;
            if (!is_string($rawPath) || $rawPath === '') {
                $skipped++;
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
        return $raw === false ? [] : (self::parseDeclaredInputs($raw) ?? []);
    }

    /**
     * The fields a declared route may set: the ones PathManifest::applyAuditReport() merges.
     */
    public const DECLARED_FIELDS = ['inputs', 'inputs_by_method', 'inputs_types_by_location', 'inputs_nested', 'inputs_complete'];

    /**
     * Declared inputs: a JSON object mapping each route path ("/...") to an object of the fields
     * in DECLARED_FIELDS, directly or under "routes", for example
     * {"/orders": {"inputs": {"qty": "int"}, "inputs_by_method": {"POST": ["qty"]}}}. An empty
     * map is fine. Every route is checked, so one good route can't carry a file with a mistake in
     * another, and a route that would add nothing (no known field) is a mistake too. Paths are
     * normalized as the manifest's are.
     *
     * @param string|null $problem set to what is wrong when the result is null
     * @return array<string, mixed>|null null when $raw isn't declared inputs
     */
    private static function parseDeclaredInputs(string $raw, ?string &$problem = null): ?array
    {
        $problem = null;
        // Decoded as objects first: as arrays, {} and [] (or {"0": ...} and a list) look the same.
        $data = json_decode($raw);
        if (json_last_error() !== JSON_ERROR_NONE) {
            $problem = 'it is not valid JSON';
            return null;
        }
        if (!$data instanceof \stdClass) {
            $problem = 'it is ' . self::jsonKind($data) . ', not an object mapping route paths to their inputs';
            return null;
        }
        $wrapped = property_exists($data, 'routes');
        $routes = $wrapped ? $data->routes : $data;
        if (!$routes instanceof \stdClass) {
            $problem = 'its "routes" is ' . self::jsonKind($routes) . ', not an object mapping route paths to their inputs';
            return null;
        }
        $bad = [];
        $result = [];
        foreach (get_object_vars($routes) as $path => $route) {
            $path = (string) $path;
            if (strpos($path, '/') !== 0) {
                $bad[] = '"' . $path . '" is not a route path (it must start with "/")';
                continue;
            }
            if (!$route instanceof \stdClass) {
                $bad[] = 'route "' . $path . '" is ' . self::jsonKind($route) . ', not an object of its inputs';
                continue;
            }
            $fields = get_object_vars($route);
            if ($fields === []) {
                $bad[] = 'route "' . $path . '" declares nothing (set ' . implode(', ', self::DECLARED_FIELDS) . ')';
                continue;
            }
            $unknown = array_diff(array_map('strval', array_keys($fields)), self::DECLARED_FIELDS);
            if ($unknown !== []) {
                $bad[] = 'route "' . $path . '" has ' . implode(', ', array_map(static fn ($f) => '"' . $f . '"', $unknown))
                    . ', which ' . (count($unknown) === 1 ? "isn't a field" : "aren't fields") . ' AIWAF reads (' . implode(', ', self::DECLARED_FIELDS) . ')';
                continue;
            }
            $wrong = self::declaredFieldProblem($fields);
            if ($wrong !== null) {
                $bad[] = 'route "' . $path . '" ' . $wrong;
                continue;
            }
            $result[Exemptions::normalizePath($path, null)] = json_decode((string) json_encode($route), true);
        }
        if ($bad !== []) {
            $shown = array_slice($bad, 0, 5);
            if (count($bad) > 5) {
                $shown[] = 'and ' . (count($bad) - 5) . ' more';
            }
            $problem = implode('; ', $shown);
            return null;
        }
        return $result;
    }

    /**
     * What is wrong with a declared route's fields, or null.
     *
     * @param array<string, mixed> $fields
     */
    private static function declaredFieldProblem(array $fields): ?string
    {
        foreach ($fields as $field => $value) {
            switch ($field) {
                case 'inputs':
                    // field name => its kind, such as "text" or "int"
                    if (!$value instanceof \stdClass) {
                        return 'has "inputs" as ' . self::jsonKind($value) . ', not an object of field names and their kinds';
                    }
                    foreach (get_object_vars($value) as $name => $kind) {
                        if (!is_string($kind)) {
                            return 'has input "' . $name . '" with ' . self::jsonKind($kind) . ' as its kind, not a string such as "text"';
                        }
                    }
                    break;
                case 'inputs_by_method':
                    // method => list of field names
                    if (!$value instanceof \stdClass) {
                        return 'has "inputs_by_method" as ' . self::jsonKind($value) . ', not an object of methods and their field names';
                    }
                    foreach (get_object_vars($value) as $method => $names) {
                        if (!is_array($names) || array_filter($names, 'is_string') !== $names) {
                            return 'has "inputs_by_method" for ' . $method . ' as ' . self::jsonKind($names) . ', not a list of field names';
                        }
                    }
                    break;
                case 'inputs_types_by_location':
                case 'inputs_nested':
                    if (!$value instanceof \stdClass) {
                        return 'has "' . $field . '" as ' . self::jsonKind($value) . ', not an object';
                    }
                    break;
                case 'inputs_complete':
                    if (!is_bool($value)) {
                        return 'has "inputs_complete" as ' . self::jsonKind($value) . ', not true or false';
                    }
                    break;
            }
        }
        return null;
    }

    /** What a decoded JSON value is, for messages. */
    private static function jsonKind($value): string
    {
        if ($value instanceof \stdClass) {
            return 'an object';
        }
        if (is_array($value)) {
            return $value === [] ? 'an empty list' : 'a list';
        }
        if (is_string($value)) {
            return 'a string';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        return $value === null ? 'null' : 'a number';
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
