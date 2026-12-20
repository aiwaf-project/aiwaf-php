<?php

declare(strict_types=1);

namespace AIWAF\Core;

use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Parser;
use PhpParser\ParserFactory;

/**
 * Static PHP source analyzer tracing request inputs to injection sinks and input schemas.
 * Mirrors Python's aiwaf.core.injection_analysis.
 */
final class InjectionAnalysis
{
    public const SCHEMA_VERSION = '1.0';
    private const MAX_FILE_BYTES = 2097152;
    private const SKIPPED_DIRS = [
        '.git', '.hg', '.venv', 'vendor', 'node_modules', 'storage', 'bootstrap', 'cache', 'var', 'build', 'dist',
    ];

    public const SANITIZER_SINKS = [
        'intval' => ['*'],
        'floatval' => ['*'],
        'boolval' => ['*'],
        'abs' => ['*'],
        'strlen' => ['*'],
        'count' => ['*'],
        'htmlspecialchars' => ['xss'],
        'htmlentities' => ['xss'],
        'strip_tags' => ['xss'],
        'e' => ['xss'],
        'esc_html' => ['xss'],
        'esc_attr' => ['xss'],
        'basename' => ['path'],
        'escapeshellarg' => ['command'],
        'escapeshellcmd' => ['command'],
        'preg_quote' => ['redos'],
        'ldap_escape' => ['ldap'],
        'urlencode' => ['header', 'redirect'],
        'rawurlencode' => ['header', 'redirect'],
    ];

    /**
     * @return array<string, mixed>
     */
    public static function analyzePath(string $path, bool $includeTests = false): array
    {
        if (!file_exists($path)) {
            throw new \RuntimeException('Path not found: ' . $path);
        }

        $root = realpath($path) ?: $path;
        $files = self::collectPhpFiles($root, $includeTests);
        $parser = self::createParser();

        $findings = [];
        $inputs = [];
        $analyzed = [];
        $errors = [];
        $parsedFiles = [];
        $sourceLines = [];

        foreach ($files as $file) {
            $size = @filesize($file);
            if ($size !== false && $size > self::MAX_FILE_BYTES) {
                $errors[] = ['file' => $file, 'error' => 'file_too_large'];
                continue;
            }
            $code = @file_get_contents($file);
            if ($code === false) {
                $errors[] = ['file' => $file, 'error' => 'unreadable'];
                continue;
            }
            try {
                $stmts = $parser->parse($code);
            } catch (\Throwable $e) {
                $errors[] = ['file' => $file, 'error' => $e->getMessage()];
                continue;
            }
            if (!is_array($stmts)) {
                continue;
            }

            $parsedFiles[] = [
                'file' => self::relativePath($root, $file),
                'stmts' => $stmts,
            ];
            $sourceLines[self::relativePath($root, $file)] = preg_split('/\r?\n/', $code) ?: [];
        }

        $projectIndex = ProjectIndex::build($parsedFiles);

        foreach ($parsedFiles as $parsed) {
            $result = self::analyzeAst($parsed['stmts'], $parsed['file'], $projectIndex);
            foreach ($result['findings'] as $f) {
                $findings[] = $f;
            }
            foreach ($result['inputs'] as $inp) {
                $inputs[] = $inp;
            }
            foreach ($result['analyzed'] as $fn) {
                $analyzed[] = $fn;
            }
        }

        $suppressed = 0;
        $findings = array_values(array_filter($findings, static function (array $finding) use ($sourceLines, &$suppressed): bool {
            $lines = $sourceLines[(string) ($finding['file'] ?? '')] ?? [];
            $sink = strtolower((string) ($finding['sink'] ?? ''));
            $line = (int) ($finding['line'] ?? 0);
            foreach ([$line, $line - 1] as $number) {
                if ($number < 1 || !isset($lines[$number - 1])) {
                    continue;
                }
                if (preg_match('/aiwaf[:-]\s*ignore(?:\[([a-z_,\s]+)\])?/i', $lines[$number - 1], $match) !== 1) {
                    continue;
                }
                $kinds = isset($match[1]) ? array_map('trim', explode(',', strtolower($match[1]))) : [];
                if ($kinds === [] || in_array($sink, $kinds, true)) {
                    $suppressed++;
                    return false;
                }
            }
            return true;
        }));

        $report = [
            'schema_version' => self::SCHEMA_VERSION,
            'root' => $root,
            'files_scanned' => count($files),
            'findings' => $findings,
            'inputs' => $inputs,
            // Every function and method read, whether or not it reads inputs: a route action
            // missing here was never analyzed (vendor/ is skipped), so its schema is unknown.
            'analyzed' => $analyzed,
            'errors' => $errors,
        ];
        if ($suppressed > 0) {
            $report['suppressed'] = $suppressed;
        }
        return $report;
    }

    /**
     * @param array<string, mixed> $report
     * @param array<string, mixed> $baseline
     * @return array<string, mixed>
     */
    public static function applyBaseline(array $report, array $baseline): array
    {
        $seen = [];
        foreach ((array) ($baseline['findings'] ?? []) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $seen[self::findingKey($item)] = true;
        }
        $filtered = [];
        foreach ((array) ($report['findings'] ?? []) as $item) {
            if (!is_array($item)) {
                continue;
            }
            if (!isset($seen[self::findingKey($item)])) {
                $filtered[] = $item;
            }
        }
        $report['findings'] = $filtered;
        return $report;
    }

    /**
     * @param array<string, mixed> $report
     */
    public static function formatReport(array $report): string
    {
        $findings = (array) ($report['findings'] ?? []);
        $lines = [
            sprintf('AIWAF PHP Audit: scanned %d file(s), %d finding(s)', (int) ($report['files_scanned'] ?? 0), count($findings)),
        ];
        foreach ($findings as $f) {
            $lines[] = sprintf(
                '  [%s] %s:%d (%s) %s <- %s (%s)',
                strtoupper((string) ($f['confidence'] ?? 'medium')),
                (string) ($f['file'] ?? ''),
                (int) ($f['line'] ?? 0),
                (string) ($f['sink'] ?? ''),
                (string) ($f['call'] ?? ''),
                (string) ($f['source'] ?? ''),
                (string) ($f['function'] ?? '')
            );
        }
        if (!empty($report['suppressed'])) {
            $lines[] = "Left out {$report['suppressed']} marked with an aiwaf: ignore comment.";
        }
        return implode("\n", $lines);
    }

    /**
     * @param array<string, mixed> $report
     */
    public static function toJson(array $report): string
    {
        return json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}';
    }

    /**
     * @param array<string, mixed> $report
     */
    public static function toSarif(array $report): string
    {
        $rules = [];
        $results = [];
        foreach ((array) ($report['findings'] ?? []) as $f) {
            $sink = (string) ($f['sink'] ?? 'unknown');
            $ruleId = 'aiwaf.' . $sink;
            if (!isset($rules[$ruleId])) {
                $rules[$ruleId] = [
                    'id' => $ruleId,
                    'name' => 'AIWAF ' . strtoupper($sink) . ' Injection',
                    'shortDescription' => ['text' => 'Untrusted request input reaches ' . $sink . ' sink'],
                ];
            }
            $results[] = [
                'ruleId' => $ruleId,
                'level' => ($f['confidence'] ?? 'medium') === 'high' ? 'error' : 'warning',
                'message' => [
                    'text' => sprintf(
                        'Input %s reaches %s (%s) in %s',
                        (string) ($f['source'] ?? 'request'),
                        $sink,
                        (string) ($f['call'] ?? ''),
                        (string) ($f['function'] ?? '<script>')
                    ),
                ],
                'locations' => [[
                    'physicalLocation' => [
                        'artifactLocation' => ['uri' => str_replace('\\', '/', (string) ($f['file'] ?? ''))],
                        'region' => ['startLine' => max(1, (int) ($f['line'] ?? 1))],
                    ],
                ]],
            ];
        }

        $sarif = [
            '$schema' => 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => [
                    'driver' => [
                        'name' => 'aiwaf-php',
                        'rules' => array_values($rules),
                    ],
                ],
                'results' => $results,
            ]],
        ];
        return json_encode($sarif, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}';
    }

    private static function createParser(): Parser
    {
        $factory = new ParserFactory();
        if (method_exists($factory, 'createForNewestSupportedVersion')) {
            return $factory->createForNewestSupportedVersion();
        }
        return $factory->create(ParserFactory::PREFER_PHP7);
    }

    /**
     * @return array<int, string>
     */
    private static function collectPhpFiles(string $root, bool $includeTests): array
    {
        if (is_file($root)) {
            return substr(strtolower($root), -4) === '.php' ? [$root] : [];
        }
        $files = [];
        $it = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
                static function (\SplFileInfo $current) use ($includeTests): bool {
                    $name = $current->getFilename();
                    if ($current->isDir()) {
                        if (in_array($name, self::SKIPPED_DIRS, true)) {
                            return false;
                        }
                        if (!$includeTests && in_array(strtolower($name), ['test', 'tests'], true)) {
                            return false;
                        }
                        return true;
                    }
                    return substr(strtolower($name), -4) === '.php';
                }
            )
        );
        foreach ($it as $file) {
            if ($file instanceof \SplFileInfo && $file->isFile()) {
                $files[] = $file->getPathname();
            }
        }
        sort($files);
        return $files;
    }

    /**
     * @param array<int, Node> $stmts
     * @return array{findings:array<int, array<string, mixed>>, inputs:array<int, array<string, mixed>>, analyzed:array<int, array{file:string, function:string, qualified:string}>}
     */
    private static function analyzeAst(array $stmts, string $file, ?ProjectIndex $project = null): array
    {
        $findings = [];
        $inputs = [];
        $analyzed = [];

        // Analyze top-level statements and every function / class method with cross-file project context.
        $scopes = self::collectScopes($stmts, $project, $file);
        foreach ($scopes as $scope) {
            $analyzer = new ScopeAnalyzer(
                $file,
                $scope['name'],
                $scope['params'],
                $scope['stmts'],
                $project,
                $scope['class'] ?? null,
                false,
                $scope['attr_groups'] ?? [],
                $scope['doc'] ?? ''
            );
            $res = $analyzer->run();
            // The fully qualified action (App\Http\Controllers\Shop\OrderController::store)
            // identifies it; 'function' keeps the short name for display.
            $qualified = (string) ($scope['qualified'] ?? '');
            if ($qualified !== '') {
                $analyzed[] = ['file' => $file, 'function' => $scope['name'], 'qualified' => $qualified];
            }
            foreach ($res['findings'] as $f) {
                $f['qualified'] = $qualified;
                $findings[] = $f;
            }
            if ($res['inputs'] !== null) {
                $res['inputs']['qualified'] = $qualified;
                $inputs[] = $res['inputs'];
            }
        }

        return ['findings' => $findings, 'inputs' => $inputs, 'analyzed' => $analyzed];
    }

    /**
     * @param array<int, Node> $stmts
     * @return array<int, array{name:string, class:?string, params:array<int, Node\Param>, stmts:array<int, Node>}>
     */
    private static function collectScopes(array $stmts, ?ProjectIndex $project = null, string $file = ''): array
    {
        $scopes = [];
        $topStmts = [];

        $walk = static function (array $nodes, string $classPrefix, ?string $fqcn, string $namespace = '', string $qualifiedClass = '') use (&$walk, &$scopes, &$topStmts, $project, $file): void {
            foreach ($nodes as $node) {
                if ($node instanceof Node\Stmt\Namespace_) {
                    $walk($node->stmts ?? [], $classPrefix, $fqcn, $node->name !== null ? $node->name->toString() : '');
                } elseif ($node instanceof Node\Stmt\Class_ || $node instanceof Node\Stmt\Trait_) {
                    $clsName = $node->name ? $node->name->toString() : '<anonymous>';
                    $resolvedFqcn = ($node instanceof Node\Stmt\Class_ && $project !== null && $file !== '' && $node->name)
                        ? $project->resolveClassName($node->name->toString(), $file)
                        : $clsName;
                    $walk($node->stmts, $clsName, $resolvedFqcn, $namespace, ($namespace !== '' ? $namespace . '\\' : '') . $clsName);
                } elseif ($node instanceof Node\Stmt\ClassMethod) {
                    $scopes[] = [
                        'name' => ($classPrefix !== '' ? $classPrefix . '::' : '') . $node->name->toString(),
                        'qualified' => ($qualifiedClass !== '' ? $qualifiedClass . '::' : '') . $node->name->toString(),
                        'class' => $fqcn,
                        'params' => $node->params,
                        'stmts' => $node->stmts ?? [],
                        'attr_groups' => $node->attrGroups,
                        'doc' => $node->getDocComment()?->getText() ?? '',
                    ];
                } elseif ($node instanceof Node\Stmt\Function_) {
                    $scopes[] = [
                        'name' => $node->name->toString(),
                        'qualified' => ($namespace !== '' ? $namespace . '\\' : '') . $node->name->toString(),
                        'class' => null,
                        'params' => $node->params,
                        'stmts' => $node->stmts,
                        'attr_groups' => $node->attrGroups,
                        'doc' => $node->getDocComment()?->getText() ?? '',
                    ];
                } elseif ($classPrefix === '') {
                    $topStmts[] = $node;
                }
            }
        };

        $walk($stmts, '', null);
        if ($topStmts !== []) {
            array_unshift($scopes, [
                'name' => '<script>',
                'class' => null,
                'params' => [],
                'stmts' => $topStmts,
            ]);
        }
        return $scopes;
    }

    private static function findingKey(array $item): string
    {
        return implode('|', [
            (string) ($item['file'] ?? ''),
            (string) ($item['function'] ?? ''),
            (string) ($item['sink'] ?? ''),
            (string) ($item['call'] ?? ''),
            (string) ($item['source'] ?? ''),
        ]);
    }

    private static function relativePath(string $root, string $file): string
    {
        if (is_file($root)) {
            return basename($file);
        }
        $prefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        if (strpos($file, $prefix) === 0) {
            return substr($file, strlen($prefix));
        }
        return $file;
    }
}

/**
 * @internal
 */
final class ScopeAnalyzer
{
    private string $file;
    private string $function;
    /** @var array<int, Node\Param> */
    private array $params;
    /** @var array<int, Node> */
    private array $stmts;

    /** @var array<string, array{source:string, safe_for:array<int, string>}> */
    private array $taint = [];
    /** @var array<string, array<string, mixed>> */
    private array $findings = [];
    /** @var array<string, string> */
    private array $inputTypes = [];
    /** @var array<string, array<string, string>> */
    private array $locationTypes = ['query' => [], 'body' => []];
    /** @var array<string, array<int, string>> */
    private array $nestedKeys = [];
    /** @var array<int, array{code:string, detail:string}> */
    private array $incomplete = [];

    private ?ProjectIndex $project;
    private ?string $currentClass;
    private bool $summaryMode;
    /** @var array<string, string> var => resolved class FQCN */
    private array $varClasses = [];
    /** @var array<int, string> param var names treated as Request objects */
    private array $requestVarNames = ['request', 'req'];
    /** @var array<string, string> active FormRequest field => kind */
    private array $formRequestFields = [];
    /** @var array<int, array{sink:string, call:string, param_index:int}> */
    private array $paramSinkHits = [];
    /** @var array<int, int> */
    private array $returnParams = [];
    private bool $returnsRequestTaint = false;
    /** @var array<int, Node\AttributeGroup> */
    private array $attrGroups = [];
    private string $doc = '';
    private bool $declaredIncomplete = false;

    /**
     * @param array<int, Node\Param> $params
     * @param array<int, Node> $stmts
     * @param array<int, Node\AttributeGroup> $attrGroups
     */
    public function __construct(
        string $file,
        string $function,
        array $params,
        array $stmts,
        ?ProjectIndex $project = null,
        ?string $currentClass = null,
        bool $summaryMode = false,
        array $attrGroups = [],
        string $doc = ''
    ) {
        $this->file = $file;
        $this->function = $function;
        $this->params = $params;
        $this->stmts = $stmts;
        $this->project = $project;
        $this->currentClass = $currentClass;
        $this->summaryMode = $summaryMode;
        $this->attrGroups = $attrGroups;
        $this->doc = $doc;
    }

    /**
     * Compute inter-procedural helper summary (param->sink edges, return taint, inputs).
     *
     * @return array<string, mixed>
     */
    public function summarize(): array
    {
        foreach ($this->params as $idx => $param) {
            if (!$param->var instanceof Node\Expr\Variable || !is_string($param->var->name)) {
                continue;
            }
            $name = $param->var->name;
            $typeRaw = $param->type instanceof Node\Name ? $param->type->toString() : ($param->type instanceof Node\Identifier ? $param->type->toString() : '');
            $typeShort = $param->type instanceof Node\Name ? strtolower($param->type->getLast()) : strtolower($typeRaw);
            if ($typeRaw !== '' && $this->project !== null && strpos($typeShort, 'request') === false) {
                $this->varClasses[$name] = $this->project->resolveClassName($typeRaw, $this->file);
            }
            if (in_array($name, ['request', 'req'], true) || in_array($typeShort, ['request', 'httprequest'], true)) {
                $this->requestVarNames[] = $name;
                continue;
            }
            $kind = self::phpTypeToInputKind($typeShort);
            if ($kind === 'text') {
                $this->taint[$name] = [
                    'source' => '__param_' . $idx . '__',
                    'safe_for' => [],
                    'param_index' => $idx,
                ];
            }
        }

        $this->walkStatements($this->stmts);

        $paramSinks = [];
        foreach ($this->paramSinkHits as $hit) {
            $paramSinks[$hit['param_index']][] = [
                'sink' => $hit['sink'],
                'call' => $hit['call'],
            ];
        }

        return [
            'param_sinks' => $paramSinks,
            'return_params' => array_values(array_unique($this->returnParams)),
            'returns_taint' => $this->returnsRequestTaint,
            'inputs' => $this->inputTypes,
            'location_types' => $this->locationTypes,
            'nested_keys' => $this->nestedKeys,
        ];
    }

    /**
     * @return array{findings:array<int, array<string, mixed>>, inputs:?array<string, mixed>}
     */
    public function run(): array
    {
        foreach ($this->params as $param) {
            if (!$param->var instanceof Node\Expr\Variable || !is_string($param->var->name)) {
                continue;
            }
            $name = $param->var->name;
            $typeName = $param->type instanceof Node\Identifier ? strtolower($param->type->toString()) : '';
            $typeRaw = $param->type instanceof Node\Name ? $param->type->toString() : $typeName;
            $short = $param->type instanceof Node\Name ? strtolower($param->type->getLast()) : $typeName;

            $mapped = false;
            foreach ($param->attrGroups as $group) {
                foreach ($group->attrs as $attribute) {
                    $map = strtolower($attribute->name->getLast());
                    if (!in_array($map, ['maprequestpayload', 'mapquerystring', 'mapqueryparameter'], true)) {
                        continue;
                    }
                    $mapped = true;
                    $location = $map === 'maprequestpayload' ? 'body' : 'query';
                    if ($map === 'mapqueryparameter') {
                        $field = $name;
                        foreach ($attribute->args as $arg) {
                            if ($arg->name?->toString() === 'key' && $arg->value instanceof Node\Scalar\String_) {
                                $field = $arg->value->value;
                            }
                        }
                        $this->recordInputRead($field, self::phpTypeToInputKind($short), $location);
                    } else {
                        $dto = $this->project?->getSymfonyDtoSchema($typeRaw, $this->file);
                        if ($dto === null) {
                            $this->incomplete[] = ['code' => 'unresolved_dto', 'detail' => $typeRaw];
                        } else {
                            foreach ($dto as $field => $kind) {
                                $this->recordInputRead($field, $kind, $location);
                            }
                        }
                    }
                }
            }
            if ($mapped) {
                continue;
            }

            if ($this->project !== null && $typeRaw !== '') {
                $formRules = $this->project->getFormRequestSchema($typeRaw, $this->file);
                if ($formRules !== null) {
                    $this->requestVarNames[] = $name;
                    $this->applyFormRequestSchema($formRules);
                    continue;
                }
                if (strpos($short, 'request') === false) {
                    $this->varClasses[$name] = $this->project->resolveClassName($typeRaw, $this->file);
                }
            }

            if (in_array($name, ['request', 'req'], true) || in_array($short, ['request', 'httprequest', 'wp_rest_request'], true)) {
                $this->requestVarNames[] = $name;
                continue;
            }
            $kind = self::phpTypeToInputKind($typeName);
            if ($this->function !== '<script>') {
                $this->mergeInput($name, $kind);
            }
            if ($kind === 'text') {
                $this->taint[$name] = ['source' => 'route parameter ' . $name, 'safe_for' => []];
            }
        }

        $this->walkStatements($this->stmts);
        $this->readDeclaredInputs();

        $inferredMethods = MethodInference::inferFromAst($this->params, $this->stmts, $this->attrGroups);
        $declarations = RequestDeclarations::extractFromAst(
            $this->params,
            $this->stmts,
            $inferredMethods !== [] ? $inferredMethods : ['POST']
        );

        // Only a scope that reads inputs (or gives up on reading them) gets an input schema. Method
        // and media-type hints ride along without one: an empty, complete schema would mean
        // "accepts no parameters" and make enforcement reject every parameter on the route.
        $hasInputs = $this->inputTypes !== [] || $this->incomplete !== [];
        $inputsSummary = null;
        if ($hasInputs || $inferredMethods !== [] || $declarations !== []) {
            $inputsSummary = [
                'file' => $this->file,
                'function' => $this->function,
                'has_inputs' => $hasInputs,
                'inputs' => $this->inputTypes,
                'inputs_complete' => $this->incomplete === [] && !$this->declaredIncomplete,
                'inputs_incomplete' => array_values(array_unique($this->incomplete, SORT_REGULAR)),
                'inputs_types_by_location' => $this->locationTypes,
                'inputs_nested' => $this->nestedKeys,
                'inferred_methods' => $inferredMethods,
                'request_declarations' => $declarations,
            ];
        }

        return [
            'findings' => array_values($this->findings),
            'inputs' => $inputsSummary,
        ];
    }

    /** Read #[AiwafInputs(['field' => 'int'], complete: false)] or a JSON docblock line. */
    private function readDeclaredInputs(): void
    {
        $fields = [];
        $complete = null;
        foreach ($this->attrGroups as $group) {
            foreach ($group->attrs as $attr) {
                if (strtolower($attr->name->getLast()) !== 'aiwafinputs') {
                    continue;
                }
                foreach ($attr->args as $arg) {
                    $argName = $arg->name?->toString();
                    if (($argName === null || $argName === 'fields') && $arg->value instanceof Node\Expr\Array_) {
                        foreach ($arg->value->items as $item) {
                            if ($item !== null && $item->key instanceof Node\Scalar\String_ && $item->value instanceof Node\Scalar\String_) {
                                $fields[$item->key->value] = $item->value->value;
                            }
                        }
                    } elseif ($argName === 'complete' && $arg->value instanceof Node\Expr\ConstFetch) {
                        $complete = strtolower($arg->value->name->toString()) === 'true';
                    }
                }
                $complete ??= true;
            }
        }
        if (preg_match('/@aiwaf\.inputs\s*(?:\()?\s*(\{[^\r\n]*\})[^\r\n]*/i', $this->doc, $match) === 1) {
            $decoded = json_decode($match[1], true);
            if (is_array($decoded)) {
                foreach ($decoded as $name => $kind) {
                    if (is_string($kind)) {
                        $fields[(string) $name] = $kind;
                    }
                }
                $complete = stripos($match[0], 'complete=false') === false;
            }
        }
        foreach ($fields as $name => $kind) {
            $kind = strtolower($kind);
            if ($name !== '' && in_array($kind, ['text', 'int', 'float', 'bool', 'uuid'], true)) {
                $this->inputTypes[$name] = $kind;
            }
        }
        if ($complete === true) {
            $this->incomplete = [];
        } elseif ($complete === false) {
            $this->declaredIncomplete = true;
        }
    }

    /**
     * @param array<int, Node> $stmts
     */
    private function walkStatements(array $stmts): void
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Expression) {
                $this->inspectExpr($stmt->expr);
            } elseif ($stmt instanceof Node\Stmt\Echo_) {
                foreach ($stmt->exprs as $expr) {
                    $this->recordIfTainted('xss', 'echo', $expr, $stmt->getStartLine());
                    $this->collectReads($expr);
                }
            } elseif ($stmt instanceof Node\Stmt\Return_ && $stmt->expr !== null) {
                if ($this->summaryMode) {
                    $retTaint = $this->exprTaint($stmt->expr);
                    if ($retTaint !== null) {
                        if (isset($retTaint['param_index'])) {
                            $this->returnParams[] = (int) $retTaint['param_index'];
                        } else {
                            $this->returnsRequestTaint = true;
                        }
                    }
                }
                $this->inspectExpr($stmt->expr);
            } elseif ($stmt instanceof Node\Stmt\If_) {
                $this->inspectExpr($stmt->cond);
                $this->walkStatements($stmt->stmts);
                foreach ($stmt->elseifs as $elseif) {
                    $this->inspectExpr($elseif->cond);
                    $this->walkStatements($elseif->stmts);
                }
                if ($stmt->else !== null) {
                    $this->walkStatements($stmt->else->stmts);
                }
            } elseif ($stmt instanceof Node\Stmt\Foreach_) {
                $this->inspectExpr($stmt->expr);
                $this->walkStatements($stmt->stmts);
            } elseif ($stmt instanceof Node\Stmt\For_) {
                foreach (array_merge($stmt->init, $stmt->cond, $stmt->loop) as $expr) {
                    $this->inspectExpr($expr);
                }
                $this->walkStatements($stmt->stmts);
            } elseif ($stmt instanceof Node\Stmt\Do_) {
                $this->walkStatements($stmt->stmts);
                $this->inspectExpr($stmt->cond);
            } elseif ($stmt instanceof Node\Stmt\Switch_) {
                $this->inspectExpr($stmt->cond);
                foreach ($stmt->cases as $case) {
                    if ($case->cond !== null) {
                        $this->inspectExpr($case->cond);
                    }
                    $this->walkStatements($case->stmts);
                }
            } elseif ($stmt instanceof Node\Stmt\Block) {
                $this->walkStatements($stmt->stmts);
            } elseif ($stmt instanceof Node\Stmt\While_) {
                $this->inspectExpr($stmt->cond);
                $this->walkStatements($stmt->stmts);
            } elseif ($stmt instanceof Node\Stmt\TryCatch) {
                $this->walkStatements($stmt->stmts);
                foreach ($stmt->catches as $catch) {
                    $this->walkStatements($catch->stmts);
                }
                if ($stmt->finally !== null) {
                    $this->walkStatements($stmt->finally->stmts);
                }
            } elseif (!$stmt instanceof Node\FunctionLike && !$stmt instanceof Node\Stmt\ClassLike) {
                // Any other statement (unset, static, global, ...) may still read inputs.
                $this->collectReads($stmt);
            }
        }
    }

    private function inspectExpr(Node $expr): void
    {
        if ($expr instanceof Node\Expr\Assign && $expr->var instanceof Node\Expr\Variable && is_string($expr->var->name)) {
            $varName = $expr->var->name;
            if ($expr->expr instanceof Node\Expr\New_ && $expr->expr->class instanceof Node\Name && $this->project !== null) {
                $this->varClasses[$varName] = $this->project->resolveClassName($expr->expr->class->toString(), $this->file);
            }
            $taint = $this->exprTaint($expr->expr);
            if ($taint !== null) {
                $this->taint[$varName] = $taint;
            } else {
                unset($this->taint[$varName]);
            }
            $this->inspectExpr($expr->expr);
            return;
        }
        if ($expr instanceof Node\Expr\AssignOp && $expr->var instanceof Node\Expr\Variable && is_string($expr->var->name)) {
            $rhs = $this->exprTaint($expr->expr);
            if ($rhs !== null) {
                $this->taint[$expr->var->name] = $rhs;
            }
            $this->inspectExpr($expr->expr);
            return;
        }
        if ($expr instanceof Node\Expr\Print_) {
            $this->recordIfTainted('xss', 'print', $expr->expr, $expr->getStartLine());
        } elseif ($expr instanceof Node\Expr\Eval_) {
            $this->recordIfTainted('code', 'eval', $expr->expr, $expr->getStartLine());
        } elseif ($expr instanceof Node\Expr\ShellExec) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Expr) {
                    $this->recordIfTainted('command', 'shell_exec', $part, $expr->getStartLine());
                }
            }
        } elseif ($expr instanceof Node\Expr\Include_) {
            $this->recordIfTainted('path', 'include', $expr->expr, $expr->getStartLine());
        } elseif ($expr instanceof Node\Expr\FuncCall) {
            $this->inspectFuncCall($expr);
        } elseif ($expr instanceof Node\Expr\MethodCall) {
            $this->inspectMethodCall($expr);
        } elseif ($expr instanceof Node\Expr\StaticCall) {
            $this->inspectStaticCall($expr);
        }

        // Record every input read in the expression, however deeply it is nested (call
        // arguments, array values, match arms), so `$f = $request->query('f'); f($f)` and
        // `f($request->query('f'))` give the same schema.
        $this->collectReads($expr);
        // Sink calls at any depth: DB::select() inside an array or another call's arguments.
        $this->inspectNestedCalls($expr);
    }

    private function inspectNestedCalls(Node $node): void
    {
        foreach ($node->getSubNodeNames() as $name) {
            $sub = $node->$name;
            foreach (is_array($sub) ? $sub : [$sub] as $item) {
                if (!$item instanceof Node || $item instanceof Node\Stmt\Function_ || $item instanceof Node\Stmt\ClassLike) {
                    continue;
                }
                if ($item instanceof Node\Expr) {
                    $this->inspectSubExprCalls($item);
                }
                $this->inspectNestedCalls($item);
            }
        }
    }

    /**
     * Find the input reads anywhere inside $node and record them through exprTaint(). A read is
     * handed to exprTaint() whole, with any cast or intval() around it, so its type is kept; its
     * other parts (an array key expression, a default value) are searched in turn. Nested
     * functions and classes are separate scopes; closures and arrow functions are not.
     */
    private function collectReads(Node $node): void
    {
        if ($node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassLike) {
            return;
        }
        if ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignOp || $node instanceof Node\Expr\AssignRef) {
            // The target is written, not read: only its key expressions ($a[$request->input('k')]) are.
            for ($target = $node->var; $target instanceof Node\Expr\ArrayDimFetch; $target = $target->var) {
                if ($target->dim !== null) {
                    $this->collectReads($target->dim);
                }
            }
            $this->collectReads($node->expr);
            return;
        }
        if ($node instanceof Node\Expr && $this->isInputRead($node)) {
            $this->exprTaint($node);
            if ($node instanceof Node\Expr\ArrayDimFetch) {
                // exprTaint() already read the base ($_GET in $_GET['q']); only the keys of an
                // inner fetch ($a[$k]['x']) are left to search.
                if (!$node->var instanceof Node\Expr\Variable) {
                    $this->collectReads($node->var);
                }
                if ($node->dim !== null) {
                    $this->collectReads($node->dim);
                }
            } elseif ($node instanceof Node\Expr\MethodCall) {
                // A computed key or a default value may read inputs of its own.
                foreach ($node->getArgs() as $arg) {
                    $this->collectReads($arg->value);
                }
            }
            return;
        }
        foreach ($node->getSubNodeNames() as $name) {
            $sub = $node->$name;
            if ($sub instanceof Node) {
                $this->collectReads($sub);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->collectReads($item);
                    }
                }
            }
        }
    }

    /** An expression exprTaint() records as an input read (with its type), rather than passes through. */
    private function isInputRead(Node\Expr $expr): bool
    {
        if ($expr instanceof Node\Expr\Cast\Int_ || $expr instanceof Node\Expr\Cast\Double || $expr instanceof Node\Expr\Cast\Bool_) {
            return true;
        }
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name
            && in_array(strtolower($expr->name->toString()), ['intval', 'floatval', 'boolval', 'file_get_contents'], true)) {
            return true;
        }
        if ($expr instanceof Node\Expr\Variable) {
            return is_string($expr->name) && in_array($expr->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'], true);
        }
        if ($expr instanceof Node\Expr\ArrayDimFetch) {
            return true;
        }
        if ($expr instanceof Node\Expr\PropertyFetch) {
            return $this->isRequestObject($expr->var);
        }
        if ($expr instanceof Node\Expr\MethodCall && $expr->name instanceof Node\Identifier) {
            return $this->isRequestObject($expr->var)
                || ($expr->var instanceof Node\Expr\PropertyFetch && $this->isRequestObject($expr->var->var));
        }
        return false;
    }

    private function inspectSubExprCalls(Node\Expr $expr): void
    {
        if ($expr instanceof Node\Expr\FuncCall) {
            $this->inspectFuncCall($expr);
        } elseif ($expr instanceof Node\Expr\MethodCall) {
            $this->inspectMethodCall($expr);
        } elseif ($expr instanceof Node\Expr\StaticCall) {
            $this->inspectStaticCall($expr);
        }
    }

    private function inspectFuncCall(Node\Expr\FuncCall $call): void
    {
        $name = $call->name instanceof Node\Name ? strtolower($call->name->toString()) : '';
        if ($name === '') {
            return;
        }
        $args = $call->getArgs();
        $line = $call->getStartLine();

        $funcSinks = [
            'exec' => ['command', 0],
            'shell_exec' => ['command', 0],
            'system' => ['command', 0],
            'passthru' => ['command', 0],
            'proc_open' => ['command', 0],
            'popen' => ['command', 0],
            'unserialize' => ['deserialization', 0],
            'mysqli_query' => ['sql', 1],
            'pg_query' => ['sql', 1],
            'fopen' => ['path', 0],
            'readfile' => ['path', 0],
            'unlink' => ['path', 0],
            'include' => ['path', 0],
            'copy' => ['path', 0],
            'rename' => ['path', 0],
            'move_uploaded_file' => ['path', 1],
            'curl_init' => ['ssrf', 0],
            'ldap_search' => ['ldap', 2],
            'preg_match' => ['redos', 0],
            'preg_replace' => ['redos', 0],
            'simplexml_load_string' => ['xxe', 0],
        ];

        if ($name === 'file_get_contents' && isset($args[0])) {
            $taint = $this->exprTaint($args[0]->value);
            if ($taint !== null) {
                $sink = strpos($taint['source'], 'url') !== false ? 'ssrf' : 'path';
                $this->recordFinding($sink, $name, $taint, $line);
            }
        } elseif ($name === 'header' && isset($args[0])) {
            $this->recordIfTainted('redirect', 'header', $args[0]->value, $line);
        } elseif ($name === 'curl_setopt' && isset($args[2])) {
            $this->recordIfTainted('ssrf', 'curl_setopt', $args[2]->value, $line);
        } elseif (isset($funcSinks[$name])) {
            [$sink, $argIdx] = $funcSinks[$name];
            if (isset($args[$argIdx])) {
                $this->recordIfTainted($sink, $name, $args[$argIdx]->value, $line);
            }
        } elseif ($this->project !== null) {
            $rawName = $call->name->toString();
            $resolved = $this->project->resolveFunctionName($rawName, $this->file);
            $summary = $this->project->funcSummaries[$resolved] ?? null;
            if ($summary !== null) {
                $this->applySummaryCallSinks($summary, $rawName, $args, $line);
            }
        }
    }

    private function inspectMethodCall(Node\Expr\MethodCall $call): void
    {
        $method = $call->name instanceof Node\Identifier ? strtolower($call->name->toString()) : '';
        $args = $call->getArgs();
        $line = $call->getStartLine();

        // Capture Laravel $request->validate(['qty' => 'integer', ...]) schema rules!
        if ($method === 'validate' && isset($args[0]) && $args[0]->value instanceof Node\Expr\Array_) {
            $this->extractValidationRules($args[0]->value);
            return;
        }
        if ($method === 'createform' && isset($args[0]) && $args[0]->value instanceof Node\Expr\ClassConstFetch
            && $args[0]->value->class instanceof Node\Name) {
            $fields = $this->project?->getSymfonyFormSchema($args[0]->value->class->toString(), $this->file);
            if ($fields !== null) {
                foreach ($fields as $field => $kind) {
                    $this->recordInputRead($field, $kind, 'body');
                }
            }
        }

        $receiver = strtolower((string) ($this->resolveCallTargetClass($call->var) ?? ''));
        if ($receiver === '' && $call->var instanceof Node\Expr\New_ && $call->var->class instanceof Node\Name) {
            $receiver = strtolower($call->var->class->toString());
        }
        if (isset($args[0]) && in_array($method, ['find', 'findone', 'aggregate'], true)
            && (str_contains($receiver, 'mongodb\\collection') || str_contains($receiver, 'doctrine\\odm\\mongodb'))) {
            $this->recordIfTainted('nosql', '->' . $method, $args[0]->value, $line);
        } elseif (isset($args[0]) && str_contains($receiver, 'doctrine\\odm\\mongodb\\query\\builder')
            && in_array($method, ['field', 'setqueryarray', 'addand', 'addor'], true)) {
            $this->recordIfTainted('nosql', '->' . $method, $args[0]->value, $line);
        } elseif (isset($args[0]) && $method === 'createtemplate'
            && (str_contains($receiver, 'twig\\environment') || str_contains($receiver, 'twig\\loader'))) {
            $this->recordIfTainted('template', '->createTemplate', $args[0]->value, $line);
        }

        if (in_array($method, ['query', 'exec', 'select', 'statement', 'whereraw', 'orderbyraw', 'selectraw', 'havingraw'], true)) {
            if (isset($args[0])) {
                $this->recordIfTainted('sql', '->' . $method, $args[0]->value, $line);
            }
        } elseif ($method === 'loadxml' && isset($args[0])) {
            $this->recordIfTainted('xxe', '->loadXML', $args[0]->value, $line);
        } elseif (in_array($method, ['evaluate'], true) && isset($args[0])) {
            $this->recordIfTainted('xpath', '->' . $method, $args[0]->value, $line);
        } elseif ($this->project !== null && $method !== '') {
            $targetClass = $this->resolveCallTargetClass($call->var);
            if ($targetClass !== null) {
                $summary = $this->project->findMethodSummary($targetClass, $method);
                if ($summary !== null) {
                    $this->applySummaryCallSinks($summary, '->' . $call->name->toString(), $args, $line);
                }
            }
        }
    }

    private function inspectStaticCall(Node\Expr\StaticCall $call): void
    {
        $cls = $call->class instanceof Node\Name ? strtolower($call->class->getLast()) : '';
        $method = $call->name instanceof Node\Identifier ? strtolower($call->name->toString()) : '';
        $args = $call->getArgs();
        $line = $call->getStartLine();

        if ($cls === 'db' && in_array($method, ['raw', 'select', 'statement', 'unprepared'], true) && isset($args[0])) {
            $this->recordIfTainted('sql', 'DB::' . $method, $args[0]->value, $line);
        } elseif ($cls === 'blade' && $method === 'render' && isset($args[0])) {
            $this->recordIfTainted('template', 'Blade::render', $args[0]->value, $line);
        } elseif ($cls === 'http' && in_array($method, ['get', 'post', 'put', 'delete', 'request'], true) && isset($args[0])) {
            $this->recordIfTainted('ssrf', 'Http::' . $method, $args[0]->value, $line);
        } elseif ($this->project !== null && $call->class instanceof Node\Name && $method !== '') {
            $rawCls = $call->class->toString();
            $targetClass = $this->resolveStaticTargetClass($rawCls);
            if ($targetClass !== null) {
                $summary = $this->project->findMethodSummary($targetClass, $method);
                if ($summary !== null) {
                    $this->applySummaryCallSinks($summary, $rawCls . '::' . $method, $args, $line);
                }
            }
        }
    }

    /**
     * @return array{source:string, safe_for:array<int, string>}|null
     */
    private function exprTaint(Node\Expr $expr, ?string $castKind = null): ?array
    {
        // Casts (int), (float), (bool) sanitize all injection sinks.
        if ($expr instanceof Node\Expr\Cast\Int_ || $expr instanceof Node\Expr\Cast\Double || $expr instanceof Node\Expr\Cast\Bool_) {
            $kind = $expr instanceof Node\Expr\Cast\Int_ ? 'int' : ($expr instanceof Node\Expr\Cast\Double ? 'float' : 'bool');
            $this->exprTaint($expr->expr, $kind);
            return null;
        }
        if ($expr instanceof Node\Expr\Cast\String_) {
            return $this->exprTaint($expr->expr, $castKind);
        }

        if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
            $var = $expr->name;
            if (in_array($var, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'], true)) {
                $this->incomplete[] = ['code' => 'container_whole', 'detail' => '$' . $var];
                return ['source' => '$' . $var, 'safe_for' => []];
            }
            return $this->taint[$var] ?? null;
        }

        // $_GET['q'], $_POST['q'], $_FILES['upload'], $_REQUEST['q'], $_SERVER['HTTP_...']
        if ($expr instanceof Node\Expr\ArrayDimFetch) {
            if ($expr->var instanceof Node\Expr\Variable && is_string($expr->var->name)) {
                $arr = $expr->var->name;
                if (in_array($arr, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'], true)) {
                    if ($expr->dim instanceof Node\Scalar\String_) {
                        $key = $expr->dim->value;
                        if ($arr === '_SERVER' && strpos($key, 'HTTP_') !== 0 && $key !== 'QUERY_STRING') {
                            return null;
                        }
                        if ($arr !== '_SERVER' && $arr !== '_COOKIE') {
                            $loc = $arr === '_GET' ? 'query' : (in_array($arr, ['_POST', '_FILES'], true) ? 'body' : null);
                            $this->recordInputRead($key, $castKind ?? 'text', $loc);
                        }
                        return ['source' => '$' . $arr . "['" . $key . "']", 'safe_for' => []];
                    }
                    $this->incomplete[] = ['code' => 'dynamic_key', 'detail' => '$' . $arr];
                    return ['source' => '$' . $arr, 'safe_for' => []];
                }
            }
            // Laravel's $request['age'] reads the input like $request->input('age').
            if ($this->isRequestObject($expr->var)) {
                if ($expr->dim instanceof Node\Scalar\String_) {
                    $this->recordInputRead($expr->dim->value, 'text', null);
                    return ['source' => "\$request['" . $expr->dim->value . "']", 'safe_for' => []];
                }
                $this->incomplete[] = ['code' => 'dynamic_key', 'detail' => '$request[]'];
                return ['source' => '$request', 'safe_for' => []];
            }
            // PHP sets an upload's tmp_name, size and error itself; only name, type and full_path
            // come from the client. Reading them still records the upload field.
            if ($expr->dim instanceof Node\Scalar\String_
                && in_array($expr->dim->value, ['tmp_name', 'size', 'error'], true)
                && $expr->var instanceof Node\Expr\ArrayDimFetch
                && $expr->var->var instanceof Node\Expr\Variable && $expr->var->var->name === '_FILES') {
                $this->exprTaint($expr->var);
                return null;
            }
            // Nested array access like $_POST['user']['role'] or $data['user']['role']
            $base = $this->exprTaint($expr->var);
            if ($base !== null) {
                if ($expr->dim instanceof Node\Scalar\String_
                    && preg_match('/\[\'([^\']+)\'\]$/', $base['source'], $m) === 1) {
                    $top = $m[1];
                    $this->nestedKeys[$top] = array_values(array_unique(array_merge($this->nestedKeys[$top] ?? [], [$expr->dim->value])));
                }
                return $base;
            }
            return null;
        }

        // Laravel's $request->email reads the input 'email'; query, request, headers and the
        // other Symfony bags are objects, read through their methods.
        if ($expr instanceof Node\Expr\PropertyFetch && $this->isRequestObject($expr->var)) {
            if (!$expr->name instanceof Node\Identifier) {
                $this->incomplete[] = ['code' => 'dynamic_key', 'detail' => '$request->{}'];
                return ['source' => '$request', 'safe_for' => []];
            }
            $name = $expr->name->toString();
            if (in_array(strtolower($name), ['query', 'request', 'attributes', 'cookies', 'files', 'server', 'headers'], true)) {
                return null;
            }
            $this->recordInputRead($name, 'text', null);
            return ['source' => "\$request['" . $name . "']", 'safe_for' => []];
        }

        // $request->input('q'), $request->query('q'), $request->post('q'), $request->get('q')
        if ($expr instanceof Node\Expr\MethodCall && $expr->name instanceof Node\Identifier) {
            $method = strtolower($expr->name->toString());
            $args = $expr->getArgs();
            if ($this->isRequestObject($expr->var) && in_array($method, ['get_params', 'get_json_params', 'get_body_params', 'get_file_params', 'get_url_params'], true)) {
                $this->incomplete[] = ['code' => 'container_whole', 'detail' => '$request->' . $method . '()'];
                return ['source' => '$request->' . $method . '()', 'safe_for' => []];
            }
            if ($this->isRequestObject($expr->var) && in_array($method, ['all', 'collect', 'json', 'except', 'keys', 'only'], true)) {
                if ($method === 'only' && $args !== [] && $this->recordKeyList($args)) {
                    return ['source' => '$request->only()', 'safe_for' => []];
                }
                // json('key') and collect('key') read one input, like input('key').
                if (($method === 'json' || $method === 'collect') && isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_) {
                    $key = $args[0]->value->value;
                    $this->recordInputRead(explode('.', $key)[0], 'text', null);
                    return ['source' => '$request->' . $method . "['" . $key . "']", 'safe_for' => []];
                }
                // The request's inputs as a whole: which ones the action uses isn't known.
                $this->incomplete[] = ['code' => 'container_whole', 'detail' => '$request->' . $method . '()'];
                return ['source' => '$request->' . $method . '()', 'safe_for' => []];
            }
            if ($this->isRequestObject($expr->var) && in_array($method, ['has', 'filled', 'missing', 'exists', 'boolean', 'date'], true)
                && isset($args[0]) && $args[0]->value instanceof Node\Expr\Array_) {
                if (!$this->recordKeyList($args)) {
                    $this->incomplete[] = ['code' => 'dynamic_key', 'detail' => '$request->' . $method];
                }
                return null;
            }
            if ($this->isRequestObject($expr->var) && in_array($method, ['has', 'filled', 'missing', 'exists', 'date'], true) && isset($args[0])) {
                if ($args[0]->value instanceof Node\Scalar\String_) {
                    $this->recordInputRead($args[0]->value->value, 'text', null);
                } else {
                    $this->incomplete[] = ['code' => 'dynamic_key', 'detail' => '$request->' . $method];
                }
                return null;
            }
            if ($this->isRequestObject($expr->var) && in_array($method, ['input', 'query', 'post', 'get', 'get_param', 'integer', 'float', 'boolean', 'string', 'header', 'get_header', 'cookie', 'getcontent'], true)) {
                if ($method === 'getcontent') {
                    $this->incomplete[] = ['code' => 'raw_body', 'detail' => 'getContent'];
                    return ['source' => '$request->getContent()', 'safe_for' => []];
                }
                if (!isset($args[0])) {
                    return null;
                }
                if ($args[0]->value instanceof Node\Scalar\String_) {
                    $key = $args[0]->value->value;
                    $kind = $method === 'integer' ? 'int' : ($method === 'float' ? 'float' : ($method === 'boolean' ? 'bool' : 'text'));
                    // A cast such as (int) $request->input('n') doesn't type the input: the app
                    // accepts any value and converts it. Only integer(), float() and boolean() do.
                    $readKind = $kind;
                    $loc = $method === 'query' ? 'query' : ($method === 'post' ? 'body' : null);
                    if ($method !== 'header' && $method !== 'get_header' && $method !== 'cookie') {
                        $effectiveKind = ($readKind === 'text' && isset($this->formRequestFields[$key]))
                            ? $this->formRequestFields[$key]
                            : $readKind;
                        $this->recordInputRead($key, $effectiveKind, $loc);
                        if (in_array($effectiveKind, ['int', 'float', 'bool'], true)) {
                            return null;
                        }
                    }
                    if ($kind !== 'text') {
                        return null;
                    }
                    return ['source' => '$request->' . $method . "['" . $key . "']", 'safe_for' => []];
                }
                $this->incomplete[] = ['code' => 'dynamic_key', 'detail' => '$request->' . $method];
                return ['source' => '$request->' . $method, 'safe_for' => []];
            }
            if ($expr->var instanceof Node\Expr\PropertyFetch
                && $expr->var->name instanceof Node\Identifier
                && in_array(strtolower($expr->var->name->toString()), ['query', 'request', 'attributes'], true)
                && $method === 'get'
                && isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_) {
                $bag = strtolower($expr->var->name->toString());
                $key = $args[0]->value->value;
                $loc = $bag === 'query' ? 'query' : ($bag === 'request' ? 'body' : null);
                $this->recordInputRead($key, 'text', $loc);
                return ['source' => '$request->' . $bag . "['" . $key . "']", 'safe_for' => []];
            }
            if ($this->project !== null && $method !== '') {
                $targetClass = $this->resolveCallTargetClass($expr->var);
                if ($targetClass !== null) {
                    $summary = $this->project->findMethodSummary($targetClass, $method);
                    if ($summary !== null) {
                        $t = $this->taintFromSummaryCall($summary, '->' . $expr->name->toString() . '()', $args);
                        if ($t !== null) {
                            return $t;
                        }
                    }
                }
            }
        }

        if ($expr instanceof Node\Expr\StaticCall && $this->project !== null && $expr->class instanceof Node\Name && $expr->name instanceof Node\Identifier) {
            $rawCls = $expr->class->toString();
            $m = strtolower($expr->name->toString());
            $targetClass = $this->resolveStaticTargetClass($rawCls);
            if ($targetClass !== null) {
                $summary = $this->project->findMethodSummary($targetClass, $m);
                if ($summary !== null) {
                    $t = $this->taintFromSummaryCall($summary, $rawCls . '::' . $m . '()', $expr->getArgs());
                    if ($t !== null) {
                        return $t;
                    }
                }
            }
        }

        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            $fname = strtolower($expr->name->toString());
            $args = $expr->getArgs();
            if ($this->project !== null) {
                $resolvedFn = $this->project->resolveFunctionName($expr->name->toString(), $this->file);
                $summary = $this->project->funcSummaries[$resolvedFn] ?? null;
                if ($summary !== null) {
                    $t = $this->taintFromSummaryCall($summary, $expr->name->toString() . '()', $args);
                    if ($t !== null) {
                        return $t;
                    }
                }
            }
            if ($fname === 'file_get_contents' && isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_
                && strtolower($args[0]->value->value) === 'php://input') {
                $this->incomplete[] = ['code' => 'raw_body', 'detail' => 'php://input'];
                return ['source' => 'php://input', 'safe_for' => []];
            }
            if (isset(InjectionAnalysis::SANITIZER_SINKS[$fname]) && isset($args[0])) {
                $safe = InjectionAnalysis::SANITIZER_SINKS[$fname];
                if (in_array('*', $safe, true)) {
                    $kind = $fname === 'intval' ? 'int' : ($fname === 'floatval' ? 'float' : ($fname === 'boolval' ? 'bool' : null));
                    $this->exprTaint($args[0]->value, $kind);
                    return null;
                }
                $inner = $this->exprTaint($args[0]->value);
                if ($inner === null) {
                    return null;
                }
                $inner['safe_for'] = array_values(array_unique(array_merge($inner['safe_for'], $safe)));
                return $inner;
            }
            // Any other function wrapping tainted args propagates taint.
            foreach ($args as $arg) {
                $inner = $this->exprTaint($arg->value);
                if ($inner !== null) {
                    return $inner;
                }
            }
        }

        if ($expr instanceof Node\Expr\BinaryOp\Concat) {
            return $this->exprTaint($expr->left) ?? $this->exprTaint($expr->right);
        }

        if ($expr instanceof Node\Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Expr) {
                    $t = $this->exprTaint($part);
                    if ($t !== null) {
                        return $t;
                    }
                }
            }
        }

        if ($expr instanceof Node\Expr\Ternary) {
            return ($expr->if !== null ? $this->exprTaint($expr->if) : $this->exprTaint($expr->cond))
                ?? $this->exprTaint($expr->else);
        }

        if ($expr instanceof Node\Expr\BinaryOp\Coalesce) {
            return $this->exprTaint($expr->left) ?? $this->exprTaint($expr->right);
        }

        return null;
    }

    private function recordIfTainted(string $sink, string $call, Node\Expr $expr, int $line): void
    {
        $taint = $this->exprTaint($expr);
        if ($taint === null) {
            return;
        }
        $this->recordFinding($sink, $call, $taint, $line);
    }

    private function recordFinding(string $sink, string $call, array $taint, int $line): void
    {
        if (in_array($sink, $taint['safe_for'], true) || in_array('*', $taint['safe_for'], true)) {
            return;
        }
        if ($this->summaryMode && isset($taint['param_index'])) {
            $this->paramSinkHits[] = [
                'sink' => $sink,
                'call' => $call,
                'param_index' => (int) $taint['param_index'],
            ];
            return;
        }
        $key = $line . '|' . $sink . '|' . $call . '|' . $taint['source'];
        $this->findings[$key] = [
            'file' => $this->file,
            'line' => $line,
            'function' => $this->function,
            'sink' => $sink,
            'call' => $call,
            'source' => $taint['source'],
            'confidence' => strpos($taint['source'], '[') !== false ? 'high' : 'medium',
        ];
    }

    /**
     * @param array<string, mixed> $summary
     * @param array<int, Node\Arg> $args
     */
    private function applySummaryCallSinks(array $summary, string $callLabel, array $args, int $line): void
    {
        foreach ($summary['inputs'] ?? [] as $inpName => $inpKind) {
            $this->mergeInput((string) $inpName, (string) $inpKind);
        }
        foreach ($summary['param_sinks'] ?? [] as $paramIdx => $sinks) {
            if (!isset($args[(int) $paramIdx])) {
                continue;
            }
            foreach ($sinks as $edge) {
                $this->recordIfTainted((string) $edge['sink'], $callLabel . ' -> ' . (string) $edge['call'], $args[(int) $paramIdx]->value, $line);
            }
        }
    }

    /**
     * @param array<string, mixed> $summary
     * @param array<int, Node\Arg> $args
     * @return array{source:string, safe_for:array<int, string>, param_index?:int}|null
     */
    private function taintFromSummaryCall(array $summary, string $callLabel, array $args): ?array
    {
        foreach ($summary['inputs'] ?? [] as $inpName => $inpKind) {
            $this->mergeInput((string) $inpName, (string) $inpKind);
        }
        foreach ($summary['return_params'] ?? [] as $idx) {
            if (isset($args[(int) $idx])) {
                $argTaint = $this->exprTaint($args[(int) $idx]->value);
                if ($argTaint !== null) {
                    return $argTaint;
                }
            }
        }
        if (!empty($summary['returns_taint'])) {
            return ['source' => $callLabel, 'safe_for' => []];
        }
        return null;
    }

    private function resolveCallTargetClass(Node\Expr $var): ?string
    {
        if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
            if ($var->name === 'this') {
                return $this->currentClass;
            }
            return $this->varClasses[$var->name] ?? null;
        }
        return null;
    }

    private function resolveStaticTargetClass(string $rawClass): ?string
    {
        $lower = strtolower($rawClass);
        if ($lower === 'self' || $lower === 'static') {
            return $this->currentClass;
        }
        if ($lower === 'parent' && $this->project !== null && $this->currentClass !== null) {
            $meta = $this->project->classes[strtolower($this->currentClass)] ?? null;
            if ($meta !== null && ($meta['extends'] ?? null) !== null) {
                return $this->project->resolveClassName((string) $meta['extends'], (string) $meta['file']);
            }
            return null;
        }
        return $this->project !== null ? $this->project->resolveClassName($rawClass, $this->file) : null;
    }

    /**
     * @param array<string, string> $rules
     */
    private function applyFormRequestSchema(array $rules): void
    {
        foreach ($rules as $field => $kind) {
            $this->formRequestFields[$field] = $kind;
            if (strpos($field, '.') !== false) {
                $parts = explode('.', $field);
                $top = $parts[0];
                $sub = implode('.', array_slice($parts, 1));
                $this->nestedKeys[$top] = array_values(array_unique(array_merge($this->nestedKeys[$top] ?? [], [$sub])));
                $this->mergeInput($top, 'text');
            } else {
                $this->mergeInput($field, $kind);
            }
        }
    }

    /**
     * Record the keys of $request->only(['a', 'b']) or ->only('a', 'b'). False when any key isn't
     * a literal, so the caller can mark the schema incomplete.
     *
     * @param array<int, Node\Arg> $args
     */
    private function recordKeyList(array $args): bool
    {
        $values = $args[0]->value instanceof Node\Expr\Array_
            ? array_map(static function ($item) { return $item === null ? null : $item->value; }, $args[0]->value->items)
            : array_map(static function (Node\Arg $arg) { return $arg->value; }, $args);
        foreach ($values as $value) {
            if (!$value instanceof Node\Scalar\String_) {
                return false;
            }
        }
        foreach ($values as $value) {
            $this->recordInputRead($value->value, 'text', null);
        }
        return true;
    }

    private function recordInputRead(string $name, string $kind, ?string $location): void
    {
        $this->mergeInput($name, $kind);
        if ($location === 'query' || $location === 'body') {
            $existing = $this->locationTypes[$location][$name] ?? $kind;
            $this->locationTypes[$location][$name] = $existing === $kind ? $kind : 'text';
        }
    }

    private function mergeInput(string $name, string $kind): void
    {
        $existing = $this->inputTypes[$name] ?? $kind;
        $this->inputTypes[$name] = $existing === $kind ? $kind : 'text';
    }

    private function extractValidationRules(Node\Expr\Array_ $rules): void
    {
        foreach ($rules->items as $item) {
            if ($item === null || !$item->key instanceof Node\Scalar\String_) {
                continue;
            }
            $field = $item->key->value;
            $ruleText = '';
            if ($item->value instanceof Node\Scalar\String_) {
                $ruleText = strtolower($item->value->value);
            } elseif ($item->value instanceof Node\Expr\Array_) {
                $parts = [];
                foreach ($item->value->items as $sub) {
                    if ($sub !== null && $sub->value instanceof Node\Scalar\String_) {
                        $parts[] = strtolower($sub->value->value);
                    }
                }
                $ruleText = implode('|', $parts);
            }
            $kind = 'text';
            if (preg_match('/\b(int|integer)\b/', $ruleText) === 1) {
                $kind = 'int';
            } elseif (preg_match('/\b(numeric|decimal)\b/', $ruleText) === 1) {
                $kind = 'float';
            } elseif (preg_match('/\b(bool|boolean)\b/', $ruleText) === 1) {
                $kind = 'bool';
            } elseif (preg_match('/\buuid\b/', $ruleText) === 1) {
                $kind = 'uuid';
            }
            $this->mergeInput($field, $kind);
        }
    }

    private function isRequestObject(Node\Expr $var): bool
    {
        if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
            return in_array($var->name, $this->requestVarNames, true)
                || in_array(strtolower($var->name), ['request', 'req'], true);
        }
        return false;
    }

    private static function phpTypeToInputKind(string $type): string
    {
        if ($type === 'int') {
            return 'int';
        }
        if ($type === 'float') {
            return 'float';
        }
        if ($type === 'bool') {
            return 'bool';
        }
        return 'text';
    }
}
