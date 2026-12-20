<?php

namespace AIWAF\Core;

use PhpParser\Node;

/**
 * Cross-file PHP AST symbol index capturing namespaces, imports, class inheritance,
 * Laravel FormRequest validation schemas, and inter-procedural taint/input summaries.
 */
final class ProjectIndex
{
    /** @var array<string, array<string, mixed>> file => ['namespace' => string, 'uses' => array<string, string>] */
    public array $fileImports = [];

    /** @var array<string, array<string, mixed>> lower(fqcn) => class metadata */
    public array $classes = [];

    /** @var array<string, string> lower(shortName) => lower(fqcn) (only when unambiguous or latest) */
    public array $shortClassMap = [];

    /** @var array<string, array<string, mixed>> lower(funcFqcnOrShort) => function metadata */
    public array $functions = [];

    /** @var array<string, array<string, string>> lower(fqcnOrShort) => [field => kind] */
    public array $formRequestSchemas = [];
    /** @var array<string, array<string, string>> Symfony DTO class => field kinds */
    public array $symfonyDtoSchemas = [];
    /** @var array<string, array<string, string>> Symfony AbstractType class => field kinds */
    public array $symfonyFormSchemas = [];

    /** @var array<string, array<string, mixed>> lower(funcKey) => summary */
    public array $funcSummaries = [];

    /** @var array<string, array<string, mixed>> lower(classFqcn::method) => summary */
    public array $methodSummaries = [];

    /**
     * @param array<int, array{file:string, stmts:array<int, Node>}> $parsedFiles
     */
    public static function build(array $parsedFiles): self
    {
        $index = new self();

        foreach ($parsedFiles as $entry) {
            $index->collectFileDeclarations($entry['file'], $entry['stmts']);
        }

        $index->computeSummaries();
        return $index;
    }

    public function resolveClassName(string $name, string $file): string
    {
        $trimmed = ltrim($name, '\\');
        if ($trimmed === '') {
            return '';
        }

        $meta = $this->fileImports[$file] ?? ['namespace' => '', 'uses' => []];
        $uses = $meta['uses'];
        $ns = $meta['namespace'];

        if (strpos($name, '\\') === 0) {
            return strtolower($trimmed);
        }

        $parts = explode('\\', $trimmed);
        $first = strtolower($parts[0]);
        if (isset($uses[$first])) {
            $resolved = $uses[$first];
            if (count($parts) > 1) {
                $resolved .= '\\' . implode('\\', array_slice($parts, 1));
            }
            return strtolower($resolved);
        }

        if ($ns !== '') {
            $candidate = strtolower($ns . '\\' . $trimmed);
            if (isset($this->classes[$candidate])) {
                return $candidate;
            }
        }

        $lower = strtolower($trimmed);
        if (isset($this->classes[$lower])) {
            return $lower;
        }
        if (isset($this->shortClassMap[$lower])) {
            return $this->shortClassMap[$lower];
        }

        return $lower;
    }

    public function resolveFunctionName(string $name, string $file): string
    {
        $trimmed = ltrim($name, '\\');
        $lower = strtolower($trimmed);
        $meta = $this->fileImports[$file] ?? ['namespace' => '', 'uses' => []];

        if (strpos($name, '\\') !== 0 && $meta['namespace'] !== '') {
            $namespaced = strtolower($meta['namespace'] . '\\' . $trimmed);
            if (isset($this->functions[$namespaced])) {
                return $namespaced;
            }
        }

        return $lower;
    }

    /**
     * Resolve method summary walking inheritance chain (`extends`).
     *
     * @return array<string, mixed>|null
     */
    public function findMethodSummary(?string $classFqcn, string $methodName): ?array
    {
        $mLower = strtolower($methodName);
        if ($classFqcn === null || $classFqcn === '') {
            return null;
        }

        $cls = strtolower(ltrim($classFqcn, '\\'));
        if (!isset($this->classes[$cls]) && isset($this->shortClassMap[$cls])) {
            $cls = $this->shortClassMap[$cls];
        }

        $visited = [];
        while ($cls !== '' && !isset($visited[$cls])) {
            $visited[$cls] = true;
            $key = $cls . '::' . $mLower;
            if (isset($this->methodSummaries[$key])) {
                return $this->methodSummaries[$key];
            }
            $clsMeta = $this->classes[$cls] ?? null;
            if ($clsMeta === null || ($clsMeta['extends'] ?? null) === null) {
                break;
            }
            $parentRaw = (string) $clsMeta['extends'];
            $parentFile = (string) $clsMeta['file'];
            $cls = $this->resolveClassName($parentRaw, $parentFile);
        }

        return null;
    }

    /**
     * Resolve FormRequest schema for a parameter type name.
     *
     * @return array<string, string>|null
     */
    public function getFormRequestSchema(string $typeName, string $file): ?array
    {
        $resolved = $this->resolveClassName($typeName, $file);
        if (isset($this->formRequestSchemas[$resolved])) {
            return $this->formRequestSchemas[$resolved];
        }
        $short = strtolower((string) substr((string) strrchr('\\' . ltrim($typeName, '\\'), '\\'), 1));
        if ($short !== '' && isset($this->shortClassMap[$short])) {
            $fqcn = $this->shortClassMap[$short];
            if (isset($this->formRequestSchemas[$fqcn])) {
                return $this->formRequestSchemas[$fqcn];
            }
        }
        return null;
    }

    /** @return array<string, string>|null */
    public function getSymfonyDtoSchema(string $typeName, string $file): ?array
    {
        $resolved = $this->resolveClassName($typeName, $file);
        return $this->symfonyDtoSchemas[$resolved] ?? null;
    }

    /** @return array<string, string>|null */
    public function getSymfonyFormSchema(string $typeName, string $file): ?array
    {
        return $this->symfonyFormSchemas[$this->resolveClassName($typeName, $file)] ?? null;
    }

    /**
     * @param array<int, Node> $stmts
     */
    private function collectFileDeclarations(string $file, array $stmts): void
    {
        $this->fileImports[$file] = ['namespace' => '', 'uses' => []];
        $this->walkDeclarations($file, $stmts, '');
    }

    /**
     * @param array<int, Node> $nodes
     */
    private function walkDeclarations(string $file, array $nodes, string $namespace): void
    {
        foreach ($nodes as $node) {
            if ($node instanceof Node\Stmt\Namespace_) {
                $ns = $node->name ? $node->name->toString() : '';
                $this->fileImports[$file]['namespace'] = $ns;
                $this->walkDeclarations($file, $node->stmts ?? [], $ns);
                continue;
            }

            if ($node instanceof Node\Stmt\Use_) {
                foreach ($node->uses as $use) {
                    $full = $use->name->toString();
                    $alias = $use->alias ? $use->alias->toString() : $use->name->getLast();
                    $this->fileImports[$file]['uses'][strtolower($alias)] = $full;
                }
                continue;
            }

            if ($node instanceof Node\Stmt\Class_) {
                if (!$node->name) {
                    continue;
                }
                $short = $node->name->toString();
                $fqcn = $namespace !== '' ? $namespace . '\\' . $short : $short;
                $clsKey = strtolower($fqcn);
                $extends = $node->extends ? $node->extends->toString() : null;

                $methods = [];
                $formRequestRules = null;
                $dtoFields = [];
                $formFields = [];
                $looksLikeFormRequest = ($extends !== null && stripos($extends, 'FormRequest') !== false)
                    || substr($short, -7) === 'Request';

                foreach ($node->stmts as $member) {
                    if ($member instanceof Node\Stmt\Property) {
                        foreach ($member->props as $property) {
                            $dtoFields[$property->name->toString()] = self::symfonyFieldKind($member->type, $member->attrGroups);
                        }
                    }
                    if ($member instanceof Node\Stmt\ClassMethod) {
                        $mName = $member->name->toString();
                        $mKey = strtolower($mName);
                        $methods[$mKey] = [
                            'file' => $file,
                            'class' => $fqcn,
                            'name' => $mName,
                            'params' => $member->params,
                            'stmts' => $member->stmts ?? [],
                        ];
                        if ($mKey === '__construct') {
                            foreach ($member->params as $param) {
                                if ($param->flags !== 0 && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                                    $dtoFields[$param->var->name] = self::symfonyFieldKind($param->type, $param->attrGroups);
                                }
                            }
                        }
                        if ($mKey === 'rules' && $looksLikeFormRequest) {
                            $extracted = self::extractFormRequestRulesFromMethod($member);
                            if ($extracted !== []) {
                                $formRequestRules = $extracted;
                            }
                        }
                        if ($mKey === 'buildform' && $extends !== null && str_ends_with(strtolower($extends), 'abstracttype')) {
                            $formFields = self::extractSymfonyFormFields($member);
                        }
                    }
                }

                $this->classes[$clsKey] = [
                    'file' => $file,
                    'fqcn' => $fqcn,
                    'short' => $short,
                    'extends' => $extends,
                    'methods' => $methods,
                ];
                $this->shortClassMap[strtolower($short)] = $clsKey;
                if ($formRequestRules !== null) {
                    $this->formRequestSchemas[$clsKey] = $formRequestRules;
                }
                if ($dtoFields !== []) {
                    $this->symfonyDtoSchemas[$clsKey] = $dtoFields;
                }
                if ($formFields !== []) {
                    $this->symfonyFormSchemas[$clsKey] = $formFields;
                }
                continue;
            }

            if ($node instanceof Node\Stmt\Function_) {
                $short = $node->name->toString();
                $fqcn = $namespace !== '' ? $namespace . '\\' . $short : $short;
                $key = strtolower($fqcn);
                $this->functions[$key] = [
                    'file' => $file,
                    'name' => $fqcn,
                    'params' => $node->params,
                    'stmts' => $node->stmts,
                ];
                if ($namespace !== '' && !isset($this->functions[strtolower($short)])) {
                    $this->functions[strtolower($short)] = $this->functions[$key];
                }
            }
        }
    }

    /** @param array<int, Node\AttributeGroup> $attrs */
    private static function symfonyFieldKind(?Node $type, array $attrs): string
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }
        $raw = $type instanceof Node\Identifier || $type instanceof Node\Name ? strtolower($type->toString()) : '';
        $kind = match ($raw) {
            'int', 'integer' => 'int',
            'float', 'double' => 'float',
            'bool', 'boolean' => 'bool',
            default => str_ends_with($raw, 'uuid') ? 'uuid' : 'text',
        };
        foreach ($attrs as $group) {
            foreach ($group->attrs as $attr) {
                $constraint = strtolower($attr->name->getLast());
                if ($constraint === 'uuid') {
                    $kind = 'uuid';
                } elseif ($constraint === 'type' && isset($attr->args[0]) && $attr->args[0]->value instanceof Node\Scalar\String_) {
                    $kind = match (strtolower($attr->args[0]->value->value)) {
                        'int', 'integer' => 'int',
                        'float', 'double', 'numeric' => 'float',
                        'bool', 'boolean' => 'bool',
                        default => 'text',
                    };
                }
            }
        }
        return $kind;
    }

    /** @return array<string, string> */
    private static function extractSymfonyFormFields(Node\Stmt\ClassMethod $method): array
    {
        $fields = [];
        $finder = new \PhpParser\NodeFinder();
        foreach ($finder->findInstanceOf($method->stmts ?? [], Node\Expr\MethodCall::class) as $call) {
            if (!$call->name instanceof Node\Identifier || strtolower($call->name->toString()) !== 'add') {
                continue;
            }
            $args = $call->getArgs();
            if (!isset($args[0]) || !$args[0]->value instanceof Node\Scalar\String_) {
                continue;
            }
            $field = $args[0]->value->value;
            $type = isset($args[1]) && $args[1]->value instanceof Node\Expr\ClassConstFetch && $args[1]->value->class instanceof Node\Name
                ? strtolower($args[1]->value->class->getLast()) : '';
            $fields[$field] = match ($type) {
                'integertype' => 'int',
                'numbertype', 'moneytype', 'percenttype' => 'float',
                'checkboxtype' => 'bool',
                'uuidtype' => 'uuid',
                default => 'text',
            };
        }
        return $fields;
    }

    /**
     * @return array<string, string>
     */
    private static function extractFormRequestRulesFromMethod(Node\Stmt\ClassMethod $method): array
    {
        $stmts = $method->stmts ?? [];
        $varArrays = [];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Expression
                && $stmt->expr instanceof Node\Expr\Assign
                && $stmt->expr->var instanceof Node\Expr\Variable
                && is_string($stmt->expr->var->name)
                && $stmt->expr->expr instanceof Node\Expr\Array_) {
                $varArrays[$stmt->expr->var->name] = self::parseRuleArray($stmt->expr->expr);
            }
            if ($stmt instanceof Node\Stmt\Return_ && $stmt->expr !== null) {
                if ($stmt->expr instanceof Node\Expr\Array_) {
                    return self::parseRuleArray($stmt->expr);
                }
                if ($stmt->expr instanceof Node\Expr\Variable && is_string($stmt->expr->name)
                    && isset($varArrays[$stmt->expr->name])) {
                    return $varArrays[$stmt->expr->name];
                }
            }
        }
        return [];
    }

    /**
     * @return array<string, string>
     */
    private static function parseRuleArray(Node\Expr\Array_ $arr): array
    {
        $rules = [];
        foreach ($arr->items as $item) {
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
            $rules[$field] = self::classifyLaravelRule($ruleText);
        }
        return $rules;
    }

    public static function classifyLaravelRule(string $ruleText): string
    {
        if (preg_match('/\b(int|integer)\b/', $ruleText) === 1) {
            return 'int';
        }
        if (preg_match('/\b(numeric|decimal|float)\b/', $ruleText) === 1) {
            return 'float';
        }
        if (preg_match('/\b(bool|boolean|accepted)\b/', $ruleText) === 1) {
            return 'bool';
        }
        if (preg_match('/\buuid\b/', $ruleText) === 1) {
            return 'uuid';
        }
        return 'text';
    }

    private function computeSummaries(): void
    {
        // Two passes resolve multi-hop helper -> helper -> sink and return-value propagation.
        for ($pass = 0; $pass < 2; $pass++) {
            foreach ($this->functions as $key => $fn) {
                $analyzer = new ScopeAnalyzer(
                    (string) $fn['file'],
                    (string) $fn['name'],
                    $fn['params'],
                    $fn['stmts'],
                    $this,
                    null,
                    true
                );
                $this->funcSummaries[$key] = $analyzer->summarize();
            }

            foreach ($this->classes as $clsKey => $clsMeta) {
                foreach ($clsMeta['methods'] as $mKey => $methodMeta) {
                    $analyzer = new ScopeAnalyzer(
                        (string) $methodMeta['file'],
                        $clsMeta['fqcn'] . '::' . $methodMeta['name'],
                        $methodMeta['params'],
                        $methodMeta['stmts'],
                        $this,
                        $clsMeta['fqcn'],
                        true
                    );
                    $this->methodSummaries[$clsKey . '::' . $mKey] = $analyzer->summarize();
                }
            }
        }
    }
}
