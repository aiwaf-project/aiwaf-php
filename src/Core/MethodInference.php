<?php

namespace AIWAF\Core;

use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Best-effort HTTP method inference from PHP controller/handler AST and route path hints.
 * Mirrors Python's aiwaf.core.source_methods.
 */
final class MethodInference
{
    public const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

    public const ROUTE_HINT_POST_TOKENS = [
        'login', 'signin', 'upload', 'create', 'edit', 'update', 'delete', 'submit', 'save', 'add', 'post',
    ];

    /**
     * Infer POST hint from URL path tokens when no explicit method declaration exists.
     *
     * @return array<int, string>
     */
    public static function hintedMethodsFromPath(string $path): array
    {
        $segments = array_filter(explode('/', strtolower(trim($path, '/'))));
        foreach ($segments as $seg) {
            foreach (preg_split('/[-_]/', $seg) ?: [] as $tok) {
                if (in_array($tok, self::ROUTE_HINT_POST_TOKENS, true)) {
                    return ['POST'];
                }
            }
        }
        return [];
    }

    /**
     * Infer HTTP methods from a PHP function/method parameter list, body statements, and PHP 8 attributes.
     *
     * @param array<int, Node\Param> $params
     * @param array<int, Node> $stmts
     * @param array<int, Node\AttributeGroup> $attrGroups
     * @return array<int, string>
     */
    public static function inferFromAst(array $params, array $stmts, array $attrGroups = []): array
    {
        $methods = [];

        // 1. Check PHP 8 route attributes (#[Route(..., methods: ['POST'])], #[Post], etc.)
        foreach ($attrGroups as $group) {
            foreach ($group->attrs as $attr) {
                $attrName = strtoupper($attr->name->getLast());
                if (in_array($attrName, self::HTTP_METHODS, true)) {
                    $methods[] = $attrName;
                }
                if ($attrName === 'ROUTE') {
                    foreach ($attr->args as $arg) {
                        if ($arg->name && strtolower($arg->name->toString()) === 'methods') {
                            $methods = array_merge($methods, self::extractLiteralMethods($arg->value));
                        }
                    }
                }
            }
        }

        if ($methods !== []) {
            $methods = array_values(array_unique($methods));
            sort($methods);
            return $methods;
        }

        // 2. Check parameter type hints (FormRequest implies body submission -> POST)
        $requestVars = ['request', 'req'];
        foreach ($params as $param) {
            if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                $vName = $param->var->name;
                $typeRaw = $param->type instanceof Node\Name ? $param->type->getLast() : '';
                if ($typeRaw !== '' && stripos($typeRaw, 'Request') !== false) {
                    $requestVars[] = $vName;
                }
                if ($typeRaw !== '' && stripos($typeRaw, 'FormRequest') !== false) {
                    $methods[] = 'POST';
                }
            }
        }

        $finder = new NodeFinder();

        // 3. Method checks ($request->isMethod('POST'), $_SERVER['REQUEST_METHOD'] === 'PUT', etc.)
        // A handler that branches on the method serves more than that method; the usual other
        // branch renders the page, so GET is added alongside.
        $branchesOnMethod = false;
        foreach ($finder->findInstanceOf($stmts, Node\Expr\MethodCall::class) as $call) {
            $mName = $call->name instanceof Node\Identifier ? strtolower($call->name->toString()) : '';
            $args = $call->getArgs();
            if ($mName === 'ismethod' && isset($args[0])) {
                $checked = self::extractLiteralMethods($args[0]->value);
                $branchesOnMethod = $branchesOnMethod || $checked !== [];
                $methods = array_merge($methods, $checked);
            }
            // Only reads on the request count: $client->post() or $storage->file() say nothing.
            if (!self::isRequestReceiver($call->var, $requestVars)) {
                continue;
            }
            if (in_array($mName, ['post', 'getcontent', 'file'], true)) {
                $methods[] = 'POST';
            }
            if (in_array($mName, ['query'], true)) {
                $methods[] = 'GET';
            }
        }

        foreach ($finder->findInstanceOf($stmts, Node\Expr\BinaryOp::class) as $bin) {
            if ($bin instanceof Node\Expr\BinaryOp\Identical || $bin instanceof Node\Expr\BinaryOp\Equal) {
                $checked = array_merge(
                    self::methodsFromMethodComparison($bin->left, $bin->right),
                    self::methodsFromMethodComparison($bin->right, $bin->left)
                );
                $branchesOnMethod = $branchesOnMethod || $checked !== [];
                $methods = array_merge($methods, $checked);
            }
        }
        if ($branchesOnMethod) {
            $methods[] = 'GET';
        }

        // 4. Payload reads ($_POST, $_FILES, php://input, $request->request->...)
        $readsGet = false;
        foreach ($finder->findInstanceOf($stmts, Node\Expr\ArrayDimFetch::class) as $fetch) {
            if ($fetch->var instanceof Node\Expr\Variable && is_string($fetch->var->name)) {
                if (in_array($fetch->var->name, ['_POST', '_FILES'], true)) {
                    $methods[] = 'POST';
                } elseif ($fetch->var->name === '_GET') {
                    $readsGet = true;
                }
            }
        }
        foreach ($finder->findInstanceOf($stmts, Node\Expr\FuncCall::class) as $fc) {
            $fn = $fc->name instanceof Node\Name ? strtolower($fc->name->toString()) : '';
            $args = $fc->getArgs();
            if ($fn === 'file_get_contents' && isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_
                && strtolower($args[0]->value->value) === 'php://input') {
                $methods[] = 'POST';
            }
        }

        // Query reads alone mean GET; next to a body read they are just URL parameters on a POST.
        if ($readsGet && $methods === []) {
            $methods[] = 'GET';
        }

        $methods = array_values(array_unique(array_filter($methods, static function (string $m): bool {
            return in_array($m, self::HTTP_METHODS, true);
        })));
        sort($methods);
        return $methods;
    }

    /**
     * Whether a method call's receiver is the request: a request parameter ($request, or one
     * typed *Request), $this->request, or the request() helper.
     *
     * @param array<int, string> $requestVars
     */
    private static function isRequestReceiver(Node $receiver, array $requestVars): bool
    {
        if ($receiver instanceof Node\Expr\Variable && is_string($receiver->name)) {
            return in_array($receiver->name, $requestVars, true);
        }
        if ($receiver instanceof Node\Expr\PropertyFetch && $receiver->name instanceof Node\Identifier) {
            return strtolower($receiver->name->toString()) === 'request';
        }
        if ($receiver instanceof Node\Expr\FuncCall && $receiver->name instanceof Node\Name) {
            return strtolower($receiver->name->toString()) === 'request';
        }
        return false;
    }

    /**
     * @return array<int, string>
     */
    private static function extractLiteralMethods(Node $node): array
    {
        if ($node instanceof Node\Scalar\String_) {
            $upper = strtoupper(trim($node->value));
            return in_array($upper, self::HTTP_METHODS, true) ? [$upper] : [];
        }
        if ($node instanceof Node\Expr\Array_) {
            $out = [];
            foreach ($node->items as $item) {
                if ($item !== null && $item->value instanceof Node\Scalar\String_) {
                    $upper = strtoupper(trim($item->value->value));
                    if (in_array($upper, self::HTTP_METHODS, true)) {
                        $out[] = $upper;
                    }
                }
            }
            return $out;
        }
        return [];
    }

    /**
     * @return array<int, string>
     */
    private static function methodsFromMethodComparison(Node $left, Node $right): array
    {
        $isReqMethod = false;
        if ($left instanceof Node\Expr\ArrayDimFetch
            && $left->var instanceof Node\Expr\Variable
            && $left->var->name === '_SERVER'
            && $left->dim instanceof Node\Scalar\String_
            && strtoupper($left->dim->value) === 'REQUEST_METHOD') {
            $isReqMethod = true;
        } elseif ($left instanceof Node\Expr\MethodCall
            && $left->name instanceof Node\Identifier
            && in_array(strtolower($left->name->toString()), ['method', 'getmethod'], true)) {
            $isReqMethod = true;
        }
        if (!$isReqMethod) {
            return [];
        }
        return self::extractLiteralMethods($right);
    }
}
