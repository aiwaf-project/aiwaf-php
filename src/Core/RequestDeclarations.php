<?php

namespace AIWAF\Core;

use PhpParser\Node;
use PhpParser\NodeFinder;

/**
 * Extracts declared request media types and body limits from controller/view AST without executing user code.
 * Mirrors Python's aiwaf.core.request_declarations.
 */
final class RequestDeclarations
{
    public const BODY_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    /**
     * @param array<int, Node\Param> $params
     * @param array<int, Node> $stmts
     * @param array<int, string> $methods
     * @param array<string, mixed> $routeMeta
     * @return array<int, array<string, mixed>>
     */
    public static function extractFromAst(array $params, array $stmts, array $methods = ['POST'], array $routeMeta = []): array
    {
        $bodyMethods = array_values(array_intersect(array_map('strtoupper', $methods), self::BODY_METHODS));
        sort($bodyMethods);
        if ($bodyMethods === []) {
            return [];
        }

        $mediaTypes = [];
        $mediaSource = null;
        $maxBodyBytes = null;
        $limitSource = null;

        // Check declared metadata / docblock / FormRequest
        if (!empty($routeMeta['media_types']) && is_array($routeMeta['media_types'])) {
            foreach ($routeMeta['media_types'] as $mt) {
                if (is_string($mt) && self::isValidMediaType($mt)) {
                    $mediaTypes[] = strtolower($mt);
                    $mediaSource = $mediaSource ?? 'declared';
                }
            }
        }
        if (isset($routeMeta['max_body_bytes']) && is_numeric($routeMeta['max_body_bytes'])) {
            $maxBodyBytes = (int) $routeMeta['max_body_bytes'];
            $limitSource = 'declared';
        }

        $finder = new NodeFinder();

        // Check Symfony/Laravel Request payload indicators in AST
        foreach ($params as $param) {
            $typeRaw = $param->type instanceof Node\Name ? $param->type->getLast() : '';
            if ($typeRaw !== '' && stripos($typeRaw, 'FormRequest') !== false) {
                $mediaTypes[] = 'application/json';
                $mediaTypes[] = 'application/x-www-form-urlencoded';
                $mediaSource = $mediaSource ?? 'form_request';
            }
        }

        foreach ($finder->findInstanceOf($stmts, Node\Expr\FuncCall::class) as $fc) {
            $fn = $fc->name instanceof Node\Name ? strtolower($fc->name->toString()) : '';
            $args = $fc->getArgs();
            if ($fn === 'json_decode' && isset($args[0])) {
                $rawArg = $args[0]->value;
                if (($rawArg instanceof Node\Expr\FuncCall
                        && $rawArg->name instanceof Node\Name
                        && strtolower($rawArg->name->toString()) === 'file_get_contents')
                    || ($rawArg instanceof Node\Expr\MethodCall
                        && $rawArg->name instanceof Node\Identifier
                        && strtolower($rawArg->name->toString()) === 'getcontent')) {
                    $mediaTypes[] = 'application/json';
                    $mediaSource = $mediaSource ?? 'php_ast_json';
                }
            }
        }

        foreach ($finder->findInstanceOf($stmts, Node\Expr\MethodCall::class) as $mc) {
            $m = $mc->name instanceof Node\Identifier ? strtolower($mc->name->toString()) : '';
            if (in_array($m, ['json', 'getpayload', 'toArray'], true)) {
                $mediaTypes[] = 'application/json';
                $mediaSource = $mediaSource ?? 'php_ast_request';
            } elseif (in_array($m, ['file', 'files', 'hasfile'], true)) {
                $mediaTypes[] = 'multipart/form-data';
                $mediaSource = $mediaSource ?? 'php_ast_upload';
            } elseif ($m === 'post') {
                $mediaTypes[] = 'application/x-www-form-urlencoded';
                $mediaSource = $mediaSource ?? 'php_ast_form';
            }
        }

        foreach ($finder->findInstanceOf($stmts, Node\Expr\ArrayDimFetch::class) as $fetch) {
            if ($fetch->var instanceof Node\Expr\Variable && is_string($fetch->var->name)) {
                if ($fetch->var->name === '_FILES') {
                    $mediaTypes[] = 'multipart/form-data';
                    $mediaSource = $mediaSource ?? 'php_ast_files';
                } elseif ($fetch->var->name === '_POST') {
                    $mediaTypes[] = 'application/x-www-form-urlencoded';
                    $mediaSource = $mediaSource ?? 'php_ast_post';
                }
            }
        }

        $mediaTypes = array_values(array_unique(array_filter($mediaTypes, [self::class, 'isValidMediaType'])));
        sort($mediaTypes);

        $rows = [];
        foreach ($bodyMethods as $m) {
            $rows[] = [
                'method' => $m,
                'media_types' => $mediaTypes !== [] ? $mediaTypes : null,
                'media_types_source' => $mediaTypes !== [] ? $mediaSource : null,
                'max_body_bytes' => $maxBodyBytes,
                'max_body_bytes_source' => $limitSource,
            ];
        }
        return $rows;
    }

    public static function isValidMediaType(string $value): bool
    {
        if (strlen($value) > 127) {
            return false;
        }
        return preg_match('/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i', trim($value)) === 1;
    }
}
