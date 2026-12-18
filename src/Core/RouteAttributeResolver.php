<?php

namespace AIWAF\Core;

use AIWAF\Attributes\AiwafExcept;
use AIWAF\Attributes\AiwafExempt;
use AIWAF\Attributes\AiwafOnly;
use AIWAF\Attributes\AiwafRateLimit;
use AIWAF\Attributes\AiwafRequire;
use ReflectionClass;
use ReflectionFunction;
use ReflectionFunctionAbstract;
use ReflectionMethod;

/**
 * Resolves per-route PHP 8 attributes (#[AiwafExempt], #[AiwafRateLimit], #[AiwafOnly], #[AiwafExcept])
 * and docblock annotation equivalents (@aiwaf-exempt, @aiwaf-rate-limit, etc.) for framework controllers.
 */
final class RouteAttributeResolver
{
    /**
     * @param mixed $controller Controller spec ("Class::method", "Class@method", [$obj, "method"], Closure, callable)
     * @return array{exempt:bool, exempt_reason:?string, rate_limit:?array<string, int>, only:?array<int, string>, except:array<int, string>, require:array<int, string>}
     */
    public static function resolveController($controller): array
    {
        $result = [
            'exempt' => false,
            'exempt_reason' => null,
            'rate_limit' => null,
            'only' => null,
            'except' => [],
            'require' => [],
        ];

        $classRef = null;
        $funcRef = null;

        try {
            if (is_string($controller)) {
                if (strpos($controller, '::') !== false) {
                    [$cls, $method] = explode('::', $controller, 2);
                } elseif (strpos($controller, '@') !== false) {
                    [$cls, $method] = explode('@', $controller, 2);
                } elseif (class_exists($controller)) {
                    $cls = $controller;
                    $method = '__invoke';
                } elseif (function_exists($controller)) {
                    $funcRef = new ReflectionFunction($controller);
                    $cls = null;
                    $method = null;
                } else {
                    return $result;
                }

                if (isset($cls, $method) && class_exists($cls)) {
                    $classRef = new ReflectionClass($cls);
                    if ($classRef->hasMethod($method)) {
                        $funcRef = $classRef->getMethod($method);
                    }
                }
            } elseif (is_array($controller) && count($controller) === 2) {
                $target = $controller[0];
                $method = (string) $controller[1];
                if (is_object($target) || (is_string($target) && class_exists($target))) {
                    $classRef = new ReflectionClass($target);
                    if ($classRef->hasMethod($method)) {
                        $funcRef = $classRef->getMethod($method);
                    }
                }
            } elseif ($controller instanceof \Closure) {
                $funcRef = new ReflectionFunction($controller);
            } elseif (is_object($controller) && method_exists($controller, '__invoke')) {
                $classRef = new ReflectionClass($controller);
                $funcRef = $classRef->getMethod('__invoke');
            }
        } catch (\Throwable $e) {
            return $result;
        }

        if ($classRef !== null) {
            self::applyFromReflector($classRef, $result);
        }
        if ($funcRef !== null) {
            self::applyFromReflector($funcRef, $result);
        }

        return $result;
    }

    /**
     * @param ReflectionClass<object>|ReflectionFunctionAbstract $reflector
     * @param array<string, mixed> $result
     */
    private static function applyFromReflector($reflector, array &$result): void
    {
        $doc = $reflector->getDocComment();
        if (is_string($doc) && $doc !== '') {
            self::applyDocblock($doc, $result);
        }

        if (PHP_VERSION_ID < 80000 || !method_exists($reflector, 'getAttributes')) {
            return;
        }

        foreach ($reflector->getAttributes() as $attr) {
            $name = $attr->getName();
            try {
                $instance = $attr->newInstance();
            } catch (\Throwable $e) {
                continue;
            }

            if ($name === AiwafExempt::class && $instance instanceof AiwafExempt) {
                $result['exempt'] = true;
                $result['exempt_reason'] = $instance->reason !== '' ? $instance->reason : $result['exempt_reason'];
            } elseif ($name === AiwafRateLimit::class && $instance instanceof AiwafRateLimit) {
                $rl = $result['rate_limit'] ?? [];
                if ($instance->maxRequests !== null) {
                    $rl['max_requests'] = $instance->maxRequests;
                }
                if ($instance->windowSeconds !== null) {
                    $rl['window_seconds'] = $instance->windowSeconds;
                }
                if ($instance->floodThreshold !== null) {
                    $rl['flood_threshold'] = $instance->floodThreshold;
                }
                $result['rate_limit'] = $rl;
            } elseif ($name === AiwafOnly::class && $instance instanceof AiwafOnly) {
                $result['only'] = array_values(array_unique(array_map([self::class, 'normalizeMiddlewareName'], $instance->middlewares)));
            } elseif ($name === AiwafExcept::class && $instance instanceof AiwafExcept) {
                $result['except'] = array_values(array_unique(array_merge(
                    $result['except'],
                    array_map([self::class, 'normalizeMiddlewareName'], $instance->middlewares)
                )));
            } elseif ($name === AiwafRequire::class && $instance instanceof AiwafRequire) {
                $result['require'] = array_values(array_unique(array_merge(
                    $result['require'],
                    array_map([self::class, 'normalizeMiddlewareName'], $instance->middlewares)
                )));
            }
        }
    }

    /**
     * @param array<string, mixed> $result
     */
    private static function applyDocblock(string $doc, array &$result): void
    {
        if (preg_match('/@aiwaf-exempt\b([^\r\n]*)/i', $doc, $m) === 1) {
            $result['exempt'] = true;
            $reason = trim($m[1]);
            if ($reason !== '') {
                $result['exempt_reason'] = $reason;
            }
        }

        if (preg_match('/@aiwaf-rate-limit\b([^\r\n]*)/i', $doc, $m) === 1) {
            $rl = $result['rate_limit'] ?? [];
            if (preg_match('/max\s*=\s*(\d+)/i', $m[1], $mm) === 1) {
                $rl['max_requests'] = (int) $mm[1];
            }
            if (preg_match('/window\s*=\s*(\d+)/i', $m[1], $wm) === 1) {
                $rl['window_seconds'] = (int) $wm[1];
            }
            if (preg_match('/flood\s*=\s*(\d+)/i', $m[1], $fm) === 1) {
                $rl['flood_threshold'] = (int) $fm[1];
            }
            if ($rl !== []) {
                $result['rate_limit'] = $rl;
            }
        }

        if (preg_match('/@aiwaf-only\s+([\w, \t-]+)/i', $doc, $m) === 1) {
            $items = array_filter(array_map('trim', preg_split('/[,\s]+/', trim($m[1])) ?: []));
            if ($items !== []) {
                $result['only'] = array_values(array_unique(array_map([self::class, 'normalizeMiddlewareName'], $items)));
            }
        }

        if (preg_match('/@aiwaf-except\s+([\w, \t-]+)/i', $doc, $m) === 1) {
            $items = array_filter(array_map('trim', preg_split('/[,\s]+/', trim($m[1])) ?: []));
            if ($items !== []) {
                $result['except'] = array_values(array_unique(array_merge(
                    $result['except'],
                    array_map([self::class, 'normalizeMiddlewareName'], $items)
                )));
            }
        }

        if (preg_match('/@aiwaf-require\s+([\w, \t-]+)/i', $doc, $m) === 1) {
            $items = array_filter(array_map('trim', preg_split('/[,\s]+/', trim($m[1])) ?: []));
            if ($items !== []) {
                $result['require'] = array_values(array_unique(array_merge(
                    $result['require'],
                    array_map([self::class, 'normalizeMiddlewareName'], $items)
                )));
            }
        }
    }

    private static function normalizeMiddlewareName(string $name): string
    {
        return str_replace('-', '_', strtolower(trim($name)));
    }
}
