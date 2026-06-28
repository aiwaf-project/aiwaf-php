<?php

namespace AIWAF\Core;

use PhpParser\ParserFactory;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Node;
use ReflectionFunction;
use ReflectionMethod;
use ReflectionException;
use Throwable;

class ApiDetection
{
    public static function detect($callable, string $path = '', ?array $methods = null): ApiDetectionResult
    {
        $score = 0;
        $formScore = 0;
        $signals = [];
        $formSignals = [];
        $requestBody = false;
        $payloadType = '';

        $pathLower = strtolower($path);
        if (strpos($pathLower, '/api/') === 0 || strpos($pathLower, '/api/') !== false || strpos($pathLower, '/v1/') !== false || strpos($pathLower, '/v2/') !== false) {
            $score += 30;
            $signals[] = 'path:/api';
        }
        if ($pathLower === '/graphql' || $pathLower === '/token' || substr($pathLower, -8) === '/graphql/' || substr($pathLower, -7) === '/token/') {
            $score += 30;
            $signals[] = 'path:' . rtrim($pathLower, '/');
        }
        if (strpos($pathLower, '/webhook') !== false || strpos($pathLower, '/callback') !== false) {
            $score += 25;
            $signals[] = 'path:webhook';
        }

        $ref = null;
        try {
            if (is_array($callable)) {
                $ref = new ReflectionMethod($callable[0], $callable[1]);
            } elseif (is_string($callable) && strpos($callable, '@') !== false) {
                list($class, $method) = explode('@', $callable);
                $ref = new ReflectionMethod($class, $method);
            } elseif (is_string($callable) && strpos($callable, '::') !== false) {
                $ref = new ReflectionMethod($callable);
            } elseif (is_callable($callable)) {
                // For closures or regular functions
                $ref = new ReflectionFunction($callable);
            }
        } catch (ReflectionException $e) {
            // Could not reflect
        }

        if ($ref) {
            if ($ref->hasReturnType()) {
                $rt = $ref->getReturnType();
                if ($rt instanceof \ReflectionNamedType) {
                    $typeName = $rt->getName();
                    if (in_array($typeName, ['array', 'Illuminate\Http\JsonResponse', 'Symfony\Component\HttpFoundation\JsonResponse', 'JsonResponse'])) {
                        $score += 40;
                        $signals[] = 'return_annotation:' . $typeName;
                    } elseif (in_array($typeName, ['Illuminate\View\View', 'Illuminate\Http\RedirectResponse', 'Symfony\Component\HttpFoundation\RedirectResponse', 'RedirectResponse'])) {
                        $formScore += 40;
                        $formSignals[] = 'return_annotation:' . $typeName;
                    }
                }
            }

            foreach ($ref->getParameters() as $param) {
                if ($param->hasType()) {
                    $pt = $param->getType();
                    if ($pt instanceof \ReflectionNamedType) {
                        $pName = $pt->getName();
                        if (strpos($pName, 'Request') !== false) {
                            if (!in_array($pName, ['Illuminate\Http\Request', 'Symfony\Component\HttpFoundation\Request', 'Request'])) {
                                $score += 25;
                                $requestBody = true;
                                $signals[] = 'body_model:' . $pName;
                            }
                        }
                    }
                }
            }

            $fileName = $ref->getFileName();
            $startLine = $ref->getStartLine();
            $endLine = $ref->getEndLine();

            if ($fileName && file_exists($fileName) && class_exists(ParserFactory::class)) {
                $factory = new ParserFactory();
                $parser = method_exists($factory, 'createForNewestSupportedVersion') 
                    ? $factory->createForNewestSupportedVersion() 
                    : $factory->create(ParserFactory::PREFER_PHP7);
                try {
                    $code = file_get_contents($fileName);
                    $stmts = $parser->parse($code);

                    $traverser = new NodeTraverser();
                    $visitor = new class($startLine, $endLine) extends NodeVisitorAbstract {
                        public int $score = 0;
                        public int $formScore = 0;
                        public array $signals = [];
                        public array $formSignals = [];
                        public bool $requestBody = false;
                        public string $payloadType = '';
                        
                        private int $startL;
                        private int $endL;

                        public function __construct($s, $e) {
                            $this->startL = $s;
                            $this->endL = $e;
                        }

                        public function enterNode(Node $node) {
                            if ($node->getStartLine() > 0 && $node->getStartLine() < $this->startL) {
                                return null; 
                            }
                            if ($node->getEndLine() > 0 && $node->getEndLine() > $this->endL) {
                                return null;
                            }
                            
                            if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\FuncCall || $node instanceof Node\Expr\StaticCall) {
                                $name = '';
                                if ($node->name instanceof Node\Identifier) {
                                    $name = $node->name->toString();
                                } elseif ($node->name instanceof Node\Name) {
                                    $name = $node->name->toString();
                                }

                                if ($name) {
                                    $apiSignals = ['json' => 50, 'json_encode' => 40, 'JsonResponse' => 60, 'jsonify' => 60];
                                    $formSignals = ['view' => 40, 'render' => 40, 'redirect' => 30, 'back' => 30, 'render_template' => 40];

                                    if (isset($apiSignals[$name])) {
                                        $this->score += $apiSignals[$name];
                                        $this->signals[] = $name;
                                        if (in_array($name, ['json', 'JsonResponse', 'jsonify'])) {
                                            $this->payloadType = 'json';
                                        }
                                    }
                                    if (isset($formSignals[$name])) {
                                        $this->formScore += $formSignals[$name];
                                        $this->formSignals[] = $name;
                                    }

                                    if (in_array($name, ['post', 'all', 'input', 'file'])) {
                                        $this->requestBody = true;
                                        $this->formScore += 10;
                                        $this->formSignals[] = 'request->' . $name;
                                        if (!$this->payloadType) $this->payloadType = 'form';
                                    }
                                    
                                    if (in_array($name, ['json']) && $node instanceof Node\Expr\MethodCall) {
                                        $this->requestBody = true;
                                        $this->payloadType = 'json';
                                        $this->signals[] = 'request->json';
                                    }
                                }
                            }

                            if ($node instanceof Node\Expr\New_) {
                                $name = '';
                                if ($node->class instanceof Node\Name) {
                                    $name = $node->class->getLast();
                                }
                                if ($name === 'JsonResponse') {
                                    $this->score += 60;
                                    $this->signals[] = 'JsonResponse';
                                    $this->payloadType = 'json';
                                }
                            }
                        }
                    };

                    $traverser->addVisitor($visitor);
                    $traverser->traverse($stmts);

                    $score += $visitor->score;
                    $formScore += $visitor->formScore;
                    $signals = array_merge($signals, $visitor->signals);
                    $formSignals = array_merge($formSignals, $visitor->formSignals);
                    $requestBody = $requestBody || $visitor->requestBody;
                    if ($visitor->payloadType) $payloadType = $visitor->payloadType;

                } catch (Throwable $e) {
                    // Ignore parsing errors
                }
            }
        }

        $isForm = $formScore >= 50 && $formScore >= $score;
        $isApi = ($score >= 50 && !$isForm);
        $confidence = min(0.99, $score / 100.0);
        $formConfidence = min(0.99, $formScore / 100.0);
        
        $responseType = '';
        if ($isApi) {
            $responseType = 'json';
            $payloadType = $payloadType ?: 'json';
        } elseif ($isForm) {
            $responseType = $score ? 'mixed' : 'html';
            $payloadType = 'form';
        }

        return new ApiDetectionResult(
            $isApi,
            $responseType,
            $payloadType,
            round($confidence, 2),
            array_values(array_unique($signals)),
            $requestBody,
            round($formConfidence, 2),
            array_values(array_unique($formSignals))
        );
    }
}
