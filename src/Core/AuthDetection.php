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

class AuthDetection
{
    public static function detect($callable, string $path = ''): AuthDetectionResult
    {
        $score = 0;
        $signals = [];
        $action = null;

        $pathLower = strtolower($path);
        if (strpos($pathLower, '/login') !== false || strpos($pathLower, '/signin') !== false || strpos($pathLower, '/authenticate') !== false) {
            $score += 40;
            $signals[] = 'path:login';
            $action = 'login';
        }
        if (strpos($pathLower, '/logout') !== false || strpos($pathLower, '/signout') !== false) {
            $score += 40;
            $signals[] = 'path:logout';
            $action = 'logout';
        }
        if (strpos($pathLower, '/register') !== false || strpos($pathLower, '/signup') !== false) {
            $score += 30;
            $signals[] = 'path:register';
            $action = 'register';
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
                $ref = new ReflectionFunction($callable);
            }
        } catch (ReflectionException $e) {
        }

        if ($ref) {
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
                        public array $signals = [];
                        public ?string $action = null;
                        
                        private int $startL;
                        private int $endL;

                        public function __construct($s, $e) {
                            $this->startL = $s;
                            $this->endL = $e;
                        }

                        public function enterNode(Node $node) {
                            if ($node->getStartLine() > 0 && $node->getStartLine() < $this->startL) return null;
                            if ($node->getEndLine() > 0 && $node->getEndLine() > $this->endL) return null;

                            if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\FuncCall) {
                                $name = '';
                                if ($node->name instanceof Node\Identifier) {
                                    $name = $node->name->toString();
                                } elseif ($node->name instanceof Node\Name) {
                                    $name = $node->name->toString();
                                }

                                if ($name) {
                                    $authSignals = [
                                        'attempt' => ['score' => 40, 'action' => 'login'],
                                        'login' => ['score' => 40, 'action' => 'login'],
                                        'password_verify' => ['score' => 40, 'action' => 'login'],
                                        'logout' => ['score' => 40, 'action' => 'logout'],
                                        'register' => ['score' => 30, 'action' => 'register'],
                                        'createToken' => ['score' => 30, 'action' => 'token_login'],
                                    ];

                                    if (isset($authSignals[$name])) {
                                        $this->score += $authSignals[$name]['score'];
                                        $this->signals[] = $name;
                                        if (!$this->action) {
                                            $this->action = $authSignals[$name]['action'];
                                        }
                                    }
                                }
                            }
                        }
                    };

                    $traverser->addVisitor($visitor);
                    $traverser->traverse($stmts);

                    $score += $visitor->score;
                    $signals = array_merge($signals, $visitor->signals);
                    if ($visitor->action && !$action) {
                        $action = $visitor->action;
                    }

                } catch (Throwable $e) {
                }
            }
        }

        $isAuth = $score >= 40;
        $confidence = min(0.99, $score / 100.0);

        return new AuthDetectionResult(
            $isAuth,
            $action,
            round($confidence, 2),
            array_values(array_unique($signals))
        );
    }
}
