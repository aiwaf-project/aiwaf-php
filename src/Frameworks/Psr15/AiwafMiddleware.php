<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Psr15;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

if (interface_exists(MiddlewareInterface::class)) {
    /**
     * PSR-15 middleware for Slim, Mezzio, Laminas and any other PSR-15 stack.
     */
    class AiwafMiddleware implements MiddlewareInterface
    {
        use AiwafMiddlewareTrait {
            process as private processRequest;
        }

        public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
        {
            return $this->processRequest($request, $handler);
        }
    }
} else {
    /**
     * PSR-15-compatible middleware (install psr/http-server-middleware to satisfy
     * Psr\Http\Server\MiddlewareInterface directly).
     */
    class AiwafMiddleware
    {
        use AiwafMiddlewareTrait;
    }
}
