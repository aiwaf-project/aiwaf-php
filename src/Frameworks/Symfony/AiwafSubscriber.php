<?php

namespace AIWAF\Frameworks\Symfony;

use AIWAF\AIWAF;
use AIWAF\Core\FormTiming;
use AIWAF\Core\RouteAttributeResolver;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

class AiwafSubscriber implements EventSubscriberInterface
{
    /** @var object|null */
    private $security;

    /**
     * @param object|null $security Optional Symfony Security or TokenStorageInterface instance
     */
    public function __construct($security = null)
    {
        $this->security = $security;
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $start = microtime(true);
        $request = $event->getRequest();
        $request->attributes->set('_aiwaf_start_time', $start);

        $routeOptions = [];
        $controller = $request->attributes->get('_controller');
        if ($controller !== null) {
            $routeOptions = RouteAttributeResolver::resolveController($controller);
        }

        $routeMethods = $request->attributes->get('_aiwaf_route_methods');
        $routeMethods = is_array($routeMethods) ? $routeMethods : null;

        AIWAF::beginRequest([
            'start_time' => $start,
            'path' => (string) $request->getPathInfo(),
            'method' => strtoupper((string) $request->getMethod()),
        ]);

        $authenticated = $this->isAuthenticatedRequest($request);
        AIWAF::protect($authenticated, $routeMethods, $routeOptions);
    }

    public function onKernelResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        $response = $event->getResponse();
        $start = (float) ($request->attributes->get('_aiwaf_start_time') ?? microtime(true));
        $elapsed = max(0.0, microtime(true) - $start);
        $content = $response->getContent();
        $bytes = is_string($content) ? strlen($content) : 0;

        AIWAF::recordResponse(
            (int) $response->getStatusCode(),
            $elapsed,
            null, // The IP protect() resolved, so responses are recorded under the client it checked.
            (string) $request->getPathInfo(),
            null,
            $bytes
        );
    }

    public function isAuthenticatedRequest(Request $request): bool
    {
        if ($this->security !== null) {
            try {
                if (method_exists($this->security, 'getUser') && $this->security->getUser() !== null) {
                    return true;
                }
                if (method_exists($this->security, 'getToken')) {
                    $token = $this->security->getToken();
                    if ($token !== null && method_exists($token, 'getUser') && $token->getUser() !== null) {
                        return true;
                    }
                }
            } catch (\Throwable $e) {
                // Fall back to request/session inspection.
            }
        }

        if ($request->attributes->get('_user') !== null) {
            return true;
        }

        if ($request->hasSession()) {
            try {
                $session = $request->getSession();
                $sessionData = method_exists($session, 'all') ? $session->all() : [];
                $sessionId = method_exists($session, 'getId') ? (string) $session->getId() : '';
                if (FormTiming::isAuthenticatedSession($sessionData, $sessionId)) {
                    return true;
                }
            } catch (\Throwable $e) {
                // Session may not be started; treat as unauthenticated.
            }
        }

        return false;
    }

    public static function getSubscribedEvents(): array
    {
        // Run the request after routing (32) and the firewall (8), so route attributes and the user are known;
        // run the response late to record status and latency
        return [
            KernelEvents::REQUEST => ['onKernelRequest', 7],
            KernelEvents::RESPONSE => ['onKernelResponse', -1024],
        ];
    }
}
