<?php

namespace AIWAF\Frameworks\Symfony;

use AIWAF\AIWAF;
use AIWAF\Core\FormTiming;
use AIWAF\Core\RouteAttributeResolver;
use AIWAF\Frameworks\RequestGlobals;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

class AiwafSubscriber implements EventSubscriberInterface
{
    /** @var object|null */
    private $security;
    /** @var object|null */
    private $router;
    /** @var array<string, string>|null route name => path template, per process */
    private static ?array $templates = null;

    /**
     * @param object|null $security Optional Symfony Security or TokenStorageInterface instance
     * @param object|null $router Optional router (RouterInterface), so AIWAF uses the matched route's template
     */
    public function __construct($security = null, $router = null)
    {
        $this->security = $security;
        $this->router = $router;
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

        $matched = $this->matchedRoute($request);
        if ($matched !== null) {
            $routeOptions['matched_route'] = $matched;
        }

        $authenticated = $this->isAuthenticatedRequest($request);
        // Checked against this request object, not PHP's globals, which worker runtimes don't fill
        // per request; a block becomes the response instead of exit(), which would end the worker.
        $blocked = RequestGlobals::protect($request, static function (array $bodyOption) use ($authenticated, $routeMethods, $routeOptions): void {
            AIWAF::protect($authenticated, $routeMethods, $routeOptions + $bodyOption);
        });
        if ($blocked !== null) {
            $event->setResponse(new \Symfony\Component\HttpFoundation\JsonResponse($blocked[0], $blocked[1]));
        }
    }

    /**
     * The route Symfony matched (its path template, the method it routed by, controller and path
     * parameters), so AIWAF uses that route's policy rather than choosing a template from the
     * path: routes of the same shape told apart by requirements stay apart. Null without a router.
     *
     * @return array{uri: string, method: string, view: string, parameters: array<string, string>}|null
     */
    public function matchedRoute(Request $request): ?array
    {
        $name = $request->attributes->get('_route');
        if (!is_string($name) || $name === '' || $this->router === null || !method_exists($this->router, 'getRouteCollection')) {
            return null;
        }
        try {
            self::$templates ??= $this->loadTemplates();
        } catch (\Throwable $e) {
            return null;
        }
        $template = self::$templates[$name] ?? null;
        if ($template === null) {
            return null;
        }
        $parameters = [];
        foreach ((array) $request->attributes->get('_route_params', []) as $key => $value) {
            if (is_string($key) && $key !== '' && $key[0] !== '_' && is_scalar($value)) {
                $parameters[$key] = (string) $value;
            }
        }
        $controller = $request->attributes->get('_controller');
        return [
            'uri' => $template,
            'method' => strtoupper((string) $request->getMethod()),
            // '' for a closure; null when the controller isn't named (an array callable).
            'view' => $controller instanceof \Closure ? '' : (is_string($controller) ? ltrim($controller, '\\') : null),
            'parameters' => $parameters,
        ];
    }

    /**
     * Route name => path. Loading the route collection reads every route, so outside debug the
     * map is kept in the router's cache directory, which cache:clear empties with the routes.
     *
     * @return array<string, string>
     */
    private function loadTemplates(): array
    {
        $file = null;
        if (method_exists($this->router, 'getOption')) {
            try {
                $dir = $this->router->getOption('cache_dir');
                $debug = (bool) $this->router->getOption('debug');
            } catch (\Throwable $e) {
                $dir = null;
                $debug = true;
            }
            if (is_string($dir) && $dir !== '' && !$debug) {
                $file = rtrim($dir, '/\\') . '/aiwaf_route_templates.php';
            }
        }
        if ($file !== null && is_file($file)) {
            $map = include $file;
            if (is_array($map)) {
                return $map;
            }
        }
        $map = [];
        foreach ($this->router->getRouteCollection()->all() as $routeName => $route) {
            $map[(string) $routeName] = (string) $route->getPath();
        }
        if ($file !== null && (is_dir(dirname($file)) || @mkdir(dirname($file), 0777, true))) {
            $tmp = $file . '.' . bin2hex(random_bytes(4));
            if (@file_put_contents($tmp, '<?php return ' . var_export($map, true) . ';') !== false) {
                @rename($tmp, $file);
            }
        }
        return $map;
    }

    /** Forget the cached route templates (tests, or a worker that reloads its routes). */
    public static function resetRouteTemplates(): void
    {
        self::$templates = null;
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

        RequestGlobals::with($request, static function () use ($response, $elapsed, $request, $bytes): void {
            AIWAF::recordResponse(
                (int) $response->getStatusCode(),
                $elapsed,
                null, // The IP protect() resolved, so responses are recorded under the client it checked.
                (string) $request->getPathInfo(),
                null,
                $bytes
            );
        });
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
