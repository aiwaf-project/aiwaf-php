<?php
namespace AIWAF\Core;

use PhpParser\Node;
use PhpParser\ParserFactory;

/**
 * Reads a Laravel app's routes from its route files without booting the app, for `init` when the
 * live router isn't available.
 *
 * It follows what Laravel does at runtime: the API prefix from bootstrap/app.php (`apiPrefix`,
 * default "api") or from a RouteServiceProvider, group prefixes and controllers
 * (`Route::prefix(...)->group(...)`, `Route::group(['prefix' => ...], ...)`), chained routes
 * (`Route::middleware(...)->get(...)`), `match`, `any`, `view`, `redirect`, resource and singleton
 * resource routes, and route files loaded from other route files or groups. A file loaded that way
 * is read only with the prefix it is loaded under, so its routes don't also appear unprefixed.
 */
final class LaravelRoutes
{
    private const VERBS = ['get', 'post', 'put', 'patch', 'delete', 'options'];
    private const ANY = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
    /** Route files that register commands and broadcast channels, not HTTP routes. */
    private const NOT_HTTP = ['console.php', 'channels.php'];

    private $parser;
    /** @var array<string, array<string, mixed>> */
    private array $routes = [];
    /** @var array<string, true> file and prefix pairs already read */
    private array $seen = [];
    /** @var array<string, true> files read under any prefix */
    private array $read = [];
    private string $root;
    /** Whether bootstrap/app.php calls withRouting(), which decides which route files Laravel loads. */
    private bool $withRouting = false;
    /** @var array<string, true> route files that couldn't be parsed */
    private array $failed = [];
    /** @var array<int, string> things in the app that decide its routes but can't be read statically */
    private array $unresolved = [];
    private const NO_CONTEXT = ['prefix' => '', 'controller' => '', 'host' => ''];

    private function __construct(string $root)
    {
        $this->root = $root;
        $factory = new ParserFactory();
        $this->parser = method_exists($factory, 'createForNewestSupportedVersion')
            ? $factory->createForNewestSupportedVersion()
            : $factory->create(ParserFactory::PREFER_PHP7);
    }

    /**
     * Each route lists its handlers: one per host and controller action that serves the path, so
     * GET and POST handlers, or the same path on two subdomains, keep their own input schemas.
     *
     * @param array<int, string>|null $failed set to the route files that couldn't be parsed, so the
     *                                    caller can read them another way
     * @param array<int, string>|null $unresolved set to descriptions of routing this reader can't
     *                                    follow (for example withRouting(using: ...)), for a warning
     * @return array<int, array{path: string, methods: array<int, string>, view: string, handlers: array<int, array{host: string, methods: array<int, string>, view: string}>}>
     */
    public static function discover(string $root, ?array &$failed = null, ?array &$unresolved = null): array
    {
        $failed = [];
        $unresolved = [];
        $routesDir = $root . '/routes';
        if (!is_dir($routesDir) || !class_exists(ParserFactory::class)) {
            return [];
        }
        $self = new self($root);
        $routes = $self->run($routesDir);
        $failed = array_keys($self->failed);
        $unresolved = $self->unresolved;
        return $routes;
    }

    private function run(string $routesDir): array
    {
        $files = [];
        foreach (glob($routesDir . '/*.php') ?: [] as $file) {
            if (!in_array(basename($file), self::NOT_HTTP, true)) {
                $files[self::key($file)] = $file;
            }
        }

        // Where each top-level file is mounted, as bootstrap/app.php or a RouteServiceProvider says.
        $loaded = [];
        $mounted = $this->mountsFromBootstrap();
        foreach ($this->mountsFromProviders() as $file => $prefix) {
            $mounted[$file] = $prefix;
        }
        // Without either, the default of Laravel 10 and earlier: routes/api.php under /api. Under
        // withRouting() (Laravel 11+), api.php is loaded only when it's named there.
        $api = self::key($routesDir . '/api.php');
        if (!$this->withRouting && $mounted === [] && isset($files[$api])) {
            $mounted[$api] = ['prefix' => '/api'] + self::NO_CONTEXT;
        }
        if ($this->withRouting) {
            // Files withRouting() doesn't name aren't loaded, unless a mounted file includes them.
            foreach ($files as $key => $file) {
                if (!array_key_exists($key, $mounted)) {
                    $loaded[$key] = true;
                }
            }
        }

        // A file another route file loads is read where it's loaded, not again at the top level.
        foreach ($files as $key => $file) {
            foreach ($this->filesLoadedBy($file) as $target) {
                if ($target !== $key) {
                    $loaded[$target] = true;
                }
            }
        }

        foreach ($mounted as $key => $context) {
            if (is_file($key)) {
                $this->readFile($key, $context);
            }
        }
        foreach ($files as $key => $file) {
            // Skip files already read under some prefix (for example from a `then:` callback).
            if (!isset($loaded[$key]) && !array_key_exists($key, $mounted) && !isset($this->read[$key])) {
                $this->readFile($file, self::NO_CONTEXT);
            }
        }
        return array_values($this->routes);
    }

    /** @return array<string, array{prefix: string, controller: string, host: string}> route file => context */
    private function mountsFromBootstrap(): array
    {
        $file = $this->root . '/bootstrap/app.php';
        $stmts = $this->parse($file);
        if ($stmts === null) {
            return [];
        }
        $mounts = [];
        foreach ($this->findCalls($stmts, 'withRouting') as $call) {
            $this->withRouting = true;
            $args = [];
            foreach ($call->args as $arg) {
                if ($arg instanceof Node\Arg && $arg->name !== null) {
                    $args[$arg->name->toString()] = $arg->value;
                }
            }
            if (isset($args['using'])) {
                // using: registers routes in code AIWAF would have to run; Laravel ignores web:/api: then.
                $this->unresolved[] = 'bootstrap/app.php registers routes with withRouting(using: ...), which init cannot follow without booting the app';
                continue;
            }
            $apiPrefix = isset($args['apiPrefix']) ? $this->string($args['apiPrefix'], $file) : 'api';
            foreach (['web' => '', 'api' => '/' . trim((string) $apiPrefix, '/')] as $name => $prefix) {
                if (!isset($args[$name])) {
                    continue;
                }
                foreach ($this->pathList($args[$name], $file) as $path) {
                    $mounts[self::key($path)] = ['prefix' => $prefix === '/' ? '' : $prefix] + self::NO_CONTEXT;
                }
            }
            if (isset($args['health'])) {
                $health = $this->string($args['health'], $file);
                if ($health !== null && $health !== '') {
                    $this->add($health, ['GET'], '');
                }
            }
            if (isset($args['then']) && ($args['then'] instanceof Node\Expr\Closure || $args['then'] instanceof Node\Expr\ArrowFunction)) {
                $this->readStmts(self::bodyOf($args['then']), $file, self::NO_CONTEXT);
            }
        }
        return $mounts;
    }

    /** @return array<string, array{prefix: string, controller: string, host: string}> route file => context, from app/Providers/*.php */
    private function mountsFromProviders(): array
    {
        $mounts = [];
        foreach (glob($this->root . '/app/Providers/*.php') ?: [] as $file) {
            $stmts = $this->parse($file);
            if ($stmts === null) {
                continue;
            }
            foreach ($this->findCalls($stmts, 'group') as $call) {
                $chain = $this->chain($call);
                if ($chain === null) {
                    continue;
                }
                $context = $this->applyChain($chain, self::NO_CONTEXT, $file);
                $target = $call->args[0]->value ?? null;
                foreach ($target instanceof Node\Expr ? $this->pathList($target, $file) : [] as $path) {
                    $mounts[self::key($path)] = $context;
                }
            }
        }
        return $mounts;
    }

    /** @return array<int, string> keys of the route files $file loads with require/include or group('file') */
    private function filesLoadedBy(string $file): array
    {
        $stmts = $this->parse($file);
        if ($stmts === null) {
            return [];
        }
        $targets = [];
        $finder = new \PhpParser\NodeFinder();
        foreach ($finder->findInstanceOf($stmts, Node\Expr\Include_::class) as $include) {
            foreach ($this->pathList($include->expr, $file) as $path) {
                $targets[] = self::key($path);
            }
        }
        foreach ($this->findCalls($stmts, 'group') as $call) {
            foreach ($call->args as $arg) {
                if ($arg instanceof Node\Arg && !($arg->value instanceof Node\Expr\Closure)
                    && !($arg->value instanceof Node\Expr\Array_)) {
                    foreach ($this->pathList($arg->value, $file) as $path) {
                        $targets[] = self::key($path);
                    }
                }
            }
        }
        return $targets;
    }

    private function readFile(string $file, array $context): void
    {
        $seenKey = self::key($file) . "\0" . $context['prefix'] . "\0" . $context['host'];
        if (isset($this->seen[$seenKey])) {
            return;
        }
        $this->seen[$seenKey] = true;
        $this->read[self::key($file)] = true;
        $stmts = $this->parse($file);
        if ($stmts !== null) {
            $this->readStmts($stmts, $file, $context);
        }
    }

    /** @param array<int, Node> $stmts */
    private function readStmts(array $stmts, string $file, array $context): void
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Expression) {
                $this->readExpr($stmt->expr, $file, $context);
            } elseif ($stmt instanceof Node\Stmt\Return_ && $stmt->expr !== null) {
                $this->readExpr($stmt->expr, $file, $context);
            } elseif ($stmt instanceof Node\Stmt\Function_ || $stmt instanceof Node\Stmt\ClassLike) {
                // Declarations: their bodies run only if something calls them.
                continue;
            } elseif ($stmt instanceof Node\Stmt\If_) {
                // Either branch may run, so both count.
                $this->readStmts($stmt->stmts, $file, $context);
                foreach ($stmt->elseifs as $elseif) {
                    $this->readStmts($elseif->stmts, $file, $context);
                }
                if ($stmt->else !== null) {
                    $this->readStmts($stmt->else->stmts, $file, $context);
                }
            } elseif (property_exists($stmt, 'stmts') && is_array($stmt->stmts)) {
                // foreach/namespace/try blocks around route definitions.
                $this->readStmts($stmt->stmts, $file, $context);
            }
        }
    }

    private function readExpr(Node\Expr $expr, string $file, array $context): void
    {
        if ($expr instanceof Node\Expr\Include_) {
            foreach ($this->pathList($expr->expr, $file) as $path) {
                $this->readFile($path, $context);
            }
            return;
        }
        $chain = $this->chain($expr);
        if ($chain === null) {
            return;
        }
        // The last call decides what the chain does; calls before it (prefix, middleware,
        // controller, name, ...) set up the context. Calls after a route (->name(), ->where())
        // don't change its path, so the route is the last verb in the chain.
        $routeIndex = null;
        foreach ($chain as $i => [$name]) {
            if (in_array($name, array_merge(self::VERBS, ['any', 'match', 'view', 'redirect', 'permanentredirect',
                'resource', 'apiresource', 'singleton', 'apisingleton', 'group']), true)) {
                $routeIndex = $i;
                break;
            }
        }
        if ($routeIndex === null) {
            return;
        }
        $local = $this->applyChain(array_slice($chain, 0, $routeIndex), $context, $file);
        [$name, $args] = $chain[$routeIndex];
        // ->domain() may also follow the route: Route::get(...)->domain('shop.example.com').
        foreach (array_slice($chain, $routeIndex + 1) as [$after, $afterArgs]) {
            if ($after === 'domain') {
                $local['host'] = $this->domain($afterArgs[0]->value ?? null, $file);
            }
        }

        if ($name === 'group') {
            foreach ($args as $arg) {
                $value = $arg->value;
                if ($value instanceof Node\Expr\Array_) {
                    $local = $this->applyGroupArray($value, $local, $file);
                } elseif ($value instanceof Node\Expr\Closure || $value instanceof Node\Expr\ArrowFunction) {
                    $this->readStmts(self::bodyOf($value), $file, $local);
                } else {
                    foreach ($this->pathList($value, $file) as $path) {
                        $this->readFile($path, $local);
                    }
                }
            }
            return;
        }

        if ($name === 'resource' || $name === 'apiresource') {
            $only = $except = null;
            foreach (array_slice($chain, $routeIndex + 1) as [$after, $afterArgs]) {
                if ($after === 'only' || $after === 'except') {
                    $list = [];
                    foreach ($afterArgs as $arg) {
                        $list = array_merge($list, $this->stringList($arg->value, $file));
                    }
                    if ($after === 'only') {
                        $only = $list;
                    } else {
                        $except = $list;
                    }
                }
            }
            $this->addResource($args, $local, $file, $name === 'resource', $only, $except);
            return;
        }

        if ($name === 'singleton' || $name === 'apisingleton') {
            $only = $except = null;
            $creatable = $destroyable = false;
            $options = $args[2]->value ?? null;
            if ($options instanceof Node\Expr\Array_) {
                foreach ($options->items as $item) {
                    if ($item === null || $item->key === null) continue;
                    $key = $this->string($item->key, $file);
                    if ($key === 'creatable') $creatable = true;
                    if ($key === 'destroyable') $destroyable = true;
                    if ($key === 'only') $only = $this->stringList($item->value, $file);
                    if ($key === 'except') $except = $this->stringList($item->value, $file);
                }
            }
            foreach (array_slice($chain, $routeIndex + 1) as [$after, $afterArgs]) {
                if ($after === 'creatable') $creatable = true;
                if ($after === 'destroyable') $destroyable = true;
                if ($after === 'only' || $after === 'except') {
                    $list = [];
                    foreach ($afterArgs as $arg) $list = array_merge($list, $this->stringList($arg->value, $file));
                    if ($after === 'only') $only = $list;
                    else $except = $list;
                }
            }
            $this->addSingleton($args, $local, $file, $name === 'apisingleton',
                $creatable, $destroyable, $only, $except);
            return;
        }

        if ($name === 'match') {
            $methods = array_map('strtoupper', $this->stringList($args[0]->value ?? null, $file));
            $uri = $this->string($args[1]->value ?? null, $file);
            $action = $args[2]->value ?? null;
        } else {
            // Route::redirect() and permanentRedirect() register the path for any method, like any().
            $methods = in_array($name, ['any', 'redirect', 'permanentredirect'], true) ? self::ANY : ['GET'];
            if (in_array($name, self::VERBS, true)) {
                $methods = [strtoupper($name)];
            }
            $uri = $this->string($args[0]->value ?? null, $file);
            $action = in_array($name, self::VERBS, true) || $name === 'any' ? ($args[1]->value ?? null) : null;
        }
        if ($uri === null || $methods === []) {
            return;
        }
        $this->add($local['prefix'] . '/' . ltrim($uri, '/'), $methods, $this->view($action, $local['controller']), $local['host']);
    }

    /** Resource routes as Laravel registers them, with the {id} parameter named after the resource. */
    private function addResource(array $args, array $context, string $file, bool $withForms, ?array $only, ?array $except): void
    {
        $name = $this->string($args[0]->value ?? null, $file);
        if ($name === null || $name === '') {
            return;
        }
        $controller = $this->className($args[1]->value ?? null);
        // "photos.comments" nests: /photos/{photo}/comments, then {comment} for each comment.
        $segments = explode('.', trim($name, '/'));
        $last = (string) array_pop($segments);
        $base = rtrim($context['prefix'], '/');
        foreach ($segments as $parent) {
            $base .= '/' . $parent . '/{' . self::parameter($parent) . '}';
        }
        $base .= '/' . $last;
        $param = '{' . self::parameter($last) . '}';
        $actions = [
            'index' => [$base, ['GET']],
            'create' => [$base . '/create', ['GET']],
            'store' => [$base, ['POST']],
            'show' => [$base . '/' . $param, ['GET']],
            'edit' => [$base . '/' . $param . '/edit', ['GET']],
            'update' => [$base . '/' . $param, ['PUT', 'PATCH']],
            'destroy' => [$base . '/' . $param, ['DELETE']],
        ];
        if (!$withForms) {
            unset($actions['create'], $actions['edit']);
        }
        foreach ($actions as $action => [$path, $methods]) {
            if (($only !== null && !in_array($action, $only, true)) || ($except !== null && in_array($action, $except, true))) {
                continue;
            }
            $this->add($path, $methods, $controller !== '' ? $controller . '::' . $action : '', $context['host']);
        }
    }

    private function addSingleton(array $args, array $context, string $file, bool $api,
        bool $creatable, bool $destroyable, ?array $only, ?array $except): void
    {
        $name = $this->string($args[0]->value ?? null, $file);
        if ($name === null || $name === '') return;
        $controller = $this->className($args[1]->value ?? null);
        $segments = explode('.', trim($name, '/'));
        $last = (string) array_pop($segments);
        $base = rtrim($context['prefix'], '/');
        foreach ($segments as $parent) $base .= '/' . $parent . '/{' . self::parameter($parent) . '}';
        $base .= '/' . $last;
        $actions = [
            'show' => [$base, ['GET']],
            'edit' => [$base . '/edit', ['GET']],
            'update' => [$base, ['PUT', 'PATCH']],
        ];
        if ($creatable) {
            $actions['create'] = [$base . '/create', ['GET']];
            $actions['store'] = [$base, ['POST']];
            $actions['destroy'] = [$base, ['DELETE']];
        } elseif ($destroyable) {
            $actions['destroy'] = [$base, ['DELETE']];
        }
        // API singletons never have the browser-only create and edit routes, whatever only() lists.
        if ($api) unset($actions['create'], $actions['edit']);
        foreach ($actions as $action => [$path, $methods]) {
            if (($only !== null && !in_array($action, $only, true))
                || ($except !== null && in_array($action, $except, true))) continue;
            $this->add($path, $methods, $controller !== '' ? $controller . '::' . $action : '', $context['host']);
        }
    }

    /** A resource's route parameter, as Laravel names it: singular, with "_" for "-". */
    private static function parameter(string $resource): string
    {
        $name = basename(str_replace('\\', '/', $resource));
        $singular = class_exists(\Illuminate\Support\Str::class)
            ? \Illuminate\Support\Str::singular($name)
            : self::simpleSingular($name);
        return str_replace('-', '_', $singular);
    }

    /** English singular for the common cases, when Laravel's Str isn't installed. */
    private static function simpleSingular(string $name): string
    {
        if (preg_match('/[^aeiou]ies$/', $name) === 1) {
            return substr($name, 0, -3) . 'y';
        }
        if (preg_match('/(ss|sh|ch|x|z)es$/', $name) === 1) {
            return substr($name, 0, -2);
        }
        if (preg_match('/[^s]s$/', $name) === 1) {
            return substr($name, 0, -1);
        }
        return $name;
    }

    /** @param array<int, array{0: string, 1: array}> $calls */
    private function applyChain(array $calls, array $context, string $file): array
    {
        foreach ($calls as [$name, $args]) {
            if ($name === 'prefix') {
                $prefix = $this->string($args[0]->value ?? null, $file);
                if ($prefix !== null && trim($prefix, '/') !== '') {
                    $context['prefix'] = rtrim($context['prefix'], '/') . '/' . trim($prefix, '/');
                }
            } elseif ($name === 'controller') {
                $context['controller'] = $this->className($args[0]->value ?? null);
            } elseif ($name === 'domain') {
                $context['host'] = $this->domain($args[0]->value ?? null, $file);
            }
        }
        return $context;
    }

    private function applyGroupArray(Node\Expr\Array_ $array, array $context, string $file): array
    {
        foreach ($array->items as $item) {
            if ($item === null || $item->key === null) {
                continue;
            }
            $key = $this->string($item->key, $file);
            if ($key === 'prefix') {
                $context = $this->applyChain([['prefix', [new Node\Arg($item->value)]]], $context, $file);
            } elseif ($key === 'controller') {
                $context['controller'] = $this->className($item->value);
            } elseif ($key === 'domain') {
                $context['host'] = $this->domain($item->value, $file);
            }
        }
        return $context;
    }

    /**
     * The calls of a `Route::a(...)->b(...)->c(...)` chain in order, as [lowercase name, args], or
     * null when the expression isn't one.
     *
     * @return array<int, array{0: string, 1: array}>|null
     */
    private function chain(Node\Expr $expr): ?array
    {
        $calls = [];
        while ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) {
            if (!$expr->name instanceof Node\Identifier) {
                return null;
            }
            array_unshift($calls, [strtolower($expr->name->toString()), $expr->args]);
            $expr = $expr->var;
        }
        if (!$expr instanceof Node\Expr\StaticCall || !$expr->class instanceof Node\Name
            || !$expr->name instanceof Node\Identifier) {
            return null;
        }
        $class = strtolower($expr->class->getLast());
        if ($class !== 'route') {
            return null;
        }
        array_unshift($calls, [strtolower($expr->name->toString()), $expr->args]);
        return $calls;
    }

    /** @return array<int, Node\Expr\MethodCall|Node\Expr\StaticCall> */
    private function findCalls(array $stmts, string $name): array
    {
        $finder = new \PhpParser\NodeFinder();
        return $finder->find($stmts, static function (Node $node) use ($name): bool {
            return ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall)
                && $node->name instanceof Node\Identifier
                && strcasecmp($node->name->toString(), $name) === 0;
        });
    }

    private function add(string $path, array $methods, string $view, string $host = ''): void
    {
        // Laravel serves "/api/" and "/api" alike; keep the form without the trailing slash.
        $norm = rtrim(Exemptions::normalizePath($path, null), '/');
        $norm = $norm === '' ? '/' : $norm;
        if (!isset($this->routes[$norm])) {
            $this->routes[$norm] = ['path' => $norm, 'methods' => [], 'view' => $view, 'handlers' => []];
        }
        $this->routes[$norm]['methods'] = array_values(array_unique(array_merge($this->routes[$norm]['methods'], $methods)));
        if ($this->routes[$norm]['view'] === '' && $view !== '') {
            $this->routes[$norm]['view'] = $view;
        }
        $this->routes[$norm]['handlers'] = PathManifest::addHandler($this->routes[$norm]['handlers'], $host, $methods, $view);
    }

    /** The fully qualified "App\Http\Controllers\OrderController::method", or '' for closures. */
    private function view($action, string $groupController): string
    {
        if ($action instanceof Node\Expr\Array_ && count($action->items) === 2) {
            $class = $this->className($action->items[0]->value ?? null);
            $method = $action->items[1]->value ?? null;
            if ($class !== '' && $method instanceof Node\Scalar\String_) {
                return $class . '::' . $method->value;
            }
        }
        if ($action instanceof Node\Scalar\String_) {
            if (strpos($action->value, '@') !== false) {
                [$class, $method] = explode('@', $action->value, 2);
                return ltrim($class, '\\') . '::' . $method;
            }
            if ($groupController !== '') {
                return $groupController . '::' . $action->value;
            }
        }
        $invokable = $this->className($action);
        return $invokable !== '' ? $invokable . '::__invoke' : '';
    }

    private function className($expr): string
    {
        if ($expr instanceof Node\Expr\ClassConstFetch && $expr->class instanceof Node\Name
            && $expr->name instanceof Node\Identifier && strtolower($expr->name->toString()) === 'class') {
            $resolved = $expr->class->getAttribute('resolvedName');
            return ltrim(($resolved instanceof Node\Name ? $resolved : $expr->class)->toString(), '\\');
        }
        return '';
    }

    /** A string value, including __DIR__ concatenations and base_path()/app_path() calls. */
    private function string($expr, string $file): ?string
    {
        if ($expr instanceof Node\Scalar\String_) {
            return $expr->value;
        }
        if ($expr instanceof Node\Scalar\MagicConst\Dir) {
            return dirname($file);
        }
        if ($expr instanceof Node\Expr\BinaryOp\Concat) {
            $left = $this->string($expr->left, $file);
            $right = $this->string($expr->right, $file);
            return $left !== null && $right !== null ? $left . $right : null;
        }
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            $fn = strtolower($expr->name->toString());
            $arg = isset($expr->args[0]) ? $this->string($expr->args[0]->value, $file) : '';
            if ($fn === 'base_path' && $arg !== null) {
                return $this->root . ($arg === '' ? '' : '/' . ltrim($arg, '/'));
            }
            if ($fn === 'dirname' && $arg !== null) {
                return dirname($arg);
            }
        }
        return null;
    }

    /** @return array<int, string> */
    private function stringList($expr, string $file): array
    {
        if ($expr instanceof Node\Expr\Array_) {
            $out = [];
            foreach ($expr->items as $item) {
                $value = $item !== null ? $this->string($item->value, $file) : null;
                if ($value !== null) {
                    $out[] = $value;
                }
            }
            return $out;
        }
        $single = $this->string($expr, $file);
        return $single !== null ? [$single] : [];
    }

    /** File paths named by an expression, resolved to existing files. @return array<int, string> */
    private function pathList($expr, string $file): array
    {
        $out = [];
        foreach ($this->stringList($expr, $file) as $path) {
            if ($path !== '' && $path[0] !== '/' && !preg_match('#^[A-Za-z]:[/\\\\]#', $path)) {
                $path = dirname($file) . '/' . $path;
            }
            $real = realpath($path);
            if ($real !== false && is_file($real)) {
                $out[] = $real;
            }
        }
        return $out;
    }

    /** @return array<int, Node>|null */
    private function parse(string $file): ?array
    {
        if (!is_file($file)) {
            return null;
        }
        try {
            $stmts = $this->parser->parse((string) file_get_contents($file)) ?? [];
            // Record what each class name refers to (use imports, aliases, the namespace) without
            // rewriting the names this reader matches on, such as Route.
            $traverser = new \PhpParser\NodeTraverser();
            $traverser->addVisitor(new \PhpParser\NodeVisitor\NameResolver(null, ['replaceNodes' => false]));
            return $traverser->traverse($stmts);
        } catch (\Throwable $e) {
            $this->failed[self::key($file)] = true;
            return null;
        }
    }

    /**
     * A route domain, lowercased, or PathManifest::UNRESOLVED_HOST when it is computed (config(),
     * env(), variables) and only the running app knows it. Recording it as "any host" instead
     * would apply this handler's schema to the wrong requests.
     */
    private function domain($expr, string $file): string
    {
        $domain = $this->string($expr, $file);
        if ($domain !== null) {
            return strtolower(trim($domain));
        }
        $this->unresolved['domain'] = 'some route domains are computed (for example with config() or env()), so init cannot tell which host those routes serve';
        return PathManifest::UNRESOLVED_HOST;
    }

    /** @return array<int, Node> */
    private static function bodyOf(Node\Expr $fn): array
    {
        if ($fn instanceof Node\Expr\ArrowFunction) {
            return [new Node\Stmt\Expression($fn->expr)];
        }
        return $fn instanceof Node\Expr\Closure ? $fn->stmts : [];
    }

    private static function key(string $path): string
    {
        $real = realpath($path);
        return $real !== false ? $real : $path;
    }
}
