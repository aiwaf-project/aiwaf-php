<?php

require_once __DIR__ . '/../../../vendor/autoload.php';

use AIWAF\AIWAF;
use AIWAF\Frameworks\Laravel\AiwafMiddleware;
use AIWAF\Frameworks\Symfony\AiwafSubscriber;
use Illuminate\Http\Request as LaravelRequest;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

// A public test address exercises the same enforcement branch as an external client.
$_SERVER['REMOTE_ADDR'] = '203.0.113.42';
$path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
$adapter = explode('/', trim((string) $path, '/'))[0] ?? 'plain';
if (strpos((string) $path, '/inspect') !== false) {
    putenv('AIWAF_SQL_INJECTION_MODE=block');
    putenv('AIWAF_IP_KEYWORD_BLOCK_ENABLED=true');
    putenv('AIWAF_MAX_BODY_BYTES=1048576');
} else {
    putenv('AIWAF_SQL_INJECTION_MODE=off');
    putenv('AIWAF_IP_KEYWORD_BLOCK_ENABLED=false');
}
if (strpos((string) $path, '/schema') !== false) {
    putenv('AIWAF_PATH_MANIFEST=' . __DIR__ . '/paths.json');
    putenv('AIWAF_ROUTE_SCHEMA_MODE=enforce');
    putenv('AIWAF_STRICT_INPUTS=true');
} else {
    putenv('AIWAF_PATH_MANIFEST');
    putenv('AIWAF_ROUTE_SCHEMA_MODE=monitor');
    putenv('AIWAF_STRICT_INPUTS=false');
}

if ($adapter === 'laravel') {
    $request = LaravelRequest::createFromGlobals();
    $response = (new AiwafMiddleware())->handle($request, static function () {
        return null;
    });
    if ($response !== null) {
        $response->send();
        return;
    }
} elseif ($adapter === 'symfony') {
    $kernel = new class implements HttpKernelInterface {
        public function handle(SymfonyRequest $request, int $type = self::MAIN_REQUEST, bool $catch = true): \Symfony\Component\HttpFoundation\Response
        {
            return new \Symfony\Component\HttpFoundation\Response();
        }
    };
    $request = SymfonyRequest::createFromGlobals();
    $event = new RequestEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST);
    (new AiwafSubscriber())->onKernelRequest($event);
    if ($event->hasResponse()) {
        $event->getResponse()->send();
        return;
    }
} else {
    AIWAF::protect();
}

header('Content-Type: application/json');
echo json_encode(['body' => file_get_contents('php://input')]);
