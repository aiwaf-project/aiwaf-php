<?php

declare(strict_types=1);

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\PathManifest;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * Route and input discovery: audited sinks, declared inputs, and the routes `init` finds in Symfony, Laravel, WordPress and plain PHP.
 */
final class TestRouteAndInputDiscovery extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/aiwaf_phase3_' . bin2hex(random_bytes(5));
        mkdir($this->dir . '/src', 0700, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/src/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->dir . '/src');
        @rmdir($this->dir);
    }

    public function testIgnoreCommentsAndNewSinkFamilies(): void
    {
        file_put_contents($this->dir . '/src/Controller.php', <<<'PHP'
<?php
use MongoDB\Collection;
use Doctrine\ODM\MongoDB\Query\Builder;
use Twig\Environment;
class Controller {
    public function run(Collection $collection, Builder $builder, Environment $twig) {
        // aiwaf: ignore[nosql]
        $collection->find($_GET['filter']);
        $collection->aggregate($_POST['pipeline']);
        $builder->field($_GET['field']);
        $twig->createTemplate($_GET['template']); // aiwaf: ignore[sql, template]

        Blade::render($_POST['blade']);
        Repository::find($_GET['id']);
    }
}
PHP);
        $report = InjectionAnalysis::analyzePath($this->dir);
        $this->assertSame(['nosql', 'nosql', 'template'], array_column($report['findings'], 'sink'));
        $this->assertSame(2, $report['suppressed']);
        $this->assertStringContainsString('Left out 2', InjectionAnalysis::formatReport($report));
    }

    public function testDeclaredAttributesAndDocblocksSupplyTypedInputs(): void
    {
        file_put_contents($this->dir . '/src/Actions.php', <<<'PHP'
<?php
class Actions {
    #[AiwafInputs(['page' => 'int', 'token' => 'uuid'], complete: false)]
    public function list() { return $_GET['page']; }

    /** @aiwaf.inputs {"active":"bool"} complete=false */
    public function search() { return $_GET['q']; }
}
PHP);
        $inputs = InjectionAnalysis::analyzePath($this->dir)['inputs'];
        $byMethod = [];
        foreach ($inputs as $entry) {
            $byMethod[$entry['function']] = $entry;
        }
        $this->assertSame('int', $byMethod['Actions::list']['inputs']['page']);
        $this->assertSame('uuid', $byMethod['Actions::list']['inputs']['token']);
        $this->assertFalse($byMethod['Actions::list']['inputs_complete']);
        $this->assertSame('bool', $byMethod['Actions::search']['inputs']['active']);
        $this->assertFalse($byMethod['Actions::search']['inputs_complete']);
    }

    public function testSymfonyMappedDtoAndFormTypesReachManifest(): void
    {
        file_put_contents($this->dir . '/src/Controller.php', <<<'PHP'
<?php
namespace App\Controller;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;
use Symfony\Component\HttpKernel\Attribute\MapQueryParameter;
use Symfony\Component\HttpKernel\Attribute\MapQueryString;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\IntegerType;
class SearchDto {
    #[Assert\Uuid]
    public string $token;
    public int $limit;
    #[Assert\Type('integer')]
    public mixed $offset;
}
class OrderDto {
    public function __construct(public int $qty, #[Assert\Uuid] public string $id) {}
}
class OrderType extends AbstractType {
    public function buildForm($builder, $options): void {
        $builder->add('count', IntegerType::class);
    }
}
class OrderController {
    #[Route('/orders', methods: ['POST'])]
    public function create(#[MapRequestPayload] OrderDto $order, #[MapQueryParameter(key: 'p')] int $page) {}
    #[Route('/search')]
    public function search(#[MapQueryString] SearchDto $search) {}
    #[Route('/form', methods: ['POST'])]
    public function form() { return $this->createForm(OrderType::class); }
}
PHP);
        $routes = InputSchema::discoverRoutes($this->dir, 'symfony');
        $report = InjectionAnalysis::analyzePath($this->dir);
        $enriched = InputSchema::enrichRoutesWithAst($routes, $report);
        $this->assertSame(['qty' => 'int', 'id' => 'uuid', 'p' => 'int'], $enriched['/orders']['inputs']);
        $this->assertSame('uuid', $enriched['/search']['inputs']['token']);
        $this->assertSame('int', $enriched['/search']['inputs']['limit']);
        $this->assertSame('int', $enriched['/search']['inputs']['offset']);
        $this->assertSame(PathManifest::ALL_METHODS, $enriched['/search']['methods']);
        $this->assertSame('int', $enriched['/form']['inputs']['count']);
        $manifest = PathManifest::buildManifest('symfony', $enriched);
        PathManifest::applyAuditReport($manifest, $report);
        $this->assertSame('uuid', $manifest['routes']['/search']['inputs']['token']);
        $this->assertSame('int', $manifest['routes']['/form']['inputs']['count']);
    }

    public function testSymfonyUnspecifiedMethodsAndPlainPhpInferredMethods(): void
    {
        file_put_contents($this->dir . '/src/Controller.php', <<<'PHP'
<?php
namespace App\Controller;
class Controller {
    #[Route('/shared')]
    public function read() { return $_GET['q']; }
    #[Route('/shared', methods: ['POST'])]
    public function write() {}
}
PHP);
        $routes = InputSchema::discoverRoutes($this->dir, 'symfony');
        $this->assertSame(PathManifest::ALL_METHODS, $routes['/shared']['methods']);
        $enriched = InputSchema::enrichRoutesWithAst($routes, InjectionAnalysis::analyzePath($this->dir));
        $this->assertTrue($enriched['/shared']['methods_inferred']);
        file_put_contents($this->dir . '/index.php', '<?php echo "ok";');
        try {
            $plain = InputSchema::discoverRoutes($this->dir, 'php');
            $this->assertTrue($plain['/index.php']['methods_inferred']);
        } finally {
            @unlink($this->dir . '/index.php');
        }
    }

    public function testSymfonyInitUsesLiveRouterAndAuditsItsController(): void
    {
        file_put_contents($this->dir . '/src/Controller.php', <<<'PHP'
<?php
namespace App\Controller;
use Symfony\Component\HttpKernel\Attribute\MapQueryParameter;
class OrderController {
    public function show(#[MapQueryParameter] int $page) {}
}
PHP);
        $collection = new RouteCollection();
        $route = new Route('/configured', ['_controller' => 'App\\Controller\\OrderController::show']);
        $route->setMethods(['GET']);
        $collection->add('configured', $route);
        $router = new class($collection) {
            public function __construct(private RouteCollection $routes) {}
            public function getRouteCollection(): RouteCollection { return $this->routes; }
        };
        $target = $this->dir . '/paths.json';
        try {
            $tester = new CommandTester(new \AIWAF\Frameworks\Symfony\Command\AiwafInitCommand($router, $this->dir));
            $this->assertSame(0, $tester->execute(['--output' => $target]));
            $manifest = json_decode((string) file_get_contents($target), true);
            $this->assertSame('int', $manifest['routes']['/configured']['inputs']['page']);
        } finally {
            @unlink($target);
        }
    }

    public function testSymfonyClassRouteOnInvokableControllerIsDiscovered(): void
    {
        file_put_contents($this->dir . '/src/Invokable.php', <<<'PHP'
<?php
namespace App\Controller;
#[Route('/health', methods: ['GET'])]
class HealthController {
    public function __invoke() { return 'ok'; }
}
PHP);
        $routes = InputSchema::discoverRoutes($this->dir, 'symfony');
        $this->assertSame(['GET'], $routes['/health']['methods']);
        $this->assertSame('App\\Controller\\HealthController::__invoke', $routes['/health']['view']);
    }

    public function testLaravelAndPlainPhpUseTheSameAuditAndDeclarations(): void
    {
        mkdir($this->dir . '/routes');
        file_put_contents($this->dir . '/routes/web.php', "<?php\nRoute::post('/render', [RenderController::class, 'render']);\n");
        file_put_contents($this->dir . '/src/RenderController.php', <<<'PHP'
<?php
class RenderController {
    #[AiwafInputs(['locale' => 'text'], complete: false)]
    public function render() {
        Blade::render($_POST['template']);
    }
}
PHP);
        $routes = InputSchema::discoverRoutes($this->dir, 'laravel');
        $report = InjectionAnalysis::analyzePath($this->dir);
        $manifest = PathManifest::buildManifest('laravel', InputSchema::enrichRoutesWithAst($routes, $report));
        PathManifest::applyAuditReport($manifest, $report);
        $this->assertSame('text', $manifest['routes']['/render']['inputs']['locale']);
        $this->assertFalse($manifest['routes']['/render']['inputs_complete']);
        $this->assertSame('template', $manifest['routes']['/render']['injection_risks'][0]['sink']);

        file_put_contents($this->dir . '/index.php', "<?php\n\$id = \$_GET['id'];\necho \$id;\n");
        try {
            $plain = InputSchema::discoverRoutes($this->dir, 'php');
            $report = InjectionAnalysis::analyzePath($this->dir);
            $manifest = PathManifest::buildManifest('php', $plain);
            PathManifest::applyAuditReport($manifest, $report);
            $this->assertSame('text', $manifest['routes']['/index.php']['inputs']['id']);
            $this->assertSame('xss', $manifest['routes']['/index.php']['injection_risks'][0]['sink']);
        } finally {
            @unlink($this->dir . '/index.php');
            @unlink($this->dir . '/routes/web.php');
            @rmdir($this->dir . '/routes');
        }
    }

    public function testWordPressRestRoutesAndRequestReadsReachTheManifest(): void
    {
        file_put_contents($this->dir . '/src/routes.php', <<<'PHP'
<?php
use Acme\ItemController;
register_rest_route('acme/v1', '/items/(?P<id>\d+)', [
    'methods' => WP_REST_Server::READABLE,
    'callback' => [ItemController::class, 'show'],
]);
PHP);
        file_put_contents($this->dir . '/src/ItemController.php', <<<'PHP'
<?php
namespace Acme;
class ItemController {
    public function show(\WP_REST_Request $rest) {
        echo $rest->get_param('id');
    }
}
PHP);
        $routes = InputSchema::discoverRoutes($this->dir, 'wordpress');
        $path = '/wp-json/acme/v1/items/{id}';
        $this->assertSame(['GET'], $routes[$path]['methods']);
        file_put_contents($this->dir . '/plugin.php', "<?php\n/* Plugin Name: Acme */\n");
        try {
            $this->assertSame('wordpress', InputSchema::detectFramework($this->dir));
            $this->assertArrayHasKey($path, InputSchema::discoverRoutes($this->dir));
        } finally {
            @unlink($this->dir . '/plugin.php');
        }
        $report = InjectionAnalysis::analyzePath($this->dir);
        $manifest = PathManifest::buildManifest('wordpress', InputSchema::enrichRoutesWithAst($routes, $report));
        PathManifest::applyAuditReport($manifest, $report);
        $this->assertSame('text', $manifest['routes'][$path]['inputs']['id']);
        $this->assertSame('xss', $manifest['routes'][$path]['injection_risks'][0]['sink']);
    }
}
