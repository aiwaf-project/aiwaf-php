<?php

namespace AIWAF\Frameworks\Symfony;

use AIWAF\Config;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\StorageBackend;
use Symfony\Component\Console\Application;
use Symfony\Component\HttpKernel\Bundle\Bundle;

class AiwafBundle extends Bundle
{
    public function boot(): void
    {
        StorageBackend::setActiveConfig(Config::toRuntimeConfig());
    }

    public function build($container): void
    {
        parent::build($container);

        if (is_object($container) && method_exists($container, 'hasDefinition') && method_exists($container, 'register')) {
            if (!$container->hasDefinition(RuntimeConfig::class)) {
                $container->register(RuntimeConfig::class, RuntimeConfig::class)
                    ->setFactory([Config::class, 'toRuntimeConfig']);
            }
            if (!$container->hasDefinition(AiwafSubscriber::class)) {
                $def = $container->register(AiwafSubscriber::class, AiwafSubscriber::class);
                // The router, so the subscriber can pass the matched route's template.
                if (class_exists(\Symfony\Component\DependencyInjection\Reference::class) && method_exists($def, 'setArguments')) {
                    $def->setArguments([
                        null,
                        new \Symfony\Component\DependencyInjection\Reference('router', \Symfony\Component\DependencyInjection\ContainerInterface::NULL_ON_INVALID_REFERENCE),
                    ]);
                }
                if (method_exists($def, 'addTag')) {
                    $def->addTag('kernel.event_subscriber');
                }
            }
            foreach ($this->getConsoleCommandClasses() as $cmdClass) {
                if (!$container->hasDefinition($cmdClass)) {
                    $def = $container->register($cmdClass, $cmdClass);
                    if ($cmdClass === Command\AiwafInitCommand::class && method_exists($def, 'setArguments')
                        && class_exists(\Symfony\Component\DependencyInjection\Reference::class)) {
                        $projectDir = method_exists($container, 'hasParameter') && $container->hasParameter('kernel.project_dir')
                            ? $container->getParameter('kernel.project_dir') : null;
                        $def->setArguments([
                            new \Symfony\Component\DependencyInjection\Reference('router', \Symfony\Component\DependencyInjection\ContainerInterface::NULL_ON_INVALID_REFERENCE),
                            $projectDir,
                        ]);
                    }
                    if (method_exists($def, 'addTag')) {
                        $def->addTag('console.command');
                    }
                }
            }
        }
    }

    public function registerCommands(Application $application): void
    {
        foreach ($this->getConsoleCommandClasses() as $cmdClass) {
            $application->add(new $cmdClass());
        }
    }

    /**
     * @return array<int, class-string>
     */
    public function getConsoleCommandClasses(): array
    {
        return [
            Command\AiwafAuditCommand::class,
            Command\AiwafDiagnoseCommand::class,
            Command\AiwafInitCommand::class,
        ];
    }
}
