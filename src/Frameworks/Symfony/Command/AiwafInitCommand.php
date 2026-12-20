<?php

declare(strict_types=1);

namespace AIWAF\Frameworks\Symfony\Command;

use AIWAF\Core\InjectionAnalysis;
use AIWAF\Core\InputSchema;
use AIWAF\Core\InputSources;
use AIWAF\Core\PathManifest;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/** Build a policy from Symfony's actual router and the project's source audit. */
final class AiwafInitCommand extends Command
{
    protected static $defaultName = 'aiwaf:init';

    public function __construct(private ?object $router = null, private ?string $projectDir = null)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('aiwaf:init')
            ->setDescription('Generate AIWAF route manifest from Symfony routes and source audit')
            ->addArgument('path', InputArgument::OPTIONAL, 'Project source root')
            ->addOption('output', null, InputOption::VALUE_REQUIRED, 'Manifest file path')
            ->addOption('no-audit', null, InputOption::VALUE_NONE, 'Discover routes without source auditing');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $root = (string) ($input->getArgument('path') ?: $this->projectDir ?: getcwd());
        $target = (string) ($input->getOption('output') ?: rtrim($root, '/\\') . '/' . PathManifest::DEFAULT_MANIFEST_PATH);
        try {
            $routes = $this->router !== null ? InputSchema::discoverSymfonyRouter($this->router) : [];
            if ($routes === []) {
                $routes = InputSchema::discoverRoutes($root, 'symfony');
            }
            if ($routes === []) {
                $output->writeln('<error>No Symfony routes found; manifest was not written.</error>');
                return Command::FAILURE;
            }
            $manifest = PathManifest::buildManifest('symfony', $routes);
            if (!$input->getOption('no-audit')) {
                $report = InjectionAnalysis::analyzePath($root, false);
                $routes = InputSchema::enrichRoutesWithAst($routes, $report);
                $manifest = PathManifest::buildManifest('symfony', $routes);
                [$sources, $errors] = InputSources::load();
                if ($errors !== []) {
                    $output->writeln('<error>' . implode('; ', $errors) . '</error>');
                    return Command::FAILURE;
                }
                PathManifest::applyAuditReport($manifest, $report, $sources);
                $unmatched = PathManifest::unmatchedDeclaredRoutes($manifest, $sources);
                if ($unmatched !== []) {
                    $output->writeln('<error>Declared inputs name unknown routes: ' . implode(', ', $unmatched) . '</error>');
                    return Command::FAILURE;
                }
            }
            PathManifest::writeManifest($manifest, $target);
            $output->writeln('Generated ' . $target);
            return Command::SUCCESS;
        } catch (\Throwable $error) {
            $output->writeln('<error>' . $error->getMessage() . '</error>');
            return Command::FAILURE;
        }
    }
}
