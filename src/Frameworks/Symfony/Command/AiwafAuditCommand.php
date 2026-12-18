<?php

namespace AIWAF\Frameworks\Symfony\Command;

use AIWAF\Core\InjectionAnalysis;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class AiwafAuditCommand extends Command
{
    protected static $defaultName = 'aiwaf:audit';
    protected static $defaultDescription = 'Run static PHP AST injection & input schema audit via AIWAF';

    protected function configure(): void
    {
        $this->setName('aiwaf:audit')
            ->setDescription('Run static PHP AST injection & input schema audit via AIWAF')
            ->addArgument('path', InputArgument::OPTIONAL, 'Root path to scan', '.')
            ->addOption('format', null, InputOption::VALUE_REQUIRED, 'Output format: text, json, or sarif', 'text')
            ->addOption('include-tests', null, InputOption::VALUE_NONE, 'Include test directories');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $path = (string) $input->getArgument('path');
        $format = strtolower((string) $input->getOption('format'));
        $report = InjectionAnalysis::analyzePath($path, (bool) $input->getOption('include-tests'));

        if ($format === 'json') {
            $output->writeln(InjectionAnalysis::toJson($report));
        } elseif ($format === 'sarif') {
            $output->writeln(InjectionAnalysis::toSarif($report));
        } else {
            $output->writeln(InjectionAnalysis::formatReport($report));
        }

        return !empty($report['findings']) ? Command::FAILURE : Command::SUCCESS;
    }
}
