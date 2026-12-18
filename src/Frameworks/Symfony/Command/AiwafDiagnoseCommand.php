<?php

namespace AIWAF\Frameworks\Symfony\Command;

use AIWAF\Config;
use AIWAF\Core\Telemetry;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class AiwafDiagnoseCommand extends Command
{
    protected static $defaultName = 'aiwaf:diagnose';
    protected static $defaultDescription = 'Validate AIWAF runtime configuration and print storage/backend diagnostics';

    protected function configure(): void
    {
        $this->setName('aiwaf:diagnose')
            ->setDescription('Validate AIWAF runtime configuration and print storage/backend diagnostics')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Emit JSON output');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $runtime = Config::toRuntimeConfig();
        $errors = $runtime->validate();
        $payload = [
            'profile' => $runtime->get('profile'),
            'storage_backend' => $runtime->get('storage.backend'),
            'rate_limit_backend' => $runtime->get('rate_limiting.backend'),
            'logging_middleware_enabled' => $runtime->get('logging_middleware.enabled'),
            'valid' => $errors === [],
            'errors' => $errors,
            'telemetry' => Telemetry::diagnose($runtime),
        ];

        if ((bool) $input->getOption('json')) {
            $output->writeln(json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        } else {
            $output->writeln('AIWAF profile: ' . (string) $payload['profile']);
            $output->writeln('Storage backend: ' . (string) $payload['storage_backend']);
            $output->writeln('Rate limit backend: ' . (string) $payload['rate_limit_backend']);
            foreach (Telemetry::warnings($runtime) as $warning) {
                $output->writeln('<comment>' . $warning . '</comment>');
            }
            if ($errors !== []) {
                foreach ($errors as $err) {
                    $output->writeln('<error>' . $err . '</error>');
                }
            } else {
                $output->writeln('Configuration valid.');
            }
        }

        return $errors === [] ? Command::SUCCESS : Command::FAILURE;
    }
}
