<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use AIWAF\Core\RegexFailure;
use AIWAF\Core\SqlTokenizer;

/** @var \PhpFuzzer\Config $config */
$config->setTarget(static function (string $input): void {
    try {
        SqlTokenizer::classify($input);
        SqlTokenizer::classifyFields($input);
    } catch (RegexFailure $e) {
        // Expected fail-closed signal under pathological PCRE inputs.
    }
});
