<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use AIWAF\Core\RcePolicy;
use AIWAF\Core\RegexFailure;

/** @var \PhpFuzzer\Config $config */
$config->setTarget(static function (string $input): void {
    try {
        RcePolicy::classify($input);
        RcePolicy::classifyFields($input);
    } catch (RegexFailure $e) {
        // Expected fail-closed signal under pathological PCRE inputs.
    }
});
