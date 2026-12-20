<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use AIWAF\Core\RegexFailure;
use AIWAF\Core\RouteRisks;

/** @var \PhpFuzzer\Config $config */
$config->setTarget(static function (string $input): void {
    try {
        $compiled = RouteRisks::compileRoute($input);
        if (isset($compiled['pattern'])) {
            @preg_match((string) $compiled['pattern'], '/sample/123');
        }
    } catch (RegexFailure $e) {
        // Expected fail-closed signal under pathological PCRE inputs.
    }
});
