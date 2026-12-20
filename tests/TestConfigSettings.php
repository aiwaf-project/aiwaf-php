<?php

declare(strict_types=1);

use AIWAF\Config;
use AIWAF\Core\StorageBackend;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestConfigSettings extends TestCase
{
    private array $savedEnv = [];

    protected function tearDown(): void
    {
        Config::useSettings([]);
        foreach ($this->savedEnv as $name => $value) {
            if ($value === false) {
                putenv($name);
            } else {
                putenv($name . '=' . $value);
            }
        }
        $this->savedEnv = [];
    }

    public function testSettingsGivenInCodeWinOverTheEnvironment(): void
    {
        $this->setEnv('AIWAF_RATE_MAX_REQUESTS', '99');
        $this->setEnv('AIWAF_HEADER_VALIDATION_ENABLED', 'true');
        Config::useSettings([
            'rate_limiting' => ['max_requests' => 7],
            'header_validation' => ['enabled' => false, 'verify_crawlers' => false],
            'exempt_paths' => ['/only-this'],
            'storage.backend' => 'memory',
        ]);
        $config = Config::toRuntimeConfig();
        self::assertSame(7, $config->get('rate_limiting.max_requests'));
        self::assertFalse($config->get('header_validation.enabled'));
        self::assertFalse($config->get('header_validation.verify_crawlers'));
        // A list replaces the default list.
        self::assertSame(['/only-this'], $config->get('exempt_paths'));
        // The dotted key set one value; the rest of the section keeps its defaults.
        self::assertSame('memory', StorageBackend::fromRuntimeConfig($config)->getBackendName());
        self::assertNotNull($config->get('rate_limiting.flood_threshold'));
        // Strings are read as their variable would be.
        Config::useSettings(['header_validation' => ['enabled' => 'off']]);
        self::assertFalse(Config::toRuntimeConfig()->get('header_validation.enabled'));
    }

    public function testTheProfileDoesNotChangeAValueGivenInCode(): void
    {
        Config::useSettings(['profile' => 'strict']);
        $halved = (int) Config::toRuntimeConfig()->get('rate_limiting.max_requests');
        Config::useSettings(['profile' => 'strict', 'rate_limiting' => ['max_requests' => 50], 'injection_risk' => ['mode' => 'log']]);
        $config = Config::toRuntimeConfig();
        self::assertSame(50, $config->get('rate_limiting.max_requests'));
        self::assertSame('log', $config->get('injection_risk.mode'));
        // The rest still follows the profile.
        self::assertTrue($config->get('header_validation.enabled'));
        self::assertLessThan(50, $halved);
    }

    public function testClearingTheSettings(): void
    {
        $default = Config::toRuntimeConfig()->get('rate_limiting.max_requests');
        Config::useSettings(['rate_limiting' => ['max_requests' => 3]]);
        self::assertSame(3, Config::toRuntimeConfig()->get('rate_limiting.max_requests'));
        Config::useSettings([]);
        self::assertSame($default, Config::toRuntimeConfig()->get('rate_limiting.max_requests'));
    }

    private function setEnv(string $name, string $value): void
    {
        if (!array_key_exists($name, $this->savedEnv)) {
            $this->savedEnv[$name] = getenv($name);
        }
        putenv($name . '=' . $value);
    }
}
