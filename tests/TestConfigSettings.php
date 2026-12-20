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

    public function testProxySettingsGivenInCodeWinOverTheEnvironment(): void
    {
        $this->setEnv('AIWAF_TRUSTED_PROXIES', '10.0.0.0/8');
        $this->setEnv('AIWAF_PROXY_HEADER', 'x-forwarded-for');
        $viaCloudflare = ['REMOTE_ADDR' => '173.245.48.10', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'];
        $viaPrivate = ['REMOTE_ADDR' => '10.1.2.3', 'HTTP_X_FORWARDED_FOR' => '198.51.100.8', 'HTTP_X_REAL_IP' => '198.51.100.9'];
        // From the environment: only the private proxy is trusted, and only its X-Forwarded-For.
        self::assertSame('173.245.48.10', \AIWAF\Core\TrustedProxy::resolve($viaCloudflare));
        self::assertSame('198.51.100.8', \AIWAF\Core\TrustedProxy::resolve($viaPrivate));

        Config::useSettings(['security' => ['trusted_proxies' => ['cloudflare'], 'proxy_header' => 'x-real-ip']]);
        self::assertSame('x-real-ip', \AIWAF\Core\TrustedProxy::proxyHeaderMode());
        // Cloudflare is now trusted, the private proxy isn't, and X-Real-IP is the header read.
        self::assertSame('10.1.2.3', \AIWAF\Core\TrustedProxy::resolve($viaPrivate));
        self::assertSame('173.245.48.10', \AIWAF\Core\TrustedProxy::resolve($viaCloudflare));
        self::assertSame('198.51.100.7', \AIWAF\Core\TrustedProxy::resolve(['HTTP_X_REAL_IP' => '198.51.100.7'] + $viaCloudflare));
        // A comma-separated string works too, and an empty list trusts no proxy.
        Config::useSettings(['security.trusted_proxies' => 'default,cloudflare']);
        self::assertSame('198.51.100.7', \AIWAF\Core\TrustedProxy::resolve($viaCloudflare));
        Config::useSettings(['security' => ['trusted_proxies' => []]]);
        self::assertSame('10.1.2.3', \AIWAF\Core\TrustedProxy::resolve($viaPrivate));

        // Cleared, the environment applies again.
        Config::useSettings([]);
        self::assertSame('198.51.100.8', \AIWAF\Core\TrustedProxy::resolve($viaPrivate));
        self::assertSame('x-forwarded-for', \AIWAF\Core\TrustedProxy::proxyHeaderMode());
    }

    private function setEnv(string $name, string $value): void
    {
        if (!array_key_exists($name, $this->savedEnv)) {
            $this->savedEnv[$name] = getenv($name);
        }
        putenv($name . '=' . $value);
    }
}
