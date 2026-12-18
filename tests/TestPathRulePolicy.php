<?php

use AIWAF\Core\PathRulePolicy;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\PathManifest;
use AIWAF\Config;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestPathRulePolicy extends TestCase
{
    public function testLongestMatchingPrefixControlsRateOverride(): void
    {
        $rules = [
            ['PREFIX' => '/api/', 'RATE_LIMIT' => ['MAX' => 100]],
            ['PREFIX' => '/api/admin/', 'RATE_LIMIT' => ['MAX' => 3, 'WINDOW' => 20, 'FLOOD' => 8]],
        ];
        $this->assertSame(['MAX' => 3, 'WINDOW' => 20, 'FLOOD' => 8], PathRulePolicy::rateOverrides('/api/admin/users', $rules));
        $this->assertSame(['MAX' => 100], PathRulePolicy::rateOverrides('/api/users', $rules));
        $this->assertSame([], PathRulePolicy::rateOverrides('/apiary/users', $rules));
    }

    public function testEnvironmentLoadsPathRules(): void
    {
        $before = getenv('AIWAF_PATH_RULES');
        putenv('AIWAF_PATH_RULES=[{"PREFIX":"/api/","RATE_LIMIT":{"MAX":3}}]');
        try {
            $config = new RuntimeConfig([], null, true);
            $this->assertSame(3, PathRulePolicy::rateOverrides('/api/users', $config->get('path_rules'))['MAX']);
        } finally {
            if ($before === false) putenv('AIWAF_PATH_RULES');
            else putenv('AIWAF_PATH_RULES=' . $before);
        }
    }

    public function testManifestCompilesRateAndDisabledMiddleware(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'aiwaf_manifest_');
        file_put_contents($path, json_encode(['routes' => [
            '/api/users' => ['protections' => [
                'rate_limit' => ['requests' => 4, 'window_seconds' => 20],
                'honeypot' => ['enabled' => false],
            ]],
        ]]));
        try {
            $rules = PathManifest::loadRules($path);
            $this->assertSame(['MAX' => 4, 'WINDOW' => 20], PathRulePolicy::rateOverrides('/api/users/1', $rules));
            $this->assertSame(['honeypot'], PathRulePolicy::bestRule('/api/users/1', $rules)['DISABLE']);
            $before = getenv('AIWAF_PATH_MANIFEST');
            putenv('AIWAF_PATH_MANIFEST=' . $path);
            try {
                $this->assertSame(['MAX' => 4, 'WINDOW' => 20],
                    PathRulePolicy::rateOverrides('/api/users/1', Config::toRuntimeConfig()->get('path_rules')));
            } finally {
                if ($before === false) putenv('AIWAF_PATH_MANIFEST');
                else putenv('AIWAF_PATH_MANIFEST=' . $before);
            }
        } finally {
            @unlink($path);
        }
    }
}
