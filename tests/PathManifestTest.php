<?php

namespace AIWAF\Tests\Core;

use PHPUnit\Framework\TestCase;
use AIWAF\Core\ApiDetection;
use AIWAF\Core\AuthDetection;
use AIWAF\Core\PathManifest;

class PathManifestTest extends TestCase
{
    public function testApiDetectionWithJsonResponse()
    {
        $callable = function(): \Illuminate\Http\JsonResponse {
            return new \Illuminate\Http\JsonResponse(['ok' => true]);
        };
        
        $res = ApiDetection::detect($callable, '/api/users');
        $this->assertTrue($res->isApi);
        $this->assertEquals('json', $res->responseType);
        $this->assertContains('path:/api', $res->signals);
        $this->assertContains('return_annotation:Illuminate\Http\JsonResponse', $res->signals);
    }
    
    public function testAuthDetectionWithLoginPath()
    {
        $callable = function() {
            return true;
        };
        
        $res = AuthDetection::detect($callable, '/login');
        $this->assertTrue($res->isAuth);
        $this->assertEquals('login', $res->action);
    }
    
    public function testPathManifestBuildRouteEntry()
    {
        $metadata = [
            'api_confidence' => 0.9,
            'api_signals' => ['JsonResponse'],
            'response_type' => 'json'
        ];
        
        list($path, $entry) = PathManifest::buildRouteEntry('/api/data', ['GET', 'POST'], 'DataController@index', 'api.data', $metadata);
        
        $this->assertEquals('/api/data', $path);
        $this->assertEquals('api', $entry['category']);
        $this->assertEquals('json', $entry['response_type']);
        $this->assertFalse($entry['auth_required']);
        $this->assertTrue($entry['protections']['ai_anomaly']['enabled']);
        $this->assertEquals(120, $entry['protections']['rate_limit']['requests']);
        $this->assertEquals(0.9, $entry['api_confidence']);
    }
    
    public function testPathManifestAdminRoute()
    {
        list($path, $entry) = PathManifest::buildRouteEntry('/admin/dashboard', ['GET']);
        $this->assertEquals('/admin/dashboard', $path);
        $this->assertEquals('admin', $entry['category']);
        $this->assertTrue($entry['auth_required']);
        $this->assertEquals(30, $entry['protections']['rate_limit']['requests']);
    }
}
