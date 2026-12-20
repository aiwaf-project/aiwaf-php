<?php

use AIWAF\Core\FormTiming;
use AIWAF\Core\BlockResponses;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestFormTiming extends TestCase
{
    public function testAuthenticatedSessionDetection(): void
    {
        $this->assertTrue(FormTiming::isAuthenticatedSession(['_auth_user_id' => '42'], 'session-id'));
        $this->assertFalse(FormTiming::isAuthenticatedSession(['_auth_user_id' => '42'], ''));
        $this->assertFalse(FormTiming::isAuthenticatedSession([], 'session-id'));
    }

    public function testShortSubmissionAndExpiry(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf-form-' . bin2hex(random_bytes(6));
        $now = 100.0;
        $policy = new FormTiming($dir, static function () use (&$now): float { return $now; });
        try {
            $this->assertSame('allow', $policy->evaluate('203.0.113.1', 'GET', '/contact', 1, 240));
            $now = 100.5;
            $this->assertSame('block', $policy->evaluate('203.0.113.1', 'POST', '/contact', 1, 240));
            $now = 102.0;
            $this->assertSame('allow', $policy->evaluate('203.0.113.1', 'POST', '/contact', 1, 240));
            $now = 341.0;
            $this->assertSame('page_expired', $policy->evaluate('203.0.113.1', 'POST', '/contact', 1, 240));
            $this->assertSame('allow', $policy->evaluate('203.0.113.1', 'POST', '/contact', 1, 240));
            $this->assertSame(409, BlockResponses::pageExpiredResponse()[1]);
        } finally {
            foreach (glob($dir . '/*.time') ?: [] as $file) @unlink($file);
            @rmdir($dir);
        }
    }

    public function testEachFormIsTimedFromItsOwnPage(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf-form-' . bin2hex(random_bytes(6));
        $now = 100.0;
        $policy = new FormTiming($dir, static function () use (&$now): float { return $now; });
        try {
            $this->assertSame('allow', $policy->evaluate('203.0.113.1', 'GET', '/contact', 1, 240));
            $now = 110.0;
            // Another page or an API call in between doesn't restart the contact form's clock.
            $this->assertSame('allow', $policy->evaluate('203.0.113.1', 'GET', '/api/token', 1, 240));
            $now = 110.2;
            // The form posts to another path; its Referer names the page it was on.
            $this->assertSame('allow', $policy->evaluate('203.0.113.1', 'POST', '/contact/send', 1, 240, '/contact'));
            // A post from a page this client never loaded here isn't timed.
            $this->assertSame('allow', $policy->evaluate('203.0.113.1', 'POST', '/other', 1, 240, '/other'));
        } finally {
            foreach (glob($dir . '/*.time') ?: [] as $file) @unlink($file);
            @rmdir($dir);
        }
    }

    public function testLoginHasShorterThreshold(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf-form-' . bin2hex(random_bytes(6));
        $now = 100.0;
        $policy = new FormTiming($dir, static function () use (&$now): float { return $now; });
        try {
            $policy->evaluate('203.0.113.2', 'GET', '/login', 1, 240);
            $now = 100.2;
            $this->assertSame('allow', $policy->evaluate('203.0.113.2', 'POST', '/login', 1, 240));
        } finally {
            foreach (glob($dir . '/*.time') ?: [] as $file) @unlink($file);
            @rmdir($dir);
        }
    }
}
