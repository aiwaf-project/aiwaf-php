<?php

declare(strict_types=1);

use AIWAF\Core\TrainingEvidence;
use PHPUnit\Framework\TestCase;

final class TestTrainingEvidence extends TestCase
{
    private function row(string $second): array
    {
        return ['ip' => '203.0.113.1', 'timestamp' => new DateTimeImmutable('2026-10-10T00:00:' . $second . '+00:00'), 'path' => '/missing.php', 'status' => '404'];
    }

    public function testReceiptsMatchRustFormatAndSurviveRotation(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_receipts_' . bin2hex(random_bytes(8));
        try {
            $first = new TrainingEvidence($dir);
            $old = [$this->row('00'), $this->row('01')];
            $this->assertSame([0, 1], $first->freshIndices($old));
            $this->assertTrue($first->canBlock('203.0.113.1'));
            $first->commit('203.0.113.1');
            $this->assertFalse($first->canBlock('203.0.113.1'));
            $first->close();

            $state = json_decode((string) file_get_contents($dir . '/training_evidence.json'), true);
            $this->assertSame(1, $state['version']);
            // The same SHA-256 input Rust uses: JSON tuple [ip, UTC ISO timestamp, path, status].
            $this->assertContains('aac9c361119adfe06b69c8ecb3f1d3f76162c89d3eeaa0242f0efa011aee54f2', $state['ips']['203.0.113.1']);

            $second = new TrainingEvidence($dir);
            $this->assertSame([3], $second->freshIndices([$old[1], $old[0], $old[1], $this->row('02')]));
            $this->assertTrue($second->canBlock('203.0.113.1'));
            $second->commit('203.0.113.1');
            $second->close();

            $third = new TrainingEvidence($dir);
            $this->assertSame([], $third->freshIndices([$old[0], $old[1], $this->row('02')]));
            $third->close();
        } finally {
            foreach (glob($dir . '/*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($dir);
        }
    }

    public function testInvalidStateFailsClosed(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_receipts_' . bin2hex(random_bytes(8));
        mkdir($dir, 0700);
        try {
            file_put_contents($dir . '/training_evidence.json', '{broken');
            $this->expectException(RuntimeException::class);
            new TrainingEvidence($dir);
        } finally {
            foreach (glob($dir . '/*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($dir);
        }
    }

    public function testFreshEvidenceIsNotConsumedWithoutCommit(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_receipts_' . bin2hex(random_bytes(8));
        try {
            $first = new TrainingEvidence($dir);
            $this->assertSame([0], $first->freshIndices([$this->row('00')]));
            $this->assertTrue($first->canBlock('203.0.113.1'));
            $first->close();
            $second = new TrainingEvidence($dir);
            $this->assertSame([0], $second->freshIndices([$this->row('00')]));
            $second->close();
        } finally {
            foreach (glob($dir . '/*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($dir);
        }
    }

    public function testLegacyJudgedRowsAreSeededOnce(): void
    {
        $dir = sys_get_temp_dir() . '/aiwaf_receipts_' . bin2hex(random_bytes(8));
        try {
            $first = new TrainingEvidence($dir);
            $this->assertFalse($first->hasStateFile());
            $first->seedPreviouslyJudged([$this->row('00')]);
            $this->assertTrue($first->hasStateFile());
            $first->close();
            $second = new TrainingEvidence($dir);
            $this->assertSame([1], $second->freshIndices([$this->row('00'), $this->row('01')]));
            $second->close();
        } finally {
            foreach (glob($dir . '/*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($dir);
        }
    }
}
