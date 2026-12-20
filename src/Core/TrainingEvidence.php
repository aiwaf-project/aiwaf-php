<?php

declare(strict_types=1);

namespace AIWAF\Core;

/** Persistent, non-expiring request receipts compatible with aiwaf_core's ReceiptLedger. */
final class TrainingEvidence
{
    private string $path;
    /** @var resource|null */
    private $lock;
    /** @var array<string, array<string, true>> */
    private array $committed = [];
    /** @var array<string, array<string, true>> */
    private array $seen = [];
    /** @var array<string, true> */
    private array $freshIps = [];
    /** @var array<string, true> */
    private array $acted = [];
    private bool $stateExisted = false;

    public function __construct(string $directory)
    {
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create AIWAF training evidence directory');
        }
        $this->path = rtrim($directory, '/\\') . '/training_evidence.json';
        $lock = @fopen(rtrim($directory, '/\\') . '/training_evidence.lock', 'c+');
        if ($lock === false) {
            throw new \RuntimeException('Cannot open AIWAF training evidence lock');
        }
        $this->lock = $lock;
        try {
            $deadline = microtime(true) + 60;
            while (!@flock($lock, LOCK_EX | LOCK_NB)) {
                if (microtime(true) >= $deadline) {
                    throw new \RuntimeException('Another AIWAF trainer holds the evidence lock');
                }
                usleep(100000);
            }
            if (file_exists($this->path)) {
                $this->stateExisted = true;
                $json = @file_get_contents($this->path);
                if ($json === false) {
                    throw new \RuntimeException('Cannot read AIWAF training evidence state');
                }
            } else {
                $json = '{"version":1,"ips":{}}';
            }
            $state = json_decode($json);
            if (!is_object($state) || ($state->version ?? null) !== 1 || !isset($state->ips) || !is_object($state->ips)) {
                throw new \RuntimeException('Invalid AIWAF training evidence state');
            }
            foreach ($state->ips as $ip => $receipts) {
                if (!is_array($receipts)) {
                    throw new \RuntimeException('Invalid AIWAF training evidence state');
                }
                foreach ($receipts as $receipt) {
                    if (!is_string($receipt) || preg_match('/^[a-fA-F0-9]{64}$/D', $receipt) !== 1) {
                        throw new \RuntimeException('Invalid AIWAF training evidence state');
                    }
                    $this->committed[(string) $ip][$receipt] = true;
                }
            }
        } catch (\Throwable $error) {
            $this->close();
            throw $error;
        }
    }

    /** @param array<int, array<string, mixed>> $records @return array<int, int> */
    public function freshIndices(array $records): array
    {
        $this->assertOpen();
        $indices = [];
        foreach ($records as $index => $record) {
            $ip = (string) ($record['ip'] ?? '');
            $timestamp = $record['timestamp'] ?? '';
            if ($timestamp instanceof \DateTimeInterface) {
                $utc = \DateTimeImmutable::createFromInterface($timestamp)->setTimezone(new \DateTimeZone('UTC'));
                $stamp = $utc->format('Y-m-d\TH:i:s');
                if ($utc->format('u') !== '000000') {
                    $stamp .= '.' . $utc->format('u');
                }
            } else {
                $stamp = (string) $timestamp;
            }
            $bytes = json_encode([$ip, $stamp, (string) ($record['path'] ?? ''), (string) ($record['status'] ?? '')], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            $receipt = hash('sha256', $bytes);
            $this->seen[$ip][$receipt] = true;
            if (!isset($this->committed[$ip][$receipt])) {
                $indices[] = (int) $index;
                $this->freshIps[$ip] = true;
            }
        }
        return $indices;
    }

    public function canBlock(string $ip): bool
    {
        return $this->lock !== null && isset($this->freshIps[$ip]) && !isset($this->acted[$ip]);
    }

    public function hasStateFile(): bool
    {
        return $this->stateExisted;
    }

    /** Import requests already judged by the former timestamp mark during a one-time upgrade. */
    public function seedPreviouslyJudged(array $records): void
    {
        $this->assertOpen();
        if ($this->stateExisted || $records === []) {
            return;
        }
        $this->freshIndices($records);
        $next = $this->committed;
        foreach ($this->seen as $ip => $receipts) {
            foreach ($receipts as $receipt => $_) {
                $next[$ip][$receipt] = true;
            }
        }
        $this->persist($next);
        $this->committed = $next;
        $this->seen = [];
        $this->freshIps = [];
        $this->stateExisted = true;
    }

    public function commit(string $ip): void
    {
        $this->assertOpen();
        if (!$this->canBlock($ip)) {
            throw new \RuntimeException('No fresh training evidence for this IP');
        }
        $next = $this->committed;
        foreach ($this->seen[$ip] ?? [] as $receipt => $_) {
            $next[$ip][$receipt] = true;
        }
        $this->persist($next);
        $this->committed = $next;
        $this->acted[$ip] = true;
        $this->stateExisted = true;
    }

    /** @param array<string, array<string, true>> $next */
    private function persist(array $next): void
    {
        ksort($next);
        $ips = new \stdClass();
        foreach ($next as $address => $receipts) {
            $hashes = array_keys($receipts);
            sort($hashes, SORT_STRING);
            $ips->{(string) $address} = $hashes;
        }
        $json = json_encode(['version' => 1, 'ips' => $ips], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $temporary = $this->path . '.tmp';
        $handle = @fopen($temporary, 'wb');
        if ($handle === false) {
            throw new \RuntimeException('Cannot persist AIWAF training evidence state');
        }
        try {
            $offset = 0;
            while ($offset < strlen($json)) {
                $written = fwrite($handle, substr($json, $offset));
                if ($written === false || $written === 0) {
                    throw new \RuntimeException('Cannot persist AIWAF training evidence state');
                }
                $offset += $written;
            }
            if (!fflush($handle) || (function_exists('fsync') && !fsync($handle))) {
                throw new \RuntimeException('Cannot persist AIWAF training evidence state');
            }
        } finally {
            fclose($handle);
        }
        if (!@rename($temporary, $this->path)) {
            throw new \RuntimeException('Cannot persist AIWAF training evidence state');
        }
    }

    public function close(): void
    {
        if ($this->lock !== null) {
            flock($this->lock, LOCK_UN);
            fclose($this->lock);
            $this->lock = null;
        }
    }

    private function assertOpen(): void
    {
        if ($this->lock === null) {
            throw new \RuntimeException('Training evidence is closed');
        }
    }
}
