<?php
namespace AIWAF\RateLimit;

final class SqliteSlidingDriver implements DriverInterface
{
    private \PDO $pdo;
    private $clock;

    public function __construct(\PDO $pdo, ?callable $clock = null)
    {
        $this->pdo = $pdo;
        $this->clock = $clock ?: static function (): float { return microtime(true); };
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS ratelimit_events (id INTEGER PRIMARY KEY, bucket_key TEXT NOT NULL, observed_at REAL NOT NULL)');
        $this->pdo->exec('CREATE INDEX IF NOT EXISTS ratelimit_events_lookup ON ratelimit_events (bucket_key, observed_at)');
        $this->pdo->exec('CREATE INDEX IF NOT EXISTS ratelimit_events_age ON ratelimit_events (observed_at)');
    }

    public function increment(string $key, int $periodSeconds): int
    {
        $now = ($this->clock)();
        $cutoff = $now - max(1, $periodSeconds);
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            // RuntimeConfig limits windows to one day; older rows cannot affect any decision.
            $prune = $this->pdo->prepare('DELETE FROM ratelimit_events WHERE observed_at <= :oldest');
            $prune->execute(['oldest' => $now - 86400]);
            $delete = $this->pdo->prepare('DELETE FROM ratelimit_events WHERE bucket_key = :key AND observed_at <= :cutoff');
            $delete->execute(['key' => $key, 'cutoff' => $cutoff]);
            $insert = $this->pdo->prepare('INSERT INTO ratelimit_events (bucket_key, observed_at) VALUES (:key, :now)');
            $insert->execute(['key' => $key, 'now' => $now]);
            $count = $this->pdo->prepare('SELECT COUNT(*) FROM ratelimit_events WHERE bucket_key = :key AND observed_at > :cutoff');
            $count->execute(['key' => $key, 'cutoff' => $cutoff]);
            $result = (int) $count->fetchColumn();
            // The transaction was opened with BEGIN IMMEDIATE, not PDO::beginTransaction(), so it
            // is closed the same way: before PHP 8.4, PDO::commit() only knows transactions PDO
            // began itself and throws "There is no active transaction".
            $this->pdo->exec('COMMIT');
            return $result;
        } catch (\Throwable $e) {
            try {
                $this->pdo->exec('ROLLBACK');
            } catch (\Throwable $ignored) {
                // Already rolled back, for example by SQLite after a failed statement.
            }
            throw $e;
        }
    }
}
