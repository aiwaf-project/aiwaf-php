<?php

namespace AIWAF\Core;

use AIWAF\Config;
use PDO;

/**
 * Runtime storage backend dispatcher supporting memory, file, csv, and db (PDO SQLite).
 */
final class StorageBackend
{
    private const VALID_BACKENDS = ['memory', 'file', 'csv', 'db'];

    /** @var self|null */
    private static ?self $override = null;

    /** Storage supplied by the host application; see useDriver(). */
    private static ?StorageDriver $driver = null;

    /** @var RuntimeConfig|null */
    private static ?RuntimeConfig $activeConfig = null;

    /** @var array<string, array<string, mixed>> */
    private static array $memoryStores = [];

    private string $backend;
    private string $namespace;
    private string $filePath;
    private string $blockedIpsPath;
    private string $keywordStorePath;
    private string $dataDir;
    private ?string $dbPath;
    private ?string $dbDsn;
    private int $permanentThreshold;

    /** @var PDO|null */
    private ?PDO $pdo = null;

    /** @var PolicyCsvStorage|null */
    private ?PolicyCsvStorage $csvStorage = null;

    public function __construct(
        string $backend = 'file',
        array $options = []
    ) {
        $normalized = strtolower(trim($backend));
        $this->backend = self::$driver !== null
            ? 'driver'
            : (in_array($normalized, self::VALID_BACKENDS, true) ? $normalized : 'file');
        $this->namespace = (string) ($options['namespace'] ?? 'default');
        $this->filePath = (string) ($options['file_path'] ?? 'aiwaf_data.json');
        $this->blockedIpsPath = (string) ($options['blocked_ips_path'] ?? Paths::resource('blocked_ips.json'));
        $this->keywordStorePath = (string) ($options['keyword_store_path'] ?? Paths::resource('dynamic_keywords.json'));
        $this->dataDir = (string) ($options['data_dir'] ?? StorageSchema::DEFAULT_DATA_DIR);
        $this->dbPath = isset($options['db_path']) && $options['db_path'] !== '' ? (string) $options['db_path'] : null;
        $this->dbDsn = isset($options['db_dsn']) && $options['db_dsn'] !== '' ? (string) $options['db_dsn'] : null;
        $this->permanentThreshold = (int) ($options['permanent_block_threshold'] ?? 5);
    }

    /**
     * Keeps the blocklist, learned keywords, exempt addresses and blocked countries in storage the
     * host application supplies, in place of storage.backend, until useDriver(null). The backend's
     * name is then "driver".
     */
    public static function useDriver(?StorageDriver $driver): void
    {
        self::$driver = $driver;
    }

    public static function setOverride(?self $backend): void
    {
        self::$override = $backend;
    }

    public static function setActiveConfig(?RuntimeConfig $config): void
    {
        self::$activeConfig = $config;
    }

    public static function resetMemory(?string $namespace = null): void
    {
        if ($namespace === null) {
            self::$memoryStores = [];
            return;
        }
        unset(self::$memoryStores[$namespace]);
    }

    public static function resolve(?RuntimeConfig $config = null): self
    {
        if (self::$override !== null) {
            return self::$override;
        }

        if ($config !== null) {
            return self::fromRuntimeConfig($config);
        }

        if (self::$activeConfig !== null) {
            return self::fromRuntimeConfig(self::$activeConfig);
        }

        return self::fromRuntimeConfig(Config::toRuntimeConfig());
    }

    public static function fromRuntimeConfig(RuntimeConfig $config): self
    {
        $backend = strtolower(trim((string) $config->get('storage.backend', 'file')));
        $dataDir = (string) $config->get('storage.data_dir', StorageSchema::DEFAULT_DATA_DIR);
        $namespace = (string) $config->get('storage.namespace', $dataDir . '|' . $backend);

        return new self($backend, [
            'namespace' => $namespace,
            'file_path' => (string) $config->get('storage.file_path', 'aiwaf_data.json'),
            'blocked_ips_path' => (string) $config->get('blocked_ips_path', Paths::resource('blocked_ips.json')),
            'keyword_store_path' => (string) $config->get('keyword_store_path', Paths::resource('dynamic_keywords.json')),
            'data_dir' => $dataDir,
            'db_path' => (string) $config->get('storage.db_path', ''),
            'db_dsn' => (string) $config->get('storage.db_dsn', ''),
            'permanent_block_threshold' => (int) $config->get('blacklist.permanent_block_threshold', 5),
        ]);
    }

    public function getBackendName(): string
    {
        return $this->backend;
    }

    // ------------------------------------------------------------------
    // Blacklist / IP Blocking
    // ------------------------------------------------------------------

    public function blockIp(
        string $ip,
        string $reason = 'Blocked',
        ?int $durationSeconds = null,
        ?array $extendedInfo = null,
        bool $useReputation = true,
        ?int $permanentThreshold = null
    ): void {
        $threshold = $permanentThreshold ?? $this->permanentThreshold;

        if ($driver = $this->driver()) {
            $existing = $this->getBlock($ip);
            $driver->putBlock($this->buildBlockEntry($ip, $reason, $durationSeconds, $extendedInfo, $useReputation, $threshold, $existing));
            return;
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            BlacklistManager::block(
                $ip,
                $this->blockedIpsPath,
                $reason,
                $durationSeconds,
                $extendedInfo,
                $useReputation,
                $threshold
            );
            return;
        }

        if ($this->backend === 'csv') {
            $csv = $this->csv();
            $existing = $csv->getBlock($ip);
            $effectiveDuration = $durationSeconds;
            if ($useReputation && $effectiveDuration === null) {
                $now = (float) time();
                $decision = Reputation::evaluate($existing ?? [], $reason, $now);
                $effectiveDuration = $decision['offenses'] >= $threshold ? null : ($decision['duration'] ?? Reputation::FIRST_BLOCK_SECONDS);
                $info = $extendedInfo ?? [];
                $info['reputation'] = [
                    'score' => $decision['score'],
                    'offenses' => $decision['offenses'],
                    'reasons' => $decision['reasons'],
                    'reputation_reason' => Reputation::formatBlockReason($decision),
                ];
                $extendedInfo = $info;
            }
            if (!$useReputation && $effectiveDuration === null) {
                // Without reputation, null means permanent, as in the other backends; the CSV store spells that 0.
                $effectiveDuration = 0;
            }
            $csv->blockIp($ip, $reason, $extendedInfo, $effectiveDuration);
            return;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            $existing = $store['blacklist'][$ip] ?? null;
            $entry = $this->buildBlockEntry($ip, $reason, $durationSeconds, $extendedInfo, $useReputation, $threshold, $existing);
            $store['blacklist'][$ip] = $entry;
            return;
        }

        if ($this->backend === 'file') {
            $this->updateJsonFile(function (array &$data) use ($ip, $reason, $durationSeconds, $extendedInfo, $useReputation, $threshold): bool {
                $existing = $data['blacklist'][$ip] ?? null;
                $data['blacklist'][$ip] = $this->buildBlockEntry($ip, $reason, $durationSeconds, $extendedInfo, $useReputation, $threshold, $existing);
                return true;
            });
            return;
        }

        // db
        $existing = $this->getBlock($ip);
        $entry = $this->buildBlockEntry($ip, $reason, $durationSeconds, $extendedInfo, $useReputation, $threshold, $existing);
        $stmt = $this->pdo()->prepare(
            'INSERT INTO aiwaf_blacklist (ip, reason, timestamp, expires_at, extended_json)
             VALUES (:ip, :reason, :ts, :exp, :ext) '
            . ($this->isMysql()
                ? 'ON DUPLICATE KEY UPDATE reason = VALUES(reason), timestamp = VALUES(timestamp),
                   expires_at = VALUES(expires_at), extended_json = VALUES(extended_json)'
                : 'ON CONFLICT(ip) DO UPDATE SET
                   reason = excluded.reason,
                   timestamp = excluded.timestamp,
                   expires_at = excluded.expires_at,
                   extended_json = excluded.extended_json')
        );
        $stmt->execute([
            ':ip' => $ip,
            ':reason' => $entry['reason'],
            ':ts' => $entry['timestamp'],
            ':exp' => $entry['expires_at'],
            ':ext' => json_encode($entry['extended_request_info'] ?? []),
        ]);
    }

    public function unblockIp(string $ip): void
    {
        if ($driver = $this->driver()) {
            $driver->deleteBlock($ip);
            return;
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            BlacklistManager::unblock($ip, $this->blockedIpsPath);
            return;
        }

        if ($this->backend === 'csv') {
            $this->csv()->unblockIp($ip);
            return;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            unset($store['blacklist'][$ip]);
            return;
        }

        if ($this->backend === 'file') {
            $this->updateJsonFile(static function (array &$data) use ($ip): bool {
                unset($data['blacklist'][$ip]);
                return true;
            });
            return;
        }

        $stmt = $this->pdo()->prepare('DELETE FROM aiwaf_blacklist WHERE ip = :ip');
        $stmt->execute([':ip' => $ip]);
    }

    public function isBlocked(string $ip): bool
    {
        return $this->getBlock($ip) !== null;
    }

    public function getBlock(string $ip): ?array
    {
        if ($driver = $this->driver()) {
            $entry = $driver->getBlock($ip);
            if ($entry === null) {
                return null;
            }
            if (!$this->isActive($entry)) {
                $driver->deleteBlock($ip);
                return null;
            }
            return $entry;
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            return BlacklistManager::getEntry($ip, $this->blockedIpsPath);
        }

        if ($this->backend === 'csv') {
            $row = $this->csv()->getBlock($ip);
            if ($row === null) {
                return null;
            }
            if (!$this->isActive($row)) {
                $this->csv()->unblockIp($ip);
                return null;
            }
            return $row;
        }

        $entries = $this->allEntries();
        foreach ($entries as $entry) {
            if (($entry['ip'] ?? '') === $ip) {
                return $entry;
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function allEntries(): array
    {
        if ($driver = $this->driver()) {
            $active = [];
            foreach ($driver->allBlocks() as $entry) {
                if ($this->isActive($entry)) {
                    $active[] = $entry;
                } else {
                    $driver->deleteBlock((string) ($entry['ip'] ?? ''));
                }
            }
            return $active;
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            return BlacklistManager::allEntries($this->blockedIpsPath);
        }

        if ($this->backend === 'csv') {
            $map = $this->csv()->readBlocklistEntries();
            $active = [];
            foreach ($map as $ip => $entry) {
                if ($this->isActive($entry)) {
                    $active[] = $entry;
                }
            }
            return $active;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            $active = [];
            foreach ($store['blacklist'] as $ip => $entry) {
                if ($this->isActive($entry)) {
                    $active[] = $entry;
                } else {
                    unset($store['blacklist'][$ip]);
                }
            }
            return $active;
        }

        if ($this->backend === 'file') {
            $active = [];
            $this->updateJsonFile(function (array &$data) use (&$active): bool {
                $changed = false;
                foreach ($data['blacklist'] as $ip => $entry) {
                    if ($this->isActive($entry)) {
                        $active[] = $entry;
                    } else {
                        unset($data['blacklist'][$ip]);
                        $changed = true;
                    }
                }
                return $changed;
            });
            return $active;
        }

        $rows = $this->pdo()->query('SELECT ip, reason, timestamp, expires_at, extended_json FROM aiwaf_blacklist')->fetchAll(PDO::FETCH_ASSOC);
        $active = [];
        $expiredIps = [];
        foreach ($rows as $row) {
            $ext = json_decode((string) ($row['extended_json'] ?? '{}'), true);
            $entry = [
                'ip' => (string) $row['ip'],
                'reason' => (string) $row['reason'],
                'timestamp' => (float) $row['timestamp'],
                'expires_at' => $row['expires_at'] !== null ? (float) $row['expires_at'] : null,
                'extended_request_info' => is_array($ext) ? $ext : [],
            ];
            if ($this->isActive($entry)) {
                $active[] = $entry;
            } else {
                $expiredIps[] = $entry['ip'];
            }
        }
        foreach ($expiredIps as $expiredIp) {
            $this->unblockIp($expiredIp);
        }
        return $active;
    }

    /**
     * @return array<int, string>
     */
    public function allBlockedIps(): array
    {
        return array_values(array_map(static function (array $entry): string {
            return (string) ($entry['ip'] ?? '');
        }, $this->allEntries()));
    }

    // ------------------------------------------------------------------
    // Dynamic Keywords
    // ------------------------------------------------------------------

    /**
     * @return array<int, string>
     */
    public function readKeywords(): array
    {
        return array_keys($this->readKeywordCounts());
    }

    /**
     * @return array<string, int>
     */
    public function readKeywordCounts(): array
    {
        if ($driver = $this->driver()) {
            return $driver->keywordCounts();
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            return (new KeywordFallbackStore($this->keywordStorePath))->all();
        }

        if ($this->backend === 'csv') {
            $counts = [];
            foreach ($this->csv()->readKeywords() as $kw) {
                $counts[$kw] = 1;
            }
            return $counts;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            return $store['keywords'];
        }

        if ($this->backend === 'file') {
            $data = $this->readJsonFile();
            return $data['keywords'];
        }

        $rows = $this->pdo()->query('SELECT keyword, count FROM aiwaf_keywords')->fetchAll(PDO::FETCH_ASSOC);
        $counts = [];
        foreach ($rows as $row) {
            $counts[(string) $row['keyword']] = (int) $row['count'];
        }
        return $counts;
    }

    public function addKeyword(string $keyword, int $count = 1): void
    {
        $kw = trim($keyword);
        if ($kw === '') {
            return;
        }

        if ($driver = $this->driver()) {
            $driver->addKeyword($kw, $count);
            return;
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            (new KeywordFallbackStore($this->keywordStorePath))->add($kw, $count);
            return;
        }

        if ($this->backend === 'csv') {
            $this->csv()->addKeyword($kw);
            return;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            $store['keywords'][$kw] = ($store['keywords'][$kw] ?? 0) + $count;
            return;
        }

        if ($this->backend === 'file') {
            $this->updateJsonFile(static function (array &$data) use ($kw, $count): bool {
                $data['keywords'][$kw] = ($data['keywords'][$kw] ?? 0) + $count;
                return true;
            });
            return;
        }

        $stmt = $this->pdo()->prepare(
            'INSERT INTO aiwaf_keywords (keyword, count) VALUES (:kw, :cnt) '
            . ($this->isMysql()
                ? 'ON DUPLICATE KEY UPDATE count = count + VALUES(count)'
                : 'ON CONFLICT(keyword) DO UPDATE SET count = aiwaf_keywords.count + excluded.count')
        );
        $stmt->execute([':kw' => $kw, ':cnt' => $count]);
    }

    public function removeKeyword(string $keyword): void
    {
        $kw = trim($keyword);
        if ($kw === '') {
            return;
        }

        if ($driver = $this->driver()) {
            $driver->removeKeyword($kw);
            return;
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            (new KeywordFallbackStore($this->keywordStorePath))->remove($kw);
            return;
        }

        if ($this->backend === 'csv') {
            $this->csv()->removeKeyword($kw);
            return;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            unset($store['keywords'][$kw]);
            return;
        }

        if ($this->backend === 'file') {
            $this->updateJsonFile(static function (array &$data) use ($kw): bool {
                unset($data['keywords'][$kw]);
                return true;
            });
            return;
        }

        $stmt = $this->pdo()->prepare('DELETE FROM aiwaf_keywords WHERE keyword = :kw');
        $stmt->execute([':kw' => $kw]);
    }

    public function resetKeywords(): void
    {
        if ($driver = $this->driver()) {
            $driver->clearKeywords();
            return;
        }

        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            foreach ($this->readKeywords() as $kw) {
                $this->removeKeyword($kw);
            }
            return;
        }

        if ($this->backend === 'csv') {
            foreach ($this->csv()->readKeywords() as $kw) {
                $this->csv()->removeKeyword($kw);
            }
            return;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            $store['keywords'] = [];
            return;
        }

        if ($this->backend === 'file') {
            $this->updateJsonFile(static function (array &$data): bool {
                $data['keywords'] = [];
                return true;
            });
            return;
        }

        $this->pdo()->exec('DELETE FROM aiwaf_keywords');
    }

    // ------------------------------------------------------------------
    // Allowlist & Geo Countries
    // ------------------------------------------------------------------

    /**
     * @return array<int, string>
     */
    public function readAllowlist(): array
    {
        if ($driver = $this->driver()) {
            return array_values(array_map('strval', $driver->allowlist()));
        }
        if ($this->backend === 'csv') {
            return $this->csv()->readAllowlist();
        }
        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            return is_dir($this->dataDir) ? $this->csv()->readAllowlist() : [];
        }
        if ($this->backend === 'memory') {
            return array_values($this->memoryBucket()['allowlist']);
        }
        if ($this->backend === 'file') {
            return array_values($this->readJsonFile()['allowlist']);
        }
        $rows = $this->pdo()->query('SELECT ip FROM aiwaf_allowlist ORDER BY ip ASC')->fetchAll(PDO::FETCH_COLUMN);
        return array_values(array_map('strval', $rows));
    }

    public function updateExemption(string $operation, string $value): bool
    {
        $val = trim($value);
        if ($val === '') {
            return false;
        }

        if ($this->backend === 'csv' || ($this->backend === 'file' && !$this->usesUnifiedJsonFile())) {
            return $this->csv()->updateExemption($operation, $val);
        }

        $op = strtolower(trim($operation));
        $isRemove = $op === 'remove' || strpos($op, 'remove_') === 0;
        $isAdd = $op === 'add' || strpos($op, 'add_') === 0;
        if (!$isRemove && !$isAdd) {
            return false;
        }

        if ($driver = $this->driver()) {
            $isAdd ? $driver->addAllowlist($val) : $driver->removeAllowlist($val);
            return true;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            if ($isAdd) {
                if (!in_array($val, $store['allowlist'], true)) {
                    $store['allowlist'][] = $val;
                }
            } else {
                $store['allowlist'] = array_values(array_filter(
                    $store['allowlist'],
                    static fn (string $item): bool => $item !== $val
                ));
            }
            return true;
        }

        if ($this->backend === 'file') {
            $this->updateJsonFile(static function (array &$data) use ($isAdd, $val): bool {
                if ($isAdd) {
                    if (!in_array($val, $data['allowlist'], true)) {
                        $data['allowlist'][] = $val;
                    }
                } else {
                    $data['allowlist'] = array_values(array_filter(
                        $data['allowlist'],
                        static fn (string $item): bool => $item !== $val
                    ));
                }
                return true;
            });
            return true;
        }

        if ($isAdd) {
            $stmt = $this->pdo()->prepare($this->insertIgnore('aiwaf_allowlist (ip) VALUES (:ip)'));
            $stmt->execute([':ip' => $val]);
        } else {
            $stmt = $this->pdo()->prepare('DELETE FROM aiwaf_allowlist WHERE ip = :ip');
            $stmt->execute([':ip' => $val]);
        }
        return true;
    }

    /**
     * @return array<int, string>
     */
    public function readGeoBlockedCountries(): array
    {
        if ($driver = $this->driver()) {
            return array_values(array_map('strval', $driver->geoCountries()));
        }
        if ($this->backend === 'csv') {
            return $this->csv()->readGeoBlockedCountries();
        }
        if ($this->backend === 'file' && !$this->usesUnifiedJsonFile()) {
            return is_dir($this->dataDir) ? $this->csv()->readGeoBlockedCountries() : [];
        }
        if ($this->backend === 'memory') {
            return array_values($this->memoryBucket()['geo_countries']);
        }
        if ($this->backend === 'file') {
            return array_values($this->readJsonFile()['geo_countries']);
        }
        $rows = $this->pdo()->query('SELECT code FROM aiwaf_geo_countries ORDER BY code ASC')->fetchAll(PDO::FETCH_COLUMN);
        return array_values(array_map('strval', $rows));
    }

    public function updateCountry(string $code, bool $remove = false): void
    {
        $norm = strtoupper(trim($code));
        if ($norm === '') {
            return;
        }

        if ($driver = $this->driver()) {
            $remove ? $driver->removeGeoCountry($norm) : $driver->addGeoCountry($norm);
            return;
        }

        if ($this->backend === 'csv' || ($this->backend === 'file' && !$this->usesUnifiedJsonFile())) {
            $this->csv()->updateCountry($norm, $remove);
            return;
        }

        if ($this->backend === 'memory') {
            $store = &$this->memoryBucket();
            if ($remove) {
                $store['geo_countries'] = array_values(array_filter(
                    $store['geo_countries'],
                    static fn (string $c): bool => $c !== $norm
                ));
            } elseif (!in_array($norm, $store['geo_countries'], true)) {
                $store['geo_countries'][] = $norm;
            }
            return;
        }

        if ($this->backend === 'file') {
            $this->updateJsonFile(static function (array &$data) use ($remove, $norm): bool {
                if ($remove) {
                    $data['geo_countries'] = array_values(array_filter(
                        $data['geo_countries'],
                        static fn (string $c): bool => $c !== $norm
                    ));
                } elseif (!in_array($norm, $data['geo_countries'], true)) {
                    $data['geo_countries'][] = $norm;
                }
                return true;
            });
            return;
        }

        if ($remove) {
            $stmt = $this->pdo()->prepare('DELETE FROM aiwaf_geo_countries WHERE code = :code');
            $stmt->execute([':code' => $norm]);
        } else {
            $stmt = $this->pdo()->prepare($this->insertIgnore('aiwaf_geo_countries (code) VALUES (:code)'));
            $stmt->execute([':code' => $norm]);
        }
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    /** The host application's storage when this backend uses it. */
    private function driver(): ?StorageDriver
    {
        return $this->backend === 'driver' ? self::$driver : null;
    }

    private function usesUnifiedJsonFile(): bool
    {
        return $this->filePath !== '' && $this->filePath !== 'aiwaf_data.json';
    }

    private function csv(): PolicyCsvStorage
    {
        if ($this->csvStorage === null) {
            $this->csvStorage = new PolicyCsvStorage($this->dataDir);
        }
        return $this->csvStorage;
    }

    /**
     * @return array<string, mixed>
     */
    private function &memoryBucket(): array
    {
        if (!isset(self::$memoryStores[$this->namespace])) {
            self::$memoryStores[$this->namespace] = [
                'blacklist' => [],
                'keywords' => [],
                'allowlist' => [],
                'geo_countries' => [],
            ];
        }
        return self::$memoryStores[$this->namespace];
    }

    /**
     * @return array<string, mixed>
     */
    private function buildBlockEntry(
        string $ip,
        string $reason,
        ?int $durationSeconds,
        ?array $extendedInfo,
        bool $useReputation,
        int $threshold,
        ?array $existing
    ): array {
        $now = (float) time();
        $effectiveDuration = $durationSeconds;
        $info = $extendedInfo ?? [];
        $score = $existing['score'] ?? 0;
        $offenses = $existing['offenses'] ?? 0;
        $reasons = $existing['reasons'] ?? [];

        if ($useReputation) {
            $repState = $existing ?? [];
            if (empty($repState['offenses']) && isset($existing['extended_request_info']['reputation'])) {
                $repState = array_merge($repState, (array) $existing['extended_request_info']['reputation']);
            }
            $decision = Reputation::evaluate($repState, $reason, $now);
            $score = $decision['score'];
            $offenses = $decision['offenses'];
            $reasons = $decision['reasons'];
            if ($effectiveDuration === null) {
                $effectiveDuration = $decision['offenses'] >= $threshold ? null : ($decision['duration'] ?? Reputation::FIRST_BLOCK_SECONDS);
            }
            $info['reputation'] = [
                'score' => $score,
                'offenses' => $offenses,
                'reasons' => $reasons,
                'reputation_reason' => Reputation::formatBlockReason($decision),
            ];
        }

        return [
            'ip' => $ip,
            'reason' => $reason,
            'timestamp' => $now,
            'expires_at' => ($effectiveDuration !== null && $effectiveDuration > 0) ? ($now + $effectiveDuration) : null,
            'score' => $score,
            'offenses' => $offenses,
            'reasons' => $reasons,
            'extended_request_info' => $info,
        ];
    }

    private function isActive(array $entry): bool
    {
        if (!isset($entry['expires_at']) || $entry['expires_at'] === null || $entry['expires_at'] === '') {
            return true;
        }
        return ((float) $entry['expires_at']) > (float) time();
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private function readJsonFile(): array
    {
        $default = [
            'blacklist' => [],
            'keywords' => [],
            'allowlist' => [],
            'geo_countries' => [],
        ];
        if (!file_exists($this->filePath)) {
            return $default;
        }
        $raw = @file_get_contents($this->filePath);
        if (!is_string($raw) || $raw === '') {
            return $default;
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return $default;
        }
        return array_merge($default, $decoded);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function writeJsonFile(array $data): void
    {
        $dir = dirname($this->filePath);
        if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
            mkdir($dir, 0777, true);
        }
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if ($json === false) {
            error_log('[AIWAF] Cannot encode the store ' . $this->filePath . ': ' . json_last_error_msg() . '; it was left unchanged.');
            return;
        }
        // Logged rather than thrown: the request being blocked is still refused.
        if (!AtomicFile::write($this->filePath, $json)) {
            error_log('[AIWAF] Cannot write the store ' . $this->filePath . ' (is the disk full?); it was left unchanged.');
        }
    }

    /**
     * Reads the store, applies $change and writes it back, holding an exclusive lock on a file
     * beside it throughout, so changes made at the same time by other requests aren't lost.
     *
     * @param callable(array<string, mixed>&): bool $change returns whether to write the result
     */
    private function updateJsonFile(callable $change): void
    {
        AtomicFile::locked($this->filePath, function () use ($change): void {
            $data = $this->readJsonFile();
            if ($change($data)) {
                $this->writeJsonFile($data);
            }
        });
    }

    private function isMysql(): bool
    {
        return strtolower((string) $this->pdo()->getAttribute(PDO::ATTR_DRIVER_NAME)) === 'mysql';
    }

    /** "INSERT ... unless the key exists", in the database's own syntax. */
    private function insertIgnore(string $target): string
    {
        $driver = strtolower((string) $this->pdo()->getAttribute(PDO::ATTR_DRIVER_NAME));
        if ($driver === 'mysql') {
            return 'INSERT IGNORE INTO ' . $target;
        }
        if ($driver === 'pgsql') {
            return 'INSERT INTO ' . $target . ' ON CONFLICT DO NOTHING';
        }
        return 'INSERT OR IGNORE INTO ' . $target;
    }

    private function pdo(): PDO
    {
        if ($this->pdo !== null) {
            return $this->pdo;
        }

        $dsn = $this->dbDsn;
        if ($dsn === null || $dsn === '') {
            $path = $this->dbPath;
            if ($path === null || $path === '') {
                $path = rtrim($this->dataDir, '/\\') . '/aiwaf_storage.sqlite';
            }
            $dir = dirname($path);
            if ($dir !== '' && $dir !== '.' && !is_dir($dir)) {
                mkdir($dir, 0777, true);
            }
            $dsn = 'sqlite:' . $path;
        }

        $pdo = new PDO($dsn);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        // VARCHAR keys: MySQL can't index TEXT without a length (SQLite treats both alike).
        $pdo->exec('CREATE TABLE IF NOT EXISTS aiwaf_blacklist (
            ip VARCHAR(64) PRIMARY KEY,
            reason TEXT NOT NULL,
            timestamp REAL NOT NULL,
            expires_at REAL NULL,
            extended_json TEXT NOT NULL
        )');
        $pdo->exec('CREATE TABLE IF NOT EXISTS aiwaf_keywords (
            keyword VARCHAR(255) PRIMARY KEY,
            count INTEGER NOT NULL DEFAULT 1
        )');
        $pdo->exec('CREATE TABLE IF NOT EXISTS aiwaf_allowlist (
            ip VARCHAR(255) PRIMARY KEY
        )');
        $pdo->exec('CREATE TABLE IF NOT EXISTS aiwaf_geo_countries (
            code VARCHAR(8) PRIMARY KEY
        )');

        $this->pdo = $pdo;
        return $this->pdo;
    }
}
