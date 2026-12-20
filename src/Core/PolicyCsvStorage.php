<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Canonical policy CSV backend mirroring Python's PolicyCSVStorage.
 */
final class PolicyCsvStorage
{
    public const BLOCKLIST_CSV = 'blocklist.csv';
    public const ALLOWLIST_CSV = 'allowlist.csv';
    public const KEYWORDS_CSV = 'keywords.csv';
    public const GEO_BLOCKED_COUNTRIES_CSV = 'geo_blocked_countries.csv';
    public const PATH_EXEMPTIONS_CSV = 'path_exemptions.csv';

    public const CSV_HEADERS = [
        self::BLOCKLIST_CSV => ['ip', 'reason', 'reputation_reason', 'score', 'offenses', 'reasons', 'blocked_at', 'duration', 'expires_at', 'permanent', 'extended_request_info'],
        self::ALLOWLIST_CSV => ['ip', 'added_date'],
        self::KEYWORDS_CSV => ['keyword', 'added_date'],
        self::GEO_BLOCKED_COUNTRIES_CSV => ['country', 'added_date'],
        self::PATH_EXEMPTIONS_CSV => ['path', 'reason', 'added_date'],
    ];

    private string $dataDir;
    /** @var callable */
    private $clock;

    public function __construct(?string $dataDir = null, ?callable $clock = null)
    {
        $resolved = $dataDir ?: (\AIWAF\Core\Env::path('AIWAF_DATA_DIR') ?: \AIWAF\Core\Env::fromRoot(StorageSchema::DEFAULT_DATA_DIR));
        $this->dataDir = rtrim((string) $resolved, DIRECTORY_SEPARATOR);
        $this->clock = $clock ?: static function (): float {
            return microtime(true);
        };
        StorageOps::ensureCsvFiles($this->dataDir, self::CSV_HEADERS);
    }

    public function getDataDir(): string
    {
        return $this->dataDir;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getBlock(string $ip): ?array
    {
        $entries = $this->readBlocklistMap();
        if (!isset($entries[$ip])) {
            return null;
        }
        $entry = $entries[$ip];
        $now = (float) ($this->clock)();
        if (empty($entry['permanent']) && $entry['expires_at'] !== null && (float) $entry['expires_at'] <= $now) {
            return null;
        }
        $entry['ip'] = $ip;
        return $entry;
    }

    /**
     * @param array<string, mixed>|null $info
     */
    public function blockIp(string $ip, string $reason, ?array $info = null, ?int $duration = null): array
    {
        return StorageOps::withStoreLock($this->dataDir, fn () => $this->lockedBlockIp($ip, $reason, $info, $duration));
    }

    private function lockedBlockIp(string $ip, string $reason, ?array $info, ?int $duration): array
    {
        $now = (float) ($this->clock)();
        $existing = $this->getBlock($ip) ?? [];
        $decision = Reputation::evaluate($existing, $reason, $now);
        $effective = $duration === null ? ($decision['duration'] ?? Reputation::FIRST_BLOCK_SECONDS) : $duration;
        $permanent = $effective <= 0;

        $entry = [
            'ip' => $ip,
            'reason' => $reason,
            'reputation_reason' => Reputation::formatBlockReason($decision),
            'score' => $decision['score'],
            'offenses' => $decision['offenses'],
            'reasons' => $decision['reasons'],
            'blocked_at' => $now,
            'duration' => $permanent ? null : $effective,
            'expires_at' => $permanent ? null : ($now + $effective),
            'permanent' => $permanent,
            'extended_request_info' => $info,
        ];

        $blocks = $this->readBlocklistMap();
        $blocks[$ip] = $entry;
        $this->writeBlocklistMap($blocks);
        return $entry;
    }

    public function unblockIp(string $ip): bool
    {
        return StorageOps::withStoreLock($this->dataDir, fn () => $this->lockedUnblockIp($ip));
    }

    private function lockedUnblockIp(string $ip): bool
    {
        $blocks = $this->readBlocklistMap();
        if (!isset($blocks[$ip])) {
            return false;
        }
        unset($blocks[$ip]);
        $this->writeBlocklistMap($blocks);
        return true;
    }

    /**
     * @return array<int, string>
     */
    public function readAllowlist(): array
    {
        return StorageOps::readCsvSet($this->dataDir, self::ALLOWLIST_CSV, 'ip', self::CSV_HEADERS);
    }

    public function updateExemption(string $operation, string $value): bool
    {
        return StorageOps::withStoreLock($this->dataDir, fn () => $this->lockedUpdateExemption($operation, $value));
    }

    private function lockedUpdateExemption(string $operation, string $value): bool
    {
        $op = strtolower(trim($operation));
        $remove = $op === 'remove' || strpos($op, 'remove_') === 0;
        $items = $this->readAllowlist();
        $existed = in_array($value, $items, true);
        if ($remove) {
            $items = array_values(array_filter($items, static function (string $item) use ($value): bool {
                return $item !== $value;
            }));
        } elseif (!$existed) {
            $items[] = $value;
        }
        $rows = [];
        $nowIso = StorageOps::nowIso();
        foreach ($items as $item) {
            $rows[] = [$item, $nowIso];
        }
        StorageOps::rewriteCsvRows($this->dataDir, self::ALLOWLIST_CSV, $rows, self::CSV_HEADERS);
        return $remove ? $existed : true;
    }

    /**
     * @return array<int, string>
     */
    public function readKeywords(): array
    {
        return StorageOps::readCsvSet($this->dataDir, self::KEYWORDS_CSV, 'keyword', self::CSV_HEADERS);
    }

    public function addKeyword(string $keyword): void
    {
        StorageOps::withStoreLock($this->dataDir, fn () => $this->lockedAddKeyword($keyword));
    }

    private function lockedAddKeyword(string $keyword): void
    {
        $existing = $this->readKeywords();
        if (in_array($keyword, $existing, true)) {
            return;
        }
        StorageOps::appendCsvRow($this->dataDir, self::KEYWORDS_CSV, [$keyword, StorageOps::nowIso()], self::CSV_HEADERS);
    }

    public function removeKeyword(string $keyword): bool
    {
        return StorageOps::withStoreLock($this->dataDir, fn () => $this->lockedRemoveKeyword($keyword));
    }

    private function lockedRemoveKeyword(string $keyword): bool
    {
        $existing = $this->readKeywords();
        if (!in_array($keyword, $existing, true)) {
            return false;
        }
        $nowIso = StorageOps::nowIso();
        $rows = [];
        foreach ($existing as $kw) {
            if ($kw !== $keyword) {
                $rows[] = [$kw, $nowIso];
            }
        }
        StorageOps::rewriteCsvRows($this->dataDir, self::KEYWORDS_CSV, $rows, self::CSV_HEADERS);
        return true;
    }

    /**
     * @return array<int, string>
     */
    public function readGeoBlockedCountries(): array
    {
        $countries = StorageOps::readCsvSet($this->dataDir, self::GEO_BLOCKED_COUNTRIES_CSV, 'country', self::CSV_HEADERS);
        return array_values(array_unique(array_map('strtoupper', $countries)));
    }

    public function updateCountry(string $code, bool $remove = false): void
    {
        StorageOps::withStoreLock($this->dataDir, fn () => $this->lockedUpdateCountry($code, $remove));
    }

    private function lockedUpdateCountry(string $code, bool $remove): void
    {
        $code = strtoupper(trim($code));
        if ($code === '') {
            return;
        }
        $existing = $this->readGeoBlockedCountries();
        if ($remove) {
            $existing = array_values(array_filter($existing, static function (string $c) use ($code): bool {
                return $c !== $code;
            }));
        } elseif (!in_array($code, $existing, true)) {
            $existing[] = $code;
        }
        $nowIso = StorageOps::nowIso();
        $rows = [];
        foreach ($existing as $c) {
            $rows[] = [$c, $nowIso];
        }
        StorageOps::rewriteCsvRows($this->dataDir, self::GEO_BLOCKED_COUNTRIES_CSV, $rows, self::CSV_HEADERS);
    }

    /**
     * @return array<string, string>
     */
    public function readPathExemptions(): array
    {
        return StorageOps::readCsvDict($this->dataDir, self::PATH_EXEMPTIONS_CSV, 'path', 'reason', self::CSV_HEADERS);
    }

    public function updatePathExemption(string $path, string $reason = '', bool $remove = false): bool
    {
        return StorageOps::withStoreLock($this->dataDir, fn () => $this->lockedUpdatePathExemption($path, $reason, $remove));
    }

    private function lockedUpdatePathExemption(string $path, string $reason, bool $remove): bool
    {
        $norm = trim($path);
        if ($norm === '') {
            return false;
        }
        $items = $this->readPathExemptions();
        $dates = StorageOps::readCsvDict($this->dataDir, self::PATH_EXEMPTIONS_CSV, 'path', 'added_date', self::CSV_HEADERS);
        $existed = array_key_exists($norm, $items);
        if ($remove) {
            unset($items[$norm]);
        } else {
            $items[$norm] = $reason !== '' ? $reason : 'Manual exemption';
        }
        $rows = [];
        $nowIso = StorageOps::nowIso();
        foreach ($items as $p => $r) {
            // Only a new path gets today's date; existing rows keep theirs.
            $rows[] = [$p, $r, ($dates[$p] ?? '') !== '' ? $dates[$p] : $nowIso];
        }
        StorageOps::rewriteCsvRows($this->dataDir, self::PATH_EXEMPTIONS_CSV, $rows, self::CSV_HEADERS);
        return $remove ? $existed : true;
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    public function readBlocklistEntries(): array
    {
        return $this->readBlocklistMap();
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private function readBlocklistMap(): array
    {
        StorageOps::ensureCsvFiles($this->dataDir, self::CSV_HEADERS);
        $path = $this->dataDir . DIRECTORY_SEPARATOR . self::BLOCKLIST_CSV;
        $fh = @fopen($path, 'r');
        if ($fh === false) {
            return [];
        }
        $map = [];
        try {
            // A writer holds an exclusive lock while it rewrites the file.
            flock($fh, LOCK_SH);
            $header = fgetcsv($fh, 0, ',', '"', '\\');
            if (!is_array($header)) {
                return [];
            }
            $idx = array_flip($header);
            while (($row = fgetcsv($fh, 0, ',', '"', '\\')) !== false) {
                $ip = isset($idx['ip'], $row[$idx['ip']]) ? trim((string) $row[$idx['ip']]) : '';
                if ($ip === '') {
                    continue;
                }
                $reasonsRaw = isset($idx['reasons'], $row[$idx['reasons']]) ? (string) $row[$idx['reasons']] : '[]';
                $reasons = json_decode($reasonsRaw, true);
                $infoRaw = isset($idx['extended_request_info'], $row[$idx['extended_request_info']]) ? (string) $row[$idx['extended_request_info']] : '';
                $info = $infoRaw !== '' ? json_decode($infoRaw, true) : null;
                $durRaw = isset($idx['duration'], $row[$idx['duration']]) ? (string) $row[$idx['duration']] : '';
                $expRaw = isset($idx['expires_at'], $row[$idx['expires_at']]) ? (string) $row[$idx['expires_at']] : '';
                $permRaw = isset($idx['permanent'], $row[$idx['permanent']]) ? (string) $row[$idx['permanent']] : 'false';

                $map[$ip] = [
                    'ip' => $ip,
                    'reason' => (string) ($row[$idx['reason'] ?? -1] ?? ''),
                    'reputation_reason' => (string) ($row[$idx['reputation_reason'] ?? -1] ?? ''),
                    'score' => (int) ($row[$idx['score'] ?? -1] ?? 0),
                    'offenses' => (int) ($row[$idx['offenses'] ?? -1] ?? 0),
                    'reasons' => is_array($reasons) ? $reasons : [],
                    'blocked_at' => (float) ($row[$idx['blocked_at'] ?? -1] ?? 0),
                    'duration' => $durRaw !== '' ? (int) $durRaw : null,
                    'expires_at' => $expRaw !== '' ? (float) $expRaw : null,
                    'permanent' => strtolower($permRaw) === 'true' || $permRaw === '1',
                    'extended_request_info' => is_array($info) ? $info : null,
                ];
            }
        } finally {
            fclose($fh);
        }
        return $map;
    }

    /**
     * @param array<string, array<string, mixed>> $blocks
     */
    private function writeBlocklistMap(array $blocks): void
    {
        $rows = [];
        foreach ($blocks as $ip => $entry) {
            $rows[] = [
                (string) $ip,
                (string) ($entry['reason'] ?? ''),
                (string) ($entry['reputation_reason'] ?? ''),
                (string) ((int) ($entry['score'] ?? 0)),
                (string) ((int) ($entry['offenses'] ?? 0)),
                json_encode($entry['reasons'] ?? []) ?: '[]',
                (string) ($entry['blocked_at'] ?? 0.0),
                $entry['duration'] === null ? '' : (string) $entry['duration'],
                $entry['expires_at'] === null ? '' : (string) $entry['expires_at'],
                !empty($entry['permanent']) ? 'true' : 'false',
                $entry['extended_request_info'] !== null ? (json_encode($entry['extended_request_info']) ?: '') : '',
            ];
        }
        StorageOps::rewriteCsvRows($this->dataDir, self::BLOCKLIST_CSV, $rows, self::CSV_HEADERS);
    }
}
