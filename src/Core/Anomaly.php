<?php

declare(strict_types=1);

namespace AIWAF\Core;

/**
 * Shared anomaly detection decision engine ported from aiwaf.core.anomaly.
 */
final class Anomaly
{
    /**
     * @param array<int, string> $staticKeywords
     */
    public static function computeKwHits(string $pathLower, array $staticKeywords): int
    {
        $hits = 0;
        foreach ($staticKeywords as $kw) {
            if ($kw !== '' && strpos($pathLower, strtolower($kw)) !== false) {
                $hits++;
            }
        }
        return $hits;
    }

    /**
     * @param array<int, array{0:float, 1:string, 2:int, 3:float}> $history
     * @return array<int, array{0:float, 1:string, 2:int, 3:float}>
     */
    public static function trimHistory(array $history, float $now, float $windowSeconds): array
    {
        $window = max($windowSeconds, 1.0);
        $kept = [];
        foreach ($history as $entry) {
            if (($now - (float) $entry[0]) < $window) {
                $kept[] = $entry;
            }
        }
        return $kept;
    }

    /**
     * @param array<int, array{0:float, 1:string, 2:int, 3:float}> $recentData
     * @param array<int, string> $staticKeywords
     * @return array{avg_kw_hits:float, max_404s:int, avg_burst:float, total_requests:int, scanning_404s:int, legitimate_404s:int, should_block:bool}|null
     */
    public static function analyzeRecentBehavior(
        array $recentData,
        array $staticKeywords,
        ?callable $pathExists = null,
        ?callable $isExemptPath = null
    ): ?array {
        if ($recentData === []) {
            return null;
        }

        $kwHits = [];
        $recent404s = 0;
        $scanning404s = 0;
        $burstCounts = [];

        foreach ($recentData as $entry) {
            $entryTime = (float) $entry[0];
            $entryPath = (string) $entry[1];
            $entryStatus = (int) $entry[2];

            $known = $pathExists !== null ? (bool) $pathExists($entryPath) : false;
            $exempt = $isExemptPath !== null ? (bool) $isExemptPath($entryPath) : false;
            $hits = (!$known && !$exempt) ? self::computeKwHits(strtolower($entryPath), $staticKeywords) : 0;
            $kwHits[] = $hits;

            if ($entryStatus === 404) {
                $recent404s++;
                if (TrainingLogic::isScanningPath($entryPath)) {
                    $scanning404s++;
                }
            }

            $burst = 0;
            foreach ($recentData as $other) {
                if (abs($entryTime - (float) $other[0]) <= 10.0) {
                    $burst++;
                }
            }
            $burstCounts[] = $burst;
        }

        $totalRequests = count($recentData);
        $avgKwHits = $kwHits !== [] ? array_sum($kwHits) / count($kwHits) : 0.0;
        $avgBurst = $burstCounts !== [] ? array_sum($burstCounts) / count($burstCounts) : 0.0;
        $legitimate404s = max(0, $recent404s - $scanning404s);

        $shouldBlock = !(
            $avgKwHits < 3.0
            && $scanning404s < 5
            && $legitimate404s < 20
            && $avgBurst < 25.0
            && $totalRequests < 150
        );
        if ($avgKwHits == 0.0 && $recent404s === 0) {
            $shouldBlock = false;
        }

        return [
            'avg_kw_hits' => $avgKwHits,
            'max_404s' => $recent404s,
            'avg_burst' => $avgBurst,
            'total_requests' => $totalRequests,
            'scanning_404s' => $scanning404s,
            'legitimate_404s' => $legitimate404s,
            'should_block' => $shouldBlock,
        ];
    }

    /**
     * Build the 6-feature vector matching training:
     * [path_len, kw_hits, resp_time, status_idx, burst_count, total_404].
     *
     * @param array<int, array{0:float, 1:string, 2:int, 3:float}> $history
     * @param array<int, string> $staticKeywords
     * @param array<int, string> $statusIndexValues
     * @return array<int, float>
     */
    public static function buildFeatureVector(
        string $path,
        int $statusCode,
        float $responseTime,
        float $now,
        array $history,
        array $staticKeywords,
        bool $pathExistsCurrent = false,
        bool $isExemptPathCurrent = false,
        array $statusIndexValues = Constants::STATUS_IDX
    ): array {
        $pathLen = (float) strlen($path);
        $kwHits = (!$pathExistsCurrent && !$isExemptPathCurrent)
            ? (float) self::computeKwHits(strtolower($path), $staticKeywords)
            : 0.0;

        $statusIdx = array_search((string) $statusCode, $statusIndexValues, true);
        $statusIdxFloat = $statusIdx === false ? -1.0 : (float) $statusIdx;

        $burstCount = 1.0;
        $total404 = $statusCode === 404 ? 1.0 : 0.0;
        foreach ($history as $entry) {
            $ts = (float) $entry[0];
            if (($now - $ts) <= 10.0) {
                $burstCount += 1.0;
            }
            if ((int) $entry[2] === 404) {
                $total404 += 1.0;
            }
        }

        return [
            $pathLen,
            $kwHits,
            $responseTime,
            $statusIdxFloat,
            $burstCount,
            $total404,
        ];
    }
}
