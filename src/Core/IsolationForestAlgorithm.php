<?php
namespace AIWAF\Core;

/** PHP translation of aiwaf_core's IsolationForest training and scoring rules. */
final class IsolationForestAlgorithm
{
    private array $state;

    private function __construct(array $state)
    {
        $this->state = $state;
    }

    /** Train with aiwaf_core's tree and offset rules; PHP's RNG is seed-stable but differs from Rust StdRng. */
    public static function train(array $rows, array $options = []): self
    {
        if ($rows === [] || !is_array($rows[0]) || $rows[0] === []) {
            throw new \InvalidArgumentException('Training rows must be a non-empty feature matrix');
        }
        $features = count($rows[0]);
        foreach ($rows as $index => $row) {
            if (!is_array($row) || count($row) !== $features) {
                throw new \InvalidArgumentException('Training rows must have equal feature counts');
            }
            foreach ($row as $value) {
                if (!is_numeric($value) || !is_finite((float) $value)) {
                    throw new \InvalidArgumentException('Training features must be finite numbers');
                }
            }
            $rows[$index] = array_map('floatval', array_values($row));
        }
        $estimators = (int) ($options['nEstimators'] ?? 100);
        if ($estimators < 1 || $estimators > 1000) throw new \InvalidArgumentException('Invalid estimator count');
        $requestedSamples = $options['maxSamples'] ?? 'auto';
        $sampleSize = self::resolveCount($requestedSamples, count($rows), 256);
        $requestedFeatures = $options['maxFeatures'] ?? 1.0;
        $featureCount = self::resolveCount($requestedFeatures, $features, $features);
        $contamination = $options['contamination'] ?? 'auto';
        if ($contamination !== 'auto' && (!is_numeric($contamination) || (float) $contamination <= 0
            || (float) $contamination > 0.5)) throw new \InvalidArgumentException('Invalid contamination');
        $seed = $options['randomState'] ?? random_int(0, PHP_INT_MAX);
        $rng = new \Random\Randomizer(new \Random\Engine\Mt19937((int) $seed));
        $bootstrap = (bool) ($options['bootstrap'] ?? false);
        $maxDepth = (int) ceil(log($sampleSize, 2));
        $trees = [];
        $subsets = [];
        for ($i = 0; $i < $estimators; $i++) {
            $subset = array_slice($rng->shuffleArray(range(0, $features - 1)), 0, $featureCount);
            $samples = self::sampleRows($rows, $sampleSize, $bootstrap, $rng);
            $targets = [];
            foreach ($samples as $_) $targets[] = self::randomFloat($rng);
            $trees[] = self::buildTree($samples, $targets, $subset, 0, $maxDepth, $rng);
            $subsets[] = $subset;
        }
        $state = [
            'nEstimators' => $estimators, 'maxSamples' => $requestedSamples,
            'contamination' => $contamination, 'maxFeatures' => $requestedFeatures,
            'bootstrap' => $bootstrap, 'randomState' => $options['randomState'] ?? null,
            'verbose' => (int) ($options['verbose'] ?? 0), 'warmStart' => false,
            'maxSamples_' => $sampleSize, 'maxFeatures_' => $featureCount,
            'offset_' => -0.5, 'nFeaturesIn_' => $features,
            'trees' => $trees, 'estimatorsFeatures' => $subsets,
        ];
        $model = new self($state);
        if ($contamination !== 'auto') {
            $scores = $model->scoreSamples($rows);
            sort($scores, SORT_NUMERIC);
            $rank = (int) round((float) $contamination * (count($scores) - 1));
            $model->state['offset_'] = $scores[$rank];
        }
        return $model;
    }

    private static function resolveCount($requested, int $available, int $auto): int
    {
        if ($requested === 'auto') return min($auto, $available);
        if (is_int($requested)) return max(1, min($requested, $available));
        if (is_float($requested) && $requested > 0.0 && $requested <= 1.0) {
            return max(1, min((int) floor($requested * $available), $available));
        }
        throw new \InvalidArgumentException('Invalid sample or feature count');
    }

    private static function randomFloat(\Random\Randomizer $rng): float
    {
        return $rng->getInt(0, PHP_INT_MAX - 1) / PHP_INT_MAX;
    }

    private static function sampleRows(array $rows, int $count, bool $bootstrap, \Random\Randomizer $rng): array
    {
        if (!$bootstrap) return array_slice($rng->shuffleArray($rows), 0, $count);
        $sample = [];
        for ($i = 0; $i < $count; $i++) $sample[] = $rows[$rng->getInt(0, count($rows) - 1)];
        return $sample;
    }

    private static function buildTree(array $rows, array $targets, array $features, int $depth,
        int $maxDepth, \Random\Randomizer $rng): array
    {
        $size = count($rows);
        $tree = ['depth' => $depth, 'maxDepth' => $maxDepth, 'splitAttr' => null,
            'splitValue' => null, 'size' => $size, 'left' => null, 'right' => null];
        if ($depth >= $maxDepth || $size <= 1) return $tree;
        $parentVariance = self::variance($targets);
        $bestGain = -INF;
        $bestAttr = null;
        $bestSplit = null;
        foreach ($features as $attr) {
            $values = array_column($rows, $attr);
            $min = min($values);
            $max = max($values);
            if ($min === $max) continue;
            $split = $min + self::randomFloat($rng) * ($max - $min);
            $leftTargets = [];
            $rightTargets = [];
            foreach ($rows as $i => $row) {
                if ($row[$attr] < $split) $leftTargets[] = $targets[$i];
                else $rightTargets[] = $targets[$i];
            }
            if ($leftTargets === [] || $rightTargets === []) continue;
            $gain = $parentVariance - count($leftTargets) / $size * self::variance($leftTargets)
                - count($rightTargets) / $size * self::variance($rightTargets);
            if ($gain > $bestGain) {
                $bestGain = $gain;
                $bestAttr = $attr;
                $bestSplit = $split;
            }
        }
        if ($bestAttr === null) return $tree;
        $leftRows = $rightRows = $leftTargets = $rightTargets = [];
        foreach ($rows as $i => $row) {
            if ($row[$bestAttr] < $bestSplit) {
                $leftRows[] = $row;
                $leftTargets[] = $targets[$i];
            } else {
                $rightRows[] = $row;
                $rightTargets[] = $targets[$i];
            }
        }
        $tree['splitAttr'] = $bestAttr;
        $tree['splitValue'] = $bestSplit;
        $tree['left'] = self::buildTree($leftRows, $leftTargets, $features, $depth + 1, $maxDepth, $rng);
        $tree['right'] = self::buildTree($rightRows, $rightTargets, $features, $depth + 1, $maxDepth, $rng);
        return $tree;
    }

    private static function variance(array $values): float
    {
        $sum = array_sum($values);
        $sumSquares = 0.0;
        foreach ($values as $value) $sumSquares += $value * $value;
        $count = count($values);
        return $sumSquares / $count - pow($sum / $count, 2);
    }

    /** $validate = false is only for state this class already validated (a cached copy). */
    public static function fromState(array $state, bool $validate = true): self
    {
        if (!$validate) {
            return new self($state);
        }
        foreach (['nEstimators', 'maxSamples_', 'maxFeatures_', 'offset_', 'nFeaturesIn_',
                  'trees', 'estimatorsFeatures'] as $key) {
            if (!array_key_exists($key, $state)) throw new \InvalidArgumentException('Missing IsolationForest state field: ' . $key);
        }
        $features = $state['nFeaturesIn_'];
        $sampleSize = $state['maxSamples_'];
        $trees = $state['trees'];
        if (!is_int($features) || $features < 1 || $features > 1024
            || !is_int($sampleSize) || $sampleSize < 1 || $sampleSize > 1000000
            || !is_array($trees) || $trees === [] || count($trees) > 1000
            || !is_array($state['estimatorsFeatures']) || count($state['estimatorsFeatures']) !== count($trees)
            || !is_numeric($state['offset_']) || !is_finite((float) $state['offset_'])) {
            throw new \InvalidArgumentException('Invalid IsolationForest state');
        }
        foreach ($trees as $tree) self::validateTree($tree, $features, 0);
        return new self($state);
    }

    private static function validateTree($tree, int $features, int $depth): void
    {
        if (!is_array($tree) || $depth > 128
            || !isset($tree['depth'], $tree['maxDepth'], $tree['size'])
            || !is_int($tree['depth']) || $tree['depth'] !== $depth
            || !is_int($tree['size']) || $tree['size'] < 0) {
            throw new \InvalidArgumentException('Invalid IsolationForest tree');
        }
        $left = $tree['left'] ?? null;
        $right = $tree['right'] ?? null;
        $attr = $tree['splitAttr'] ?? null;
        $split = $tree['splitValue'] ?? null;
        if ($left === null && $right === null && $attr === null) return;
        if (!is_array($left) || !is_array($right) || !is_int($attr) || $attr < 0 || $attr >= $features
            || !is_numeric($split) || !is_finite((float) $split)) {
            throw new \InvalidArgumentException('Invalid IsolationForest split');
        }
        self::validateTree($left, $features, $depth + 1);
        self::validateTree($right, $features, $depth + 1);
    }

    public function toState(): array
    {
        return $this->state;
    }

    public function anomalyScore(array $point): float
    {
        if (count($point) !== $this->state['nFeaturesIn_']) {
            throw new \InvalidArgumentException('Wrong feature count for IsolationForest');
        }
        $sum = 0.0;
        foreach ($this->state['trees'] as $tree) {
            $sum += self::pathLength($tree, $point);
        }
        $average = $sum / count($this->state['trees']);
        $normalizer = self::averagePathLength($this->state['maxSamples_']);
        return $normalizer <= 0.0 ? 0.0 : pow(2.0, -$average / $normalizer);
    }

    /** Rust's score_samples returns negative anomaly scores. */
    public function scoreSamples(array $rows): array
    {
        return array_map(fn(array $row): float => -$this->anomalyScore($row), $rows);
    }

    public function decisionFunction(array $rows): array
    {
        $offset = (float) $this->state['offset_'];
        return array_map(static fn(float $score): float => $score - $offset, $this->scoreSamples($rows));
    }

    public function predict(array $rows): array
    {
        return array_map(static fn(float $value): int => $value < 0.0 ? -1 : 1, $this->decisionFunction($rows));
    }

    private static function pathLength(array $tree, array $point): float
    {
        $attr = $tree['splitAttr'] ?? null;
        if ($attr !== null && is_array($tree['left'] ?? null) && is_array($tree['right'] ?? null)) {
            $side = (float) $point[$attr] < (float) $tree['splitValue'] ? 'left' : 'right';
            return self::pathLength($tree[$side], $point);
        }
        return (float) $tree['depth'] + self::averagePathLength($tree['size']);
    }

    public static function averagePathLength(int $size): float
    {
        if ($size <= 1) return 0.0;
        if ($size === 2) return 1.0;
        return 2.0 * (log($size - 1.0) + 0.5772156649015329)
            - (2.0 * ($size - 1.0) / $size);
    }
}
