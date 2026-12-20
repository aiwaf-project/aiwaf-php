<?php
namespace AIWAF;

class IsolationForest
{
    private array $trees = [];
    private ?\AIWAF\Core\IsolationForestAlgorithm $algorithm = null;
    private int $nTrees;
    private int $sampleSize;

    public function __construct(int $nTrees = 100, int $sampleSize = 256)
    {
        $this->nTrees = $nTrees;
        $this->sampleSize = $sampleSize;
    }

    /**
     * @param array<string, mixed> $options IsolationForestAlgorithm::train() options (contamination,
     *                                      maxSamples, maxFeatures, bootstrap, randomState, ...); they
     *                                      override the tree count and sample size given to the constructor.
     */
    public function fit(array $X, array $options = []): void
    {
        $this->algorithm = \AIWAF\Core\IsolationForestAlgorithm::train($X, array_merge([
            'nEstimators' => $this->nTrees,
            'maxSamples' => $this->sampleSize,
            'maxFeatures' => 1.0,
        ], $options));
        $this->trees = $this->algorithm->toState()['trees'];
    }

    /**
     * Anomalies by the cutoff the model learned in training (from its contamination), as the Python,
     * Node.js and Java packages decide: -1 anomalous, 1 normal. Null for a legacy model, which has
     * no learned cutoff; use predict() with a score threshold for it.
     *
     * @return array<int, int>|null
     */
    public function predictLearned(array $X): ?array
    {
        return $this->algorithm !== null ? $this->algorithm->predict($X) : null;
    }
    

    public function pathLength(array $row, $tree, int $depth = 0): float
    {
        if (is_array($tree) && array_key_exists('splitAttr', $tree)) {
            $attr = $tree['splitAttr'];
            if ($attr !== null && is_array($tree['left'] ?? null) && is_array($tree['right'] ?? null)) {
                return $this->pathLength($row, $row[$attr] < $tree['splitValue'] ? $tree['left'] : $tree['right'], $depth + 1);
            }
            return (float) $depth + \AIWAF\Core\IsolationForestAlgorithm::averagePathLength((int) $tree['size']);
        }
        if ($tree === null) {
            return $depth;
        }

        $feature = $tree['feature'];
        $split = $tree['split'];

        if ($row[$feature] < $split) {
            return $this->pathLength($row, $tree['left'], $depth + 1);
        }
        return $this->pathLength($row, $tree['right'], $depth + 1);
    }

    public function scoreSamples(array $X): array
    {
        if ($this->algorithm !== null) {
            return array_map(fn(array $row): float => $this->algorithm->anomalyScore($row), $X);
        }
        $scores = [];
        foreach ($X as $row) {
            $paths = array_map(fn($tree) => $this->pathLength($row, $tree), $this->trees);
            $avgPath = array_sum($paths) / count($paths);
            $scores[] = $this->anomalyScore($avgPath);
        }
        return $scores;
    }

    private function anomalyScore(float $avgPathLength): float
    {
        $c = \AIWAF\Core\IsolationForestAlgorithm::averagePathLength($this->sampleSize);
        // A one-row sample isolates nothing: score it as neither normal nor anomalous.
        return $c > 0.0 ? pow(2, -$avgPathLength / $c) : 0.5;
    }

    public function predict(array $X, float $threshold = 0.8): array
    {
        $scores = $this->scoreSamples($X);
        //  score > threshold  ⇒ anomaly  (return –1)
        return array_map(
            fn($s) => $s > $threshold ? -1 : 1,
            $scores
        );
    }
    

    public function saveModel(string $path): void
    {
        $dir = dirname($path);
        if (!is_dir($dir)) {
            mkdir($dir, 0777, true);
        }

        $lockPath = $path . '.lock';
        $lock = fopen($lockPath, 'c');
        if ($lock === false) {
            throw new \RuntimeException('Unable to open model lock file: ' . $lockPath);
        }

        try {
            if (!flock($lock, LOCK_EX)) {
                throw new \RuntimeException('Unable to lock model file: ' . $path);
            }

            $tmp = $path . '.' . uniqid('tmp_', true);
            // First, so loadModel() can read it cheaply: it keeps each saved model's cache key unique.
            $artifact = $this->exportArtifact();
            $modelId = $artifact['model_id'];
            $payload = json_encode($artifact, JSON_THROW_ON_ERROR);
            if (file_put_contents($tmp, $payload) === false) {
                @unlink($tmp);
                throw new \RuntimeException('Unable to write model temp file: ' . $tmp);
            }

            if (!@rename($tmp, $path)) {
                @unlink($tmp);
                throw new \RuntimeException('Unable to replace model file: ' . $path);
            }
            if ($this->algorithm !== null) {
                clearstatcache(true, $path);
                $key = \AIWAF\Core\ModelCache::key($path, (int) fileinode($path), (int) filemtime($path), (int) filesize($path), $modelId);
                \AIWAF\Core\ModelCache::prime($key, $path, ['state' => $this->algorithm->toState()]);
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** The JSON artifact shared by PHP and the Python/Rust runtime. */
    public function exportArtifact(): array
    {
        $artifact = [
            'model_id' => bin2hex(random_bytes(8)),
            'schema_version' => $this->algorithm !== null ? '2.0' : '1.0',
            'n_trees' => $this->nTrees,
            'sample_size' => $this->sampleSize,
            'trained_at' => gmdate('Y-m-d\TH:i:s\Z'),
            // Readers before 2.0 score these legacy-shaped trees; 2.0 readers use algorithm_state.
            'trees' => $this->algorithm !== null ? array_map([self::class, 'legacyTree'], $this->trees) : $this->trees,
        ];
        if ($this->algorithm !== null) {
            $artifact['algorithm'] = 'php_isolation_forest';
            $artifact['algorithm_state'] = $this->algorithm->toState();
            // The same shape returned by aiwaf_rust.IsolationForest.to_json().
            // Python and the other runtimes read these two keys.
            $artifact['model_type'] = 'aiwaf_rust.IsolationForest';
            $artifact['model_state'] = $artifact['algorithm_state'];
            $artifact['feature_count'] = $this->algorithm->toState()['nFeaturesIn_'];
        }
        return $artifact;
    }

    /** A 2.0 tree in the shape earlier readers expect: feature/split nodes, null leaves. */
    private static function legacyTree(?array $tree): ?array
    {
        if ($tree === null || ($tree['splitAttr'] ?? null) === null) {
            return null;
        }
        return [
            'feature' => $tree['splitAttr'],
            'split' => $tree['splitValue'],
            'left' => self::legacyTree($tree['left'] ?? null),
            'right' => self::legacyTree($tree['right'] ?? null),
        ];
    }

    /** Load an artifact retrieved from database storage. */
    public function importArtifact(array $artifact): void
    {
        if (array_key_exists('model_state', $artifact)) {
            if (($artifact['model_type'] ?? null) !== 'aiwaf_rust.IsolationForest'
                || !is_array($artifact['model_state'])) {
                throw new \RuntimeException('Unsupported model type or state');
            }
            $state = $artifact['model_state'];
        } elseif (is_array($artifact['algorithm_state'] ?? null)) {
            $state = $artifact['algorithm_state'];
        } else {
            throw new \RuntimeException('Model has no portable state');
        }
        $this->algorithm = \AIWAF\Core\IsolationForestAlgorithm::fromState($state);
        $this->trees = $state['trees'];
        $this->nTrees = count($this->trees);
        $this->sampleSize = $state['maxSamples_'];
    }

    public function loadModel(string $path): void
    {
        clearstatcache(true, $path);
        if (!is_file($path)) {
            throw new \RuntimeException('Model file does not exist: ' . $path);
        }
        $size = filesize($path);
        if ($size === false || $size > 52428800) {
            throw new \RuntimeException('Model file exceeds maximum allowed size: ' . $path);
        }
        $key = \AIWAF\Core\ModelCache::key($path, (int) fileinode($path), (int) filemtime($path), $size,
            \AIWAF\Core\ModelCache::modelId($path));
        $model = \AIWAF\Core\ModelCache::get($key, $path);
        if ($model === null) {
            $raw = file_get_contents($path);
            $decoded = json_decode((string) $raw, true);
            if (!is_array($decoded)) {
                throw new \RuntimeException('Invalid model JSON in ' . $path);
            }
            if (array_key_exists('model_state', $decoded)) {
                if (($decoded['model_type'] ?? null) !== 'aiwaf_rust.IsolationForest'
                    || !is_array($decoded['model_state'])) {
                    throw new \RuntimeException('Unsupported model type or state in ' . $path);
                }
                $model = ['state' => \AIWAF\Core\IsolationForestAlgorithm::fromState($decoded['model_state'])->toState()];
            } elseif (isset($decoded['algorithm_state']) && is_array($decoded['algorithm_state'])) {
                // Validated once here; cached copies are used as they are.
                $model = ['state' => \AIWAF\Core\IsolationForestAlgorithm::fromState($decoded['algorithm_state'])->toState()];
            } else {
                $model = ['legacy' => $decoded];
            }
            \AIWAF\Core\ModelCache::put($key, $path, $model);
        }
        if (isset($model['state'])) {
            $this->algorithm = \AIWAF\Core\IsolationForestAlgorithm::fromState($model['state'], false);
            $this->trees = $model['state']['trees'];
            $this->nTrees = count($this->trees);
            $this->sampleSize = $model['state']['maxSamples_'];
            return;
        }
        $decoded = $model['legacy'];
        $this->algorithm = null;
        if (isset($decoded['trees']) && is_array($decoded['trees'])) {
            $this->trees = $decoded['trees'];
            if (isset($decoded['n_trees']) && is_int($decoded['n_trees'])) {
                $this->nTrees = max(1, $decoded['n_trees']);
            }
            if (isset($decoded['sample_size']) && is_int($decoded['sample_size'])) {
                $this->sampleSize = max(2, $decoded['sample_size']);
            }
            return;
        }
        $this->trees = $decoded;
    }
}

?>
