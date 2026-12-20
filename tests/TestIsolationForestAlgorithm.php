<?php

use AIWAF\Core\IsolationForestAlgorithm;
use AIWAF\Core\LogAnalyzer;
use AIWAF\Core\ModelStorage;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\RustStdRng;
use AIWAF\IsolationForest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../vendor/autoload.php';

class TestIsolationForestAlgorithm extends TestCase
{
    public function testSeededRustRandomStreamAndShuffle(): void
    {
        $rng = new RustStdRng(42);
        $this->assertSame([572990626, 2261546851, 1068323197, 2330987027],
            [$rng->next32(), $rng->next32(), $rng->next32(), $rng->next32()]);
        $this->assertSame([0, 4, 5, 2, 1, 3], (new RustStdRng(42))->shuffle(range(0, 5)));
    }

    public function testRustGoldenModelScoresAndDecisionsMatch(): void
    {
        $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/model_parity_cases.json'), true);
        $this->assertCount(200, $fixture['rows']);
        $path = tempnam(sys_get_temp_dir(), 'aiwaf_rust_model_');
        try {
            file_put_contents($path, json_encode($fixture['model']));
            $forest = new IsolationForest();
            $forest->loadModel($path);
            foreach ($forest->scoreSamples($fixture['rows']) as $i => $score) {
                $this->assertEqualsWithDelta($fixture['scores'][$i], -$score, 1e-9);
            }
            $this->assertSame($fixture['decisions'], $forest->predictLearned($fixture['rows']));
            $this->assertTrue(LogAnalyzer::inspectModel($path)['valid']);
        } finally {
            @unlink($path);
        }
    }

    public function testPhpTrainingMatchesRustSeededDecisions(): void
    {
        $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/model_parity_cases.json'), true);
        $training = [];
        for ($i = 0; $i < 96; $i++) {
            $training[] = [$i % 17, ($i * 7) % 13, ($i % 9) / 10, $i % 4,
                ($i * 3) % 11, $i % 6];
        }
        $model = IsolationForestAlgorithm::train($training, [
            'nEstimators' => 32, 'maxSamples' => 32, 'contamination' => 0.1,
            'maxFeatures' => 1.0, 'randomState' => 42,
        ]);
        $expected = $fixture['model']['model_state'];
        $actual = $model->toState();
        $this->assertSame($expected['estimatorsFeatures'], $actual['estimatorsFeatures']);
        foreach ($expected['trees'] as $i => $tree) {
            $this->assertSame($tree['splitAttr'], $actual['trees'][$i]['splitAttr']);
            $this->assertEqualsWithDelta($tree['splitValue'], $actual['trees'][$i]['splitValue'], 1e-12);
        }
        foreach ($model->scoreSamples($fixture['rows']) as $i => $score) {
            $this->assertEqualsWithDelta($fixture['scores'][$i], $score, 1e-9);
        }
        $this->assertSame($fixture['decisions'], $model->predict($fixture['rows']));
    }

    public function testPhpModelWritesPythonLayout(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'aiwaf_portable_model_');
        try {
            $forest = new IsolationForest(8, 8);
            $forest->fit($this->rows(3), ['randomState' => 42]);
            $forest->saveModel($path);
            $artifact = json_decode((string) file_get_contents($path), true);
            $this->assertSame('aiwaf_rust.IsolationForest', $artifact['model_type']);
            $this->assertSame($artifact['algorithm_state'], $artifact['model_state']);
        } finally {
            @unlink($path);
            @unlink($path . '.lock');
        }
    }

    public function testDatabaseModelStorageRoundTrips(): void
    {
        if (!extension_loaded('pdo_sqlite')) $this->markTestSkipped('pdo_sqlite is required');
        $previous = getenv('AIWAF_MODEL_STORAGE');
        $path = sys_get_temp_dir() . '/aiwaf_model_' . bin2hex(random_bytes(5)) . '.sqlite';
        putenv('AIWAF_MODEL_STORAGE=db');
        try {
            $config = new RuntimeConfig(['storage' => ['db_path' => $path]]);
            $original = new IsolationForest(8, 8);
            $original->fit($this->rows(4), ['randomState' => 42]);
            ModelStorage::save($original, $config);
            $this->assertTrue(ModelStorage::exists($config));
            $loaded = new IsolationForest();
            ModelStorage::load($loaded, $config);
            $probe = [[80, 3, 0.05, 3, 40, 20]];
            $this->assertEqualsWithDelta($original->scoreSamples($probe)[0],
                $loaded->scoreSamples($probe)[0], 1e-12);
            $this->assertSame($original->predictLearned($probe), $loaded->predictLearned($probe));
        } finally {
            if ($previous === false) putenv('AIWAF_MODEL_STORAGE');
            else putenv('AIWAF_MODEL_STORAGE=' . $previous);
            @unlink($path);
        }
    }

    private function state(): array
    {
        $leaf = static function (int $depth, int $size): array {
            return ['depth' => $depth, 'maxDepth' => 2, 'splitAttr' => null, 'splitValue' => null,
                'size' => $size, 'left' => null, 'right' => null];
        };
        return [
            'nEstimators' => 1, 'maxSamples' => 4, 'contamination' => 'auto',
            'maxFeatures' => 1, 'bootstrap' => false, 'randomState' => 42,
            'verbose' => 0, 'warmStart' => false, 'maxSamples_' => 4,
            'maxFeatures_' => 1, 'offset_' => -0.5, 'nFeaturesIn_' => 1,
            'trees' => [[
                'depth' => 0, 'maxDepth' => 2, 'splitAttr' => 0, 'splitValue' => 5.0,
                'size' => 4, 'left' => $leaf(1, 1), 'right' => $leaf(1, 3),
            ]],
            'estimatorsFeatures' => [[0]],
        ];
    }

    public function testTranslatedPathLengthAndOffset(): void
    {
        $model = IsolationForestAlgorithm::fromState($this->state());
        $normalizer = 2.0 * (log(3.0) + 0.5772156649015329) - 1.5;
        $rightLength = 1.0 + 2.0 * (log(2.0) + 0.5772156649015329) - 4.0 / 3.0;
        $this->assertEqualsWithDelta(pow(2.0, -1.0 / $normalizer), $model->anomalyScore([1.0]), 1e-12);
        $this->assertEqualsWithDelta(pow(2.0, -$rightLength / $normalizer), $model->anomalyScore([9.0]), 1e-12);
        $this->assertSame([-1, 1], $model->predict([[1.0], [9.0]]));
        $this->assertLessThan(0.0, $model->scoreSamples([[1.0]])[0]);
    }

    public function testInvalidTreeIsRejected(): void
    {
        $state = $this->state();
        $state['trees'][0]['splitAttr'] = 4;
        $this->expectException(InvalidArgumentException::class);
        IsolationForestAlgorithm::fromState($state);
    }

    public function testTrainingUsesTranslatedSplitRulesAndKeepsScores(): void
    {
        $rows = [];
        for ($i = 0; $i < 80; $i++) $rows[] = [$i % 9, ($i * 3) % 7, 0.0];
        $options = ['nEstimators' => 24, 'maxSamples' => 32, 'maxFeatures' => 1.0,
            'randomState' => 42, 'contamination' => 0.1];
        $first = IsolationForestAlgorithm::train($rows, $options);
        $second = IsolationForestAlgorithm::train($rows, $options);
        $this->assertSame($first->toState(), $second->toState());
        $this->assertCount(24, $first->toState()['trees']);
        $this->assertCount(24, $first->toState()['estimatorsFeatures']);
        $this->assertGreaterThan($first->anomalyScore([3.0, 4.0, 0.0]),
            $first->anomalyScore([1000.0, 1000.0, 0.0]));
        $loaded = IsolationForestAlgorithm::fromState($first->toState());
        $this->assertEqualsWithDelta($first->anomalyScore([3.0, 4.0, 0.0]),
            $loaded->anomalyScore([3.0, 4.0, 0.0]), 1e-12);
    }

    public function testExistingPhpForestUsesTranslatedAlgorithmAndRoundTrips(): void
    {
        $rows = [];
        for ($i = 0; $i < 40; $i++) $rows[] = [$i % 8, $i % 5];
        $model = new IsolationForest(8, 16);
        $model->fit($rows);
        $path = tempnam(sys_get_temp_dir(), 'aiwaf_php_forest_');
        try {
            $model->saveModel($path);
            $artifact = json_decode(file_get_contents($path), true);
            $this->assertSame('php_isolation_forest', $artifact['algorithm']);
            $this->assertSame(2, $artifact['algorithm_state']['nFeaturesIn_']);
            $this->assertTrue(LogAnalyzer::inspectModel($path)['valid']);
            $loaded = new IsolationForest();
            $loaded->loadModel($path);
            $this->assertEqualsWithDelta($model->scoreSamples([[1, 2]])[0],
                $loaded->scoreSamples([[1, 2]])[0], 1e-12);
        } finally {
            @unlink($path);
            @unlink($path . '.lock');
        }
    }

    public function testOlderPhpModelStillLoads(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'aiwaf_legacy_forest_');
        try {
            file_put_contents($path, json_encode([
                'schema_version' => '1.0', 'n_trees' => 1, 'sample_size' => 4,
                'trees' => [['feature' => 0, 'split' => 5.0, 'left' => null, 'right' => null]],
            ]));
            $model = new IsolationForest();
            $model->loadModel($path);
            $this->assertGreaterThan(0.0, $model->scoreSamples([[2.0]])[0]);
        } finally {
            @unlink($path);
        }
    }

    public function testSavedModelsKeepLegacyShapedTreesForEarlierReaders(): void
    {
        $path = sys_get_temp_dir() . '/aiwaf_legacy_' . bin2hex(random_bytes(4)) . '.json';
        $rows = [[5, 0, 0.1, 0, 1, 0], [6, 0, 0.1, 0, 1, 0], [7, 1, 0.2, 0, 2, 0], [50, 3, 0.2, 2, 10, 5]];
        try {
            $forest = new IsolationForest(20, 4);
            $forest->fit($rows);
            $forest->saveModel($path);
            $raw = json_decode((string) file_get_contents($path), true);
            $walk = function ($tree) use (&$walk): void {
                if ($tree === null) return;
                $this->assertSame(['feature', 'split', 'left', 'right'], array_keys($tree));
                $walk($tree['left']);
                $walk($tree['right']);
            };
            foreach ($raw['trees'] as $tree) $walk($tree);
            $this->assertNotSame($raw['trees'], $raw['algorithm_state']['trees']);

            // An earlier reader ignores algorithm_state and scores the top-level trees.
            unset($raw['algorithm_state'], $raw['algorithm'], $raw['feature_count']);
            file_put_contents($path, json_encode($raw));
            $legacy = new IsolationForest();
            $legacy->loadModel($path);
            foreach ($legacy->scoreSamples($rows) as $score) {
                $this->assertGreaterThan(0.0, $score);
                $this->assertLessThanOrEqual(1.0, $score);
            }
        } finally {
            @unlink($path);
            @unlink($path . '.lock');
        }
    }

    private function rows(int $seed): array
    {
        mt_srand($seed);
        $rows = [];
        for ($i = 0; $i < 200; $i++) $rows[] = [mt_rand(5, 30), 0, mt_rand(1, 20) / 100, 0, mt_rand(1, 5), 0];
        $rows[] = [80, 3, 0.05, 3, 40, 20];
        return $rows;
    }

    public function testModelsAreSavedAsCompactJson(): void
    {
        $path = sys_get_temp_dir() . '/aiwaf_compact_' . bin2hex(random_bytes(4)) . '.json';
        try {
            $forest = new IsolationForest(10, 16);
            $forest->fit($this->rows(1));
            $forest->saveModel($path);
            $raw = (string) file_get_contents($path);
            $this->assertStringNotContainsString("\n", $raw);
            $this->assertIsArray(json_decode($raw, true));
        } finally {
            @unlink($path);
            @unlink($path . '.lock');
        }
    }

    public function testARetrainedModelReplacesTheCachedOne(): void
    {
        $path = sys_get_temp_dir() . '/aiwaf_cache_' . bin2hex(random_bytes(4)) . '.json';
        $probe = [[80, 3, 0.05, 3, 40, 20], [12, 0, 0.1, 0, 2, 0]];
        try {
            \AIWAF\Core\ModelCache::reset();
            $first = new IsolationForest(30, 16);
            $first->fit($this->rows(1));
            $first->saveModel($path);
            $loaded = new IsolationForest();
            $loaded->loadModel($path);
            $this->assertEquals($first->scoreSamples($probe), $loaded->scoreSamples($probe));

            // Same second, same process: the new file must still be read, not the cached model.
            $second = new IsolationForest(30, 16);
            $second->fit($this->rows(2));
            $second->saveModel($path);
            $reloaded = new IsolationForest();
            $reloaded->loadModel($path);
            $this->assertEquals($second->scoreSamples($probe), $reloaded->scoreSamples($probe));
            $this->assertNotEquals($first->scoreSamples($probe), $reloaded->scoreSamples($probe));
        } finally {
            @unlink($path);
            @unlink($path . '.lock');
            \AIWAF\Core\ModelCache::reset();
        }
    }

    public function testTheModelIdKeepsCacheKeysApartWhenTheFileStatsMatch(): void
    {
        $path = sys_get_temp_dir() . '/aiwaf_id_' . bin2hex(random_bytes(4)) . '.json';
        try {
            $forest = new IsolationForest(10, 16);
            $forest->fit($this->rows(1));
            $forest->saveModel($path);
            $id = \AIWAF\Core\ModelCache::modelId($path);
            $this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/', $id);
            // A reused inode, the same second and the same size would give the same stats; the id still differs.
            $this->assertNotSame(\AIWAF\Core\ModelCache::key($path, 1, 2, 3, $id), \AIWAF\Core\ModelCache::key($path, 1, 2, 3, 'ffffffffffffffff'));
            $forest->saveModel($path);
            $this->assertNotSame($id, \AIWAF\Core\ModelCache::modelId($path));
        } finally {
            @unlink($path);
            @unlink($path . '.lock');
        }
    }

    public function testCleaningUpOldCopiesLeavesOtherModelsAlone(): void
    {
        $this->requireOpcache();
        [$path, $dir] = $this->savedModel(1);
        $other = $path . '.bak';
        try {
            $forest = new IsolationForest(10, 16);
            $forest->fit($this->rows(2));
            $forest->saveModel($other);
            $this->assertCount(1, $this->compiled($other));
            $forest->saveModel($path);
            $this->assertCount(1, $this->compiled($other));
        } finally {
            foreach ($this->compiled($other) as $file) @unlink($file);
            $this->removeDir($dir);
        }
    }

    public function testCopiesOfDeletedModelsAreRemovedWhenANewCopyIsWritten(): void
    {
        $this->requireOpcache();
        [$path, $dir] = $this->savedModel(1);
        $gone = $dir . '/deleted_model.json';
        try {
            $forest = new IsolationForest(10, 16);
            $forest->fit($this->rows(2));
            $forest->saveModel($gone);
            $copies = $this->compiled($gone);
            $this->assertCount(1, $copies);
            $this->assertStringContainsString('// model-path: ' . bin2hex($gone) . "\n", (string) file_get_contents($copies[0]));
            unlink($gone);

            $forest->saveModel($path);
            $this->assertSame([], $this->compiled($gone), 'The deleted model\'s copy is removed.');
            $this->assertCount(1, $this->compiled($path), 'A model that still exists keeps its copy.');
        } finally {
            foreach ($this->compiled($gone) as $file) @unlink($file);
            $this->removeDir($dir);
        }
    }

    private const PROBE = [[80, 3, 0.05, 3, 40, 20], [12, 0, 0.1, 0, 2, 0]];

    /** Loads the model in a child process with opcache on; prints its scores, then whether opcache cached $cached. */
    private function child(string $path, string $env = '', string $cached = ''): string
    {
        $script = sys_get_temp_dir() . '/aiwaf_cache_child_' . bin2hex(random_bytes(3)) . '.php';
        file_put_contents($script, "<?php\nrequire " . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . ";\n"
            . "\$f = new \\AIWAF\\IsolationForest(); \$f->loadModel(" . var_export($path, true) . ");\n"
            . "echo json_encode(\$f->scoreSamples(" . var_export(self::PROBE, true) . "));\n"
            . ($cached !== '' ? "echo ' cached=', var_export(opcache_is_script_cached(" . var_export($cached, true) . "), true);\n" : ''));
        exec($env . ' ' . escapeshellarg(PHP_BINARY) . ' -d opcache.enable_cli=1 ' . escapeshellarg($script) . ' 2>&1', $out);
        @unlink($script);
        return implode("\n", $out);
    }

    /** A model saved in a fresh folder; returns [path, folder, the scores it gives for PROBE]. */
    private function savedModel(int $seed): array
    {
        $dir = sys_get_temp_dir() . '/aiwaf_opc_' . bin2hex(random_bytes(4));
        mkdir($dir);
        $path = $dir . '/forest_model.json';
        $forest = new IsolationForest(30, 16);
        $forest->fit($this->rows($seed));
        $forest->saveModel($path);
        return [$path, $dir, json_encode($forest->scoreSamples(self::PROBE))];
    }

    private function removeDir(string $dir): void
    {
        foreach ($this->compiled($dir . '/forest_model.json') as $file) @unlink($file);
        foreach (glob($dir . '/aiwaf-compiled-*/*') ?: [] as $file) @unlink($file);
        foreach (glob($dir . '/aiwaf-compiled-*') ?: [] as $sub) @rmdir($sub);
        foreach (glob($dir . '/*') ?: [] as $file) @unlink($file);
        @rmdir($dir);
    }

    private function compiled(string $path): array
    {
        return glob(\AIWAF\Core\ModelCache::compiledDir($path) . '/' . \AIWAF\Core\ModelCache::pathHash($path) . '.*.php') ?: [];
    }

    private function requireOpcache(): void
    {
        if (!function_exists('opcache_get_status')) {
            $this->markTestSkipped('opcache is not installed');
        }
    }

    public function testSavingWritesACompiledCopyOpcacheCachesAtOnce(): void
    {
        $this->requireOpcache();
        [$path, $dir, $expected] = $this->savedModel(1);
        try {
            // Training writes it, in a 0700 folder of this user's in the temp folder, so the model's own
            // folder may be group-writable (umask 002).
            chmod($dir, 0775);
            $compiled = $this->compiled($path);
            $this->assertCount(1, $compiled);
            $this->assertSame('700', substr(sprintf('%o', fileperms(dirname($compiled[0]))), -3));
            $this->assertSame('644', substr(sprintf('%o', fileperms($compiled[0])), -3));
            $this->assertLessThan(time() - 2, filemtime($compiled[0]));

            // The first request after training already gets the copy from opcache.
            $this->assertSame($expected . ' cached=true', $this->child($path, '', $compiled[0]));
        } finally {
            $this->removeDir($dir);
        }
    }

    public function testARetrainedModelGetsANewCompiledCopy(): void
    {
        $this->requireOpcache();
        [$path, $dir, $expected] = $this->savedModel(1);
        try {
            $this->assertSame($expected, $this->child($path));
            $before = $this->compiled($path);

            $retrained = new IsolationForest(30, 16);
            $retrained->fit($this->rows(2));
            $retrained->saveModel($path);
            $this->assertSame(json_encode($retrained->scoreSamples(self::PROBE)), $this->child($path));
            $after = $this->compiled($path);
            $this->assertCount(1, $after);
            $this->assertNotSame($before, $after);
        } finally {
            $this->removeDir($dir);
        }
    }

    public function testACompiledCopyForAnotherModelIsIgnored(): void
    {
        $this->requireOpcache();
        [$path, $dir, $expected] = $this->savedModel(1);
        try {
            $file = $this->compiled($path)[0];
            file_put_contents($file, "<?php return ['key' => 'other', 'model' => ['legacy' => []]];");
            chmod($file, 0644);
            $this->assertSame($expected, $this->child($path));
        } finally {
            $this->removeDir($dir);
        }
    }

    /** @return array<string, array{0: string}> */
    public function unsafeCopies(): array
    {
        return ['group-writable file' => ['file'], 'group-writable folder' => ['folder'],
            'folder others could swap' => ['parent']];
    }

    /** @dataProvider unsafeCopies */
    public function testACompiledCopyOthersCouldWriteIsNeverRun(string $what): void
    {
        $this->requireOpcache();
        [$path, $dir, $expected] = $this->savedModel(1);
        $marker = $dir . '/ran';
        $env = '';
        try {
            $file = $this->compiled($path)[0];
            if ($what === 'parent') {
                // Its temp folder is group-writable and not sticky: another user could rename the
                // compiled folder away and put their own in its place, even though the file is safe.
                chmod($dir, 0775);
                $env = 'TMPDIR=' . escapeshellarg($dir);
                $sub = $dir . '/' . basename(dirname($file));
                mkdir($sub, 0700);
                $file = $sub . '/' . basename($file);
            }
            file_put_contents($file, "<?php file_put_contents(" . var_export($marker, true) . ", 'x'); return [];");
            chmod($file, $what === 'file' ? 0664 : 0644);
            chmod(dirname($file), $what === 'folder' ? 0770 : 0700);

            $out = $this->child($path, $env);
            $this->assertFileDoesNotExist($marker);
            $this->assertStringContainsString($expected, $out, 'The model still loads, from the JSON.');
            $this->assertStringContainsString('Model cache: not using', $out);
        } finally {
            @chmod(\AIWAF\Core\ModelCache::compiledDir($path), 0700);
            $this->removeDir($dir);
        }
    }

    public function testTheModelCacheCanBeTurnedOff(): void
    {
        $this->requireOpcache();
        $dir = sys_get_temp_dir() . '/aiwaf_opc_off_' . bin2hex(random_bytes(4));
        mkdir($dir);
        $path = $dir . '/forest_model.json';
        try {
            putenv('AIWAF_MODEL_CACHE=off');
            $forest = new IsolationForest(10, 16);
            $forest->fit($this->rows(1));
            $forest->saveModel($path);
            putenv('AIWAF_MODEL_CACHE');
            $this->assertStringStartsWith('[', $this->child($path, 'AIWAF_MODEL_CACHE=off'));
            $this->assertSame([], $this->compiled($path));
        } finally {
            putenv('AIWAF_MODEL_CACHE');
            $this->removeDir($dir);
        }
    }

    public function testWithApcuTheModelIsDecodedOnce(): void
    {
        if (!function_exists('apcu_enabled') || !apcu_enabled()) {
            $this->markTestSkipped('APCu is not enabled (CI runs this with apc.enable_cli=1)');
        }
        $dir = sys_get_temp_dir() . '/aiwaf_apcu_' . bin2hex(random_bytes(4));
        mkdir($dir);
        $path = $dir . '/forest_model.json';
        try {
            putenv('AIWAF_MODEL_CACHE=apcu');
            \AIWAF\Core\ModelCache::reset();
            $forest = new IsolationForest(30, 16);
            $forest->fit($this->rows(1));
            $forest->saveModel($path);
            \AIWAF\Core\ModelCache::reset();
            (new IsolationForest())->loadModel($path);
            $this->assertSame([], $this->compiled($path), 'apcu mode writes no PHP file.');

            // Same file, size, inode, time and model id, but no longer valid JSON: only a cached copy can load it.
            clearstatcache(true, $path);
            $mtime = filemtime($path);
            $handle = fopen($path, 'r+');
            fseek($handle, -1, SEEK_END);
            fwrite($handle, '#');
            fclose($handle);
            touch($path, $mtime);
            \AIWAF\Core\ModelCache::reset();
            $fromApcu = new IsolationForest();
            $fromApcu->loadModel($path);
            $this->assertEquals($forest->scoreSamples(self::PROBE), $fromApcu->scoreSamples(self::PROBE));
        } finally {
            putenv('AIWAF_MODEL_CACHE');
            \AIWAF\Core\ModelCache::reset();
            $this->removeDir($dir);
        }
    }
}
