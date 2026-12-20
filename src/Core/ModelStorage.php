<?php
namespace AIWAF\Core;

use AIWAF\IsolationForest;
use PDO;

/** Stores the portable forest artifact in a file or the configured PDO database. */
final class ModelStorage
{
    private const NAME = 'forest';

    public static function path(): string
    {
        $configured = Env::path('AIWAF_MODEL_PATH');
        return is_string($configured) && $configured !== ''
            ? $configured : Paths::resource('forest_model.json');
    }

    public static function mode(): string
    {
        $mode = strtolower(trim((string) (Env::get('AIWAF_MODEL_STORAGE') ?: 'file')));
        if (!in_array($mode, ['file', 'db'], true)) {
            throw new \InvalidArgumentException('AIWAF_MODEL_STORAGE must be file or db');
        }
        return $mode;
    }

    public static function exists(?RuntimeConfig $config = null): bool
    {
        if (self::mode() === 'file') return is_file(self::path());
        $statement = self::pdo($config)->prepare('SELECT 1 FROM aiwaf_models WHERE model_name = ?');
        $statement->execute([self::NAME]);
        return $statement->fetchColumn() !== false;
    }

    public static function load(IsolationForest $forest, ?RuntimeConfig $config = null): void
    {
        if (self::mode() === 'file') {
            $forest->loadModel(self::path());
            return;
        }
        $statement = self::pdo($config)->prepare('SELECT payload FROM aiwaf_models WHERE model_name = ?');
        $statement->execute([self::NAME]);
        $payload = $statement->fetchColumn();
        if (!is_string($payload)) throw new \RuntimeException('No stored IsolationForest model');
        $artifact = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($artifact)) throw new \RuntimeException('Invalid stored IsolationForest model');
        $forest->importArtifact($artifact);
    }

    public static function save(IsolationForest $forest, ?RuntimeConfig $config = null): void
    {
        if (self::mode() === 'file') {
            $forest->saveModel(self::path());
            return;
        }
        $payload = json_encode($forest->exportArtifact(), JSON_THROW_ON_ERROR);
        $pdo = self::pdo($config);
        $pdo->beginTransaction();
        try {
            $delete = $pdo->prepare('DELETE FROM aiwaf_models WHERE model_name = ?');
            $delete->execute([self::NAME]);
            $insert = $pdo->prepare('INSERT INTO aiwaf_models (model_name, payload) VALUES (?, ?)');
            $insert->execute([self::NAME, $payload]);
            $pdo->commit();
        } catch (\Throwable $error) {
            $pdo->rollBack();
            throw $error;
        }
    }

    private static function pdo(?RuntimeConfig $config): PDO
    {
        $config ??= \AIWAF\Config::toRuntimeConfig();
        $dsn = (string) $config->get('storage.db_dsn', '');
        if ($dsn === '') {
            $path = (string) $config->get('storage.db_path', '');
            if ($path === '') {
                $path = rtrim((string) $config->get('storage.data_dir', StorageSchema::DEFAULT_DATA_DIR), '/\\')
                    . '/aiwaf_storage.sqlite';
            }
            $path = Env::fromRoot($path);
            if (!Paths::ensureParent($path)) throw new \RuntimeException('Cannot create model database folder');
            $dsn = 'sqlite:' . $path;
        }
        $pdo = new PDO($dsn);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('CREATE TABLE IF NOT EXISTS aiwaf_models (
            model_name VARCHAR(64) PRIMARY KEY,
            payload TEXT NOT NULL
        )');
        return $pdo;
    }
}
