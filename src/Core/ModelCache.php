<?php
namespace AIWAF\Core;

/**
 * Keeps a decoded, validated anomaly model between requests, so protect() doesn't decode the model
 * JSON on every request.
 *
 * Entries are keyed by the model file's path, inode, modification time and size, plus the random id
 * saveModel() writes at the start of the file, so a retrained model is picked up as soon as it is written.
 * Layers, fastest first:
 *  - the current process (long-running workers such as Octane, Swoole or RoadRunner);
 *  - a PHP file in aiwaf-compiled-<user id>/ in the system temp folder, which opcache keeps compiled in
 *    shared memory, when opcache is on;
 *  - APCu, when it is available.
 *
 * AIWAF_MODEL_CACHE: auto (default: opcache file, else APCu), apcu (APCu only), off (decode every time).
 *
 * The compiled file is PHP, so it is only run when nobody but this process's user could have written
 * it or swapped it: the file and its folder must be owned by that user and not writable by group or
 * others, and the temp folder above it must be sticky (like /tmp) or not writable by others. Each user
 * has its own folder, so training as another user doesn't lock the web server out. When the check fails
 * the file is ignored (and not written), and APCu or the JSON is used instead.
 */
final class ModelCache
{
    private const APCU_PREFIX = 'aiwaf_model:';

    private static ?string $memoKey = null;
    private static ?array $memo = null;
    private static bool $warnedUnsafe = false;

    /**
     * $id is the random model id saveModel() writes first in the file (see modelId()); with it, a new model
     * gets a new key even if it reuses a freed inode within the same second and has the same size.
     */
    public static function key(string $path, int $inode, int $mtime, int $size, string $id = ''): string
    {
        return $path . '|' . $inode . '|' . $mtime . '|' . $size . '|' . $id;
    }

    /** The model id at the start of a model file saved by saveModel(), or '' for older files. */
    public static function modelId(string $path): string
    {
        $head = @file_get_contents($path, false, null, 0, 64);
        return is_string($head) && preg_match('/^\{"model_id":"([0-9a-f]{16})"/', $head, $m) === 1 ? $m[1] : '';
    }

    public static function get(string $key, string $path): ?array
    {
        if (self::$memoKey === $key) {
            return self::$memo;
        }
        $model = null;
        if (self::useOpcacheFile()) {
            $model = self::readPhpFile($key, $path);
        }
        if ($model === null && self::useApcu()) {
            $entry = apcu_fetch(self::APCU_PREFIX . $path, $found);
            if ($found && is_array($entry) && ($entry['key'] ?? null) === $key && is_array($entry['model'] ?? null)) {
                $model = $entry['model'];
            }
        }
        if ($model !== null) {
            self::remember($key, $model);
        }
        return $model;
    }

    /** Stores a model that has already been validated. */
    public static function put(string $key, string $path, array $model): void
    {
        if (self::mode() === 'off') {
            return;
        }
        self::remember($key, $model);
        if (self::useOpcacheFile() && self::writePhpFile($key, $path, $model)) {
            return;
        }
        if (self::useApcu()) {
            apcu_store(self::APCU_PREFIX . $path, ['key' => $key, 'model' => $model]);
        }
    }

    /**
     * Writes the compiled copy when a model is saved, so the first request after training needn't.
     * Runs even where this process has opcache off (training from the command line), as long as
     * opcache is installed for the web server to use.
     */
    public static function prime(string $key, string $path, array $model): void
    {
        self::remember($key, $model);
        if (self::mode() === 'auto' && function_exists('opcache_get_status')) {
            self::writePhpFile($key, $path, $model);
        }
    }

    /** Forgets the in-process copy (for tests). */
    public static function reset(): void
    {
        self::$memoKey = null;
        self::$memo = null;
    }

    /** The compiled-model file for this model version. A new version gets a new name, so opcache never serves a stale one. */
    public static function phpFile(string $key, string $path): string
    {
        return self::compiledDir($path) . '/' . self::pathHash($path) . '.' . substr(hash('sha256', $key), 0, 16) . '.php';
    }

    /** This user's folder of compiled copies, in the system temp folder. */
    public static function compiledDir(string $path): string
    {
        return PrivateDir::path('compiled');
    }

    /** Names this model's compiled copies apart from those of other models in the same folder. */
    public static function pathHash(string $path): string
    {
        return substr(hash('sha256', $path), 0, 16);
    }

    private static function remember(string $key, array $model): void
    {
        self::$memoKey = $key;
        self::$memo = $model;
    }

    private static function mode(): string
    {
        $mode = strtolower(trim((string) \AIWAF\Core\Env::get('AIWAF_MODEL_CACHE')));
        return in_array($mode, ['off', 'apcu'], true) ? $mode : 'auto';
    }

    private static function useOpcacheFile(): bool
    {
        if (self::mode() !== 'auto' || !function_exists('opcache_get_status')) {
            return false;
        }
        $enabled = PHP_SAPI === 'cli' ? ini_get('opcache.enable_cli') : ini_get('opcache.enable');
        return filter_var($enabled, FILTER_VALIDATE_BOOLEAN);
    }

    private static function useApcu(): bool
    {
        return self::mode() !== 'off' && function_exists('apcu_fetch') && function_exists('apcu_enabled') && apcu_enabled();
    }

    /**
     * True when only this process's user could have written $file or swapped its folder: it and its folder
     * are owned by that user and not writable by group or others, and the folder above is sticky or not
     * writable by group or others, so nobody else can rename the folder away and put another in its place.
     * Without POSIX (Windows) only the modes are checked.
     */
    public static function writableOnlyByUs(string $file): bool
    {
        return PrivateDir::ownedAndClosed($file) && PrivateDir::isSafe(dirname($file));
    }

    private static function warnUnsafe(string $file): void
    {
        if (!self::$warnedUnsafe) {
            self::$warnedUnsafe = true;
            \AIWAF\Utils::log('Model cache: not using ' . $file . ' because a user other than this one '
                . 'could write or swap it or its folder; restrict the folder to this user, or set AIWAF_MODEL_CACHE=apcu.');
        }
    }

    private static function readPhpFile(string $key, string $path): ?array
    {
        $file = self::phpFile($key, $path);
        if (!is_file($file)) {
            return null;
        }
        if (!self::writableOnlyByUs($file)) {
            self::warnUnsafe($file);
            return null;
        }
        $data = (static function (string $file) {
            return @include $file;
        })($file);
        if (!is_array($data) || ($data['key'] ?? null) !== $key || !is_array($data['model'] ?? null)) {
            return null;
        }
        return $data['model'];
    }

    private static function writePhpFile(string $key, string $path, array $model): bool
    {
        $file = self::phpFile($key, $path);
        // A folder others can write to or swap is never used (see readPhpFile), so don't write there either.
        $dir = dirname($file);
        if (!PrivateDir::ensure($dir)) {
            self::warnUnsafe($file);
            return false;
        }
        $tmp = $file . '.' . uniqid('tmp_', true);
        // The model's path is written in hex, so no file name can end the comment and add code; pruneDeleted()
        // reads it to find copies whose model is gone.
        $code = "<?php\n// Compiled AIWAF model copy; safe to delete.\n// model-path: " . bin2hex($path) . "\nreturn "
            . var_export(['key' => $key, 'model' => $model], true) . ";\n";
        // Each model version has its own file name and the file is never changed, so its time can be set
        // in the past: opcache won't cache a file changed in the last opcache.file_update_protection
        // seconds (2 by default), which would otherwise recompile it on every request at first.
        if (@file_put_contents($tmp, $code) === false || !@chmod($tmp, 0644)
            || !@touch($tmp, time() - 10) || !@rename($tmp, $file)) {
            @unlink($tmp);
            return false;
        }
        $prefix = self::pathHash($path);
        foreach (glob($dir . '/' . $prefix . '.*.php') ?: [] as $old) {
            if ($old !== $file && preg_match('/^' . $prefix . '\.[0-9a-f]{16}\.php$/', basename($old)) === 1) {
                @unlink($old);
            }
        }
        self::pruneDeleted($dir);
        return true;
    }

    /**
     * Removes copies whose model file no longer exists (a deleted model, or a test's temporary one),
     * when this process can see where the model was (see canSee).
     * Runs only when a copy is written, so once per new model, not per request. It reads the path
     * comment as text and never runs the file.
     */
    private static function pruneDeleted(string $dir): void
    {
        foreach (glob($dir . '/*.php') ?: [] as $copy) {
            if (preg_match('/^[0-9a-f]{16}\.[0-9a-f]{16}\.php$/', basename($copy)) !== 1) {
                continue;
            }
            $head = @file_get_contents($copy, false, null, 0, 8192);
            if (is_string($head) && preg_match('/^\/\/ model-path: ([0-9a-f]+)$/m', $head, $m) === 1
                && strlen($m[1]) % 2 === 0) {
                $model = (string) hex2bin($m[1]);
                if (self::canSee($model) && !@file_exists($model)) {
                    @unlink($copy);
                }
            }
        }
    }

    /**
     * Whether this process can tell if $model exists: an absolute path inside open_basedir. Another app
     * run by the same user may have a model this process isn't allowed to see; its copy is left alone.
     */
    private static function canSee(string $model): bool
    {
        if ($model === '' || !(strpos($model, '/') === 0 || preg_match('#^[A-Za-z]:[\\\\/]#', $model) === 1)) {
            return false;
        }
        $basedir = (string) ini_get('open_basedir');
        if ($basedir === '') {
            return true;
        }
        foreach (explode(PATH_SEPARATOR, $basedir) as $allowed) {
            $allowed = rtrim(trim($allowed), '/\\');
            if ($allowed !== '' && ($model === $allowed || strpos($model, $allowed . DIRECTORY_SEPARATOR) === 0
                || strpos($model, $allowed . '/') === 0)) {
                return true;
            }
        }
        return false;
    }
}
