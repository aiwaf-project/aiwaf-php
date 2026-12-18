<?php
// Creates AIWAF's runtime folder and an empty blocklist (see AIWAF\Core\Paths for where that is).
foreach ([__DIR__ . '/vendor/autoload.php', __DIR__ . '/../../autoload.php'] as $autoload) {
    if (is_file($autoload)) {
        require_once $autoload;
        break;
    }
}

$resourcesPath = \AIWAF\Core\Paths::resourceDir();
$blockedIpsFile = $resourcesPath . '/blocked_ips.json';

if (!is_dir($resourcesPath)) {
    mkdir($resourcesPath, 0775, true);
    echo "Created $resourcesPath.\n";
}

if (!file_exists($blockedIpsFile)) {
    file_put_contents($blockedIpsFile, json_encode([], JSON_PRETTY_PRINT));
    echo "Created blocked_ips.json.\n";
} else {
    echo "blocked_ips.json already exists.\n";
}
