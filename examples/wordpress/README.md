# WordPress Example

## 1. MU-plugin bootstrap

Create `wp-content/mu-plugins/aiwaf-bootstrap.php`:

```php
<?php
/**
 * Plugin Name: AIWAF Bootstrap (MU)
 */

declare(strict_types=1);

require_once WP_CONTENT_DIR . '/vendor/autoload.php';
\AIWAF\Frameworks\WordPress\AiwafWordPressAdapter::register();
```

The adapter checks WordPress entry points on disk under ABSPATH. A custom path resolver takes precedence.
For REST post and page saves, only text inside plain `<code>` tags in JSON `content` may contain SQL.
This requires a logged-in editor, a valid X-WP-Nonce and permission to edit that post or page.
The adapter records the response at shutdown. Custom hooks can call `AIWAF\AIWAF::recordResponseOnce($status)`.
Set `AIWAF_ERROR_LOG=0` to silence messages from Utils::log, including backend errors. Refusal listeners still run.

### Storage

Set AIWAF_RESOURCE_DIR and AIWAF_DATA_DIR to absolute writable directories outside the web root.
The fallback under wp-content/uploads has a random name. nginx can serve its files if the URL is known.
For existing installations add a rule before other regex locations, adjusting the uploads path as needed.
An existing ^~ uploads location must enforce the denial itself.

```nginx
location ~* ^/wp-content/uploads/aiwaf(?:-[a-f0-9]{24})?(?:/|$) {
    deny all;
}
```

## 2. WP-CLI trainer command

Create `wp-content/mu-plugins/train-aiwaf.php`:

```php
<?php

declare(strict_types=1);

if (!defined('WP_CLI') || !WP_CLI) {
    return;
}

use AIWAF\AIWAF;

WP_CLI::add_command('aiwaf train', static function (array $args, array $assocArgs): void {
    $disableAi = array_key_exists('disable-ai', $assocArgs);
    $forceAi = array_key_exists('force-ai', $assocArgs);

    $waf = new AIWAF();
    $waf->detectAndTrain($disableAi, $forceAi);
    WP_CLI::success('AIWAF training complete: ' . json_encode(AIWAF::getLastTrainingTelemetry()));
});
```

Then run `wp aiwaf train`.
