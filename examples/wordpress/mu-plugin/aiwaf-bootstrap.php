<?php
/**
 * Plugin Name: AIWAF Bootstrap (MU)
 * Description: Early AIWAF protection bootstrap for WordPress.
 */

declare(strict_types=1);

$wpContentDir = defined('WP_CONTENT_DIR') ? (string) constant('WP_CONTENT_DIR') : dirname(__DIR__, 4);
require_once $wpContentDir . '/vendor/autoload.php';

\AIWAF\Frameworks\WordPress\AiwafWordPressAdapter::register();
