<?php

namespace AIWAF\Core;

class PathManifest
{
    const SCHEMA_VERSION = "1.0";
    const DEFAULT_MANIFEST_PATH = ".aiwaf/paths.json";

    const MIDDLEWARE_NAMES = [
        "geo_block",
        "ip_keyword_block",
        "rate_limit",
        "ai_anomaly",
        "honeypot",
        "uuid_tamper",
        "header_validation",
        "logging"
    ];

    public static function classifyRoute(string $path, array $methods = [], array $metadata = []): array
    {
        $normalized = Exemptions::normalizePath($path, null);
        $pathLower = strtolower($normalized);
        $methodsSet = array_map('strtoupper', array_filter($methods));
        
        $category = "unknown";
        $responseType = "html";
        $protectedAppPrefixes = [
            "/portal/", "/dashboard/", "/account/", "/accounts/", "/profile/", "/settings/"
        ];
        
        $authRequired = !empty($metadata['auth_required']);
        foreach ($protectedAppPrefixes as $prefix) {
            if (strpos($pathLower, $prefix) === 0) {
                $authRequired = true;
                break;
            }
        }
        
        $protections = [
            "rate_limit" => ["requests" => 60, "window_seconds" => 60],
            "header_validation" => ["enabled" => true],
            "ip_keyword_block" => ["enabled" => true],
            "ai_anomaly" => ["enabled" => true],
        ];

        $staticExts = [".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2"];
        $isStatic = false;
        foreach ($staticExts as $ext) {
            if (substr($pathLower, -strlen($ext)) === $ext) {
                $isStatic = true;
                break;
            }
        }

        if (strpos($pathLower, '/static/') === 0 || strpos($pathLower, '/media/') === 0 || strpos($pathLower, '/assets/') === 0 || $isStatic) {
            $category = "static";
            $protections["header_validation"]["enabled"] = false;
            $protections["ai_anomaly"]["enabled"] = false;
            $protections["honeypot"]["enabled"] = false;
        } elseif (strpos($pathLower, '/admin/') !== false || strpos($pathLower, '/admin') !== false) {
            $category = "admin";
            $authRequired = true;
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
        } elseif (!empty($metadata["auth_action"]) || !empty($metadata["auth_confidence"]) || strpos($pathLower, '/login') !== false || strpos($pathLower, '/signin') !== false || strpos($pathLower, '/auth/login') !== false) {
            $category = "auth";
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
            $protections["honeypot"] = ["enabled" => true];
        } elseif ((!empty($metadata["payload_type"]) && $metadata["payload_type"] === "form") || !empty($metadata["form_confidence"])) {
            $category = "form";
            $responseType = !empty($metadata["response_type"]) ? $metadata["response_type"] : "mixed";
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
            $protections["payload_validation"] = ["max_body_bytes" => 1048576];
            $protections["honeypot"] = ["enabled" => true];
        } elseif (!empty($metadata["api_confidence"]) || strpos($pathLower, '/api/') === 0 || (!empty($metadata["response_type"]) && $metadata["response_type"] === "json" && (empty($metadata["payload_type"]) || $metadata["payload_type"] !== "form"))) {
            $category = "api";
            $responseType = "json";
            $protections["rate_limit"] = ["requests" => 120, "window_seconds" => 60];
            $protections["api_rate_limit"] = ["requests" => 120, "window_seconds" => 60];
            $protections["payload_validation"] = ["max_body_bytes" => 1048576, "max_json_depth" => 8];
            $protections["content_type_validation"] = ["require_valid_content_type" => true];
            $protections["honeypot"] = ["enabled" => false];
        } elseif (strpos($pathLower, '/upload') !== false || strpos($pathLower, '/uploads') !== false || strpos($pathLower, '/files') !== false) {
            $category = "upload";
            $protections["rate_limit"] = ["requests" => 20, "window_seconds" => 60];
            $protections["payload_validation"] = ["max_body_bytes" => 1048576];
        } elseif ($authRequired) {
            $category = "app";
            $protections["rate_limit"] = ["requests" => 90, "window_seconds" => 60];
        }

        if (in_array("POST", $methodsSet) && !in_array($category, ["api", "upload"])) {
            $protections["rate_limit"] = ["requests" => 30, "window_seconds" => 60];
        }

        $result = [
            "category" => $category,
            "response_type" => !empty($metadata["response_type"]) ? $metadata["response_type"] : $responseType,
            "auth_required" => $authRequired,
            "protections" => $protections,
        ];
        
        $keys = ['auth_action', 'auth_confidence', 'auth_signals', 'api_confidence', 'api_signals', 'payload_type', 'form_confidence', 'form_signals', 'request_body'];
        foreach ($keys as $key) {
            if (isset($metadata[$key])) {
                $result[$key] = $metadata[$key];
            }
        }
        
        return $result;
    }

    public static function buildRouteEntry(string $path, array $methods = [], string $view = "", string $name = "", array $metadata = []): array
    {
        $normalized = Exemptions::normalizePath($path, null);
        $methodsList = array_unique(array_filter(array_map('strtoupper', $methods)));
        $methodsList = array_values(array_filter($methodsList, function($m) { return !in_array($m, ['HEAD', 'OPTIONS']); }));
        sort($methodsList);
        
        $classified = self::classifyRoute($normalized, $methodsList, $metadata);
        
        $entry = array_merge([
            "methods" => $methodsList,
            "view" => $view,
            "name" => $name,
        ], $classified);
        
        return [$normalized, $entry];
    }
}
