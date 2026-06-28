<?php

namespace AIWAF\Core;

use AIWAF\HoneypotChecker;

final class MethodValidation
{
    public static function evaluateMethodPolicy(
        string $method,
        string $path,
        bool $acceptsGet,
        bool $acceptsPost,
        bool $acceptsMethod
    ): MethodDecision {
        $methodU = strtoupper($method);

        if ($methodU === 'GET') {
            if (!$acceptsGet && HoneypotChecker::shouldBlockGetToPostOnlyEndpoint($path, false)) {
                return new MethodDecision(
                    MethodDecision::ACTION_BLOCK,
                    "GET to obvious POST-only endpoint: $path",
                    405,
                    "GET not allowed for $path"
                );
            }
            return new MethodDecision(MethodDecision::ACTION_ALLOW);
        }

        if ($methodU === 'POST') {
            if (!$acceptsPost) {
                return new MethodDecision(
                    MethodDecision::ACTION_BLOCK,
                    "POST to GET-only view: $path",
                    405,
                    "POST not allowed for $path"
                );
            }
            return new MethodDecision(MethodDecision::ACTION_ALLOW);
        }

        if ($methodU === 'HEAD' || $methodU === 'OPTIONS') {
            return new MethodDecision(MethodDecision::ACTION_ALLOW);
        }

        if (!$acceptsMethod) {
            return new MethodDecision(
                MethodDecision::ACTION_BLOCK,
                "$methodU to view that doesn't support it: $path",
                405,
                "$methodU not allowed for $path"
            );
        }

        return new MethodDecision(MethodDecision::ACTION_ALLOW);
    }
}
