<?php
namespace AIWAF;

use AIWAF\Adapters\ApcuAdapter;
use AIWAF\Adapters\InMemoryAdapter;
use AIWAF\Core\Constants;
use AIWAF\Core\Exemptions;
use AIWAF\Core\GeoIP;
use AIWAF\Frameworks\WordPress\AiwafWordPressAdapter as WordPress;
use AIWAF\Core\HeaderValidation;
use AIWAF\Core\Logs;
use AIWAF\Core\RuntimeUtils;
use AIWAF\Core\RuntimeConfig;
use AIWAF\Core\TrainingLogic;

class AIWAF
{
    private const HARD_MIN_AI_LOG_LINES = 10000;
    private const RUNTIME_MIN_KW_HITS_FOR_AI_BLOCK = 2.0;

    /**
     * @var callable|null fn(string $path): bool
     */
    private static $pathExistsResolver = null;

    /**
     * @var callable|null fn(string $middlewareName, string $path, array $server): ?bool
     */
    private static $middlewareDecisionResolver = null;

    /**
     * @var array<string, mixed>
     */
    private static array $lastTrainingTelemetry = [];
    private static bool $rateLimiterConfigured = false;
    private static bool $rateLimiterUnavailable = false;
    private static bool $monitorMode = false;

    /** @var array<int, callable(array<string, mixed>): void> See onRefusal(). */
    private static array $refusalListeners = [];
    private static bool $shutdownRegistered = false;

    /** @var array<string, mixed> */
    private static array $requestContext = [];

    /**
     * Begin request lifecycle tracking manually (used by Laravel/Symfony adapters and tests).
     *
     * @param array<string, mixed> $context
     */
    public static function beginRequest(array $context = []): void
    {
        self::$requestContext = array_merge([
            'start_time' => microtime(true),
            'ip' => Utils::getClientIp(),
            'path' => Utils::getRequestPath(),
            'method' => strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')),
            'uuid' => self::extractUuidCandidate(Utils::getRequestPath(), $_GET),
            'path_known' => false,
            'exempt' => false,
            'response_recorded' => false,
        ], $context);
    }

    /**
     * Calls $listener for each request AIWAF refuses, or would refuse in monitor mode, just
     * before the response is sent. It gets one array: ip, status, reason, rule, path, method,
     * monitor (true when the request is let through in monitor mode), blocklisted (whether the
     * address was added to the blocklist) and time. A host can count refusals or show them in its
     * own screens this way. A listener that throws is logged and skipped; it can't stop the
     * refusal.
     *
     * @param callable(array<string, mixed>): void $listener
     */
    public static function onRefusal(callable $listener): void
    {
        self::$refusalListeners[] = $listener;
    }

    /** Removes every listener added with onRefusal(). */
    public static function clearRefusalListeners(): void
    {
        self::$refusalListeners = [];
    }

    /** @param array<string, mixed> $event */
    private static function notifyRefusal(array $event): void
    {
        if (self::$refusalListeners === []) {
            return;
        }
        $event += [
            'path' => Utils::getRequestPath(),
            'method' => strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')),
            'monitor' => self::$monitorMode,
            'anomaly_score' => self::$requestContext['anomaly_score'] ?? null,
            'blocklisted' => false,
            'time' => microtime(true),
        ];
        foreach (self::$refusalListeners as $listener) {
            try {
                $listener($event);
            } catch (\Throwable $error) {
                Utils::log('AIWAF: a refusal listener failed: ' . $error->getMessage());
            }
        }
    }

    public static function resetRequestState(): void
    {
        self::$requestContext = [];
        \AIWAF\Core\StorageBackend::setActiveConfig(null);
    }

    /**
     * Register a framework-specific path resolver used during training parity.
     * Pass null to reset to default behavior.
     */
    public static function setPathExistsResolver(?callable $resolver): void
    {
        self::$pathExistsResolver = $resolver;
    }

    /**
     * Register framework/runtime-specific middleware gating logic.
     *
     * Resolver signature:
     *   fn(string $middlewareName, string $path, array $server): ?bool
     * Return true/false to override default decision, or null to fall back.
     */
    public static function setMiddlewareDecisionResolver(?callable $resolver): void
    {
        self::$middlewareDecisionResolver = $resolver;
    }

    /**
     * @return array<string, mixed>
     */
    public static function getLastTrainingTelemetry(): array
    {
        return self::$lastTrainingTelemetry;
    }

    public static function protect(bool $authenticated = false, ?array $routeMethods = null, array $routeOptions = [])
    {
        try {
            return self::protectInner($authenticated, $routeMethods, $routeOptions);
        } catch (\AIWAF\Core\RegexFailure $error) {
            self::unavailable($error->getMessage());
            return null;
        }
    }

    private static function protectInner(bool $authenticated, ?array $routeMethods, array $routeOptions)
    {
        $runtimeConfig = Config::toRuntimeConfig();
        \AIWAF\Core\StorageBackend::setActiveConfig($runtimeConfig);

        $profile = (string) $runtimeConfig->get('profile', 'balanced');
        if (!in_array($profile, ['balanced', 'strict', 'monitor'], true)) {
            throw new \InvalidArgumentException('AIWAF_PROFILE must be one of balanced, strict, monitor');
        }
        self::$monitorMode = $profile === 'monitor';
        $ip = Utils::getClientIp();
        // No client address could be found (0.0.0.0, or not an IP): every such request would share it, so one
        // block would refuse them all and one client could rate-limit the rest. The content checks
        // still run; the blocklist and per-address state (rate limits, history, UUID scores, form
        // timing) are skipped.
        // A peer that isn't an IP address (a Unix socket path, say) is shared the same way.
        $clientKnown = filter_var($ip, FILTER_VALIDATE_IP) !== false && $ip !== '0.0.0.0' && $ip !== '::';
        if (!$clientKnown) {
            static $unknownWarned = false;
            if (!$unknownWarned) {
                $unknownWarned = true;
                Utils::log('AIWAF: the client address is unknown (no REMOTE_ADDR, or not an IP address), so address-based checks (blocklist, rate limits) are skipped.');
            }
        }
        $path = Utils::getRequestPath();
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        // The route a framework adapter matched (Laravel's middleware), and the method it routed
        // by: Laravel serves a POST with _method=PUT (or X-HTTP-Method-Override) as PUT. Route
        // decisions (method validation, the route's schema and rate limit) use $routedMethod and
        // the matched template; checks on the request as sent (body size, headers, form timing)
        // keep the raw $method, so an override can't skip them.
        $matchedRoute = isset($routeOptions['matched_route']) && is_array($routeOptions['matched_route']) ? $routeOptions['matched_route'] : null;
        $routedMethod = strtoupper((string) ($matchedRoute['method'] ?? $method));
        $routeTemplate = isset($matchedRoute['uri']) && is_string($matchedRoute['uri']) && $matchedRoute['uri'] !== '' ? $matchedRoute['uri'] : null;
        self::$requestContext['route_template'] = $routeTemplate;
        $startTime = (self::$requestContext['start_time'] ?? null) !== null
            ? (float) self::$requestContext['start_time']
            : microtime(true);

        $uuidCandidate = self::extractUuidCandidate($path, $_GET);
        self::$requestContext = [
            'start_time' => $startTime,
            'ip' => $ip,
            'client_known' => $clientKnown,
            'path' => $path,
            'method' => $method,
            'uuid' => $uuidCandidate,
            'path_known' => false,
            'exempt' => false,
            'runtime_config' => $runtimeConfig,
            'response_recorded' => false,
            'user_agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? '-'),
            'referer' => (string) ($_SERVER['HTTP_REFERER'] ?? '-'),
        ];

        $registerShutdown = (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg')
            || \AIWAF\Core\Env::get('AIWAF_REGISTER_SHUTDOWN') === '1';
        if ($registerShutdown && !self::$shutdownRegistered) {
            self::$shutdownRegistered = true;
            register_shutdown_function(static function (): void {
                if (!(self::$requestContext['response_recorded'] ?? true)) {
                    $status = http_response_code();
                    self::recordResponse(is_int($status) && $status > 0 ? $status : 200);
                }
            });
        }

        $headerValidationEnabled = (bool) $runtimeConfig->get('header_validation.enabled', true);
        $ipKeywordBlockEnabled = (bool) $runtimeConfig->get('ip_keyword_block.enabled', true);
        $rateLimitingEnabled = (bool) $runtimeConfig->get('rate_limiting.enabled', true);
        $honeypotEnabled = (bool) $runtimeConfig->get('honeypot.enabled', true);
        $uuidTamperEnabled = (bool) $runtimeConfig->get('uuid_tamper.enabled', true);
        $aiAnomalyEnabled = (bool) $runtimeConfig->get('ai_anomaly.enabled', true);
        $geoBlockEnabled = (bool) $runtimeConfig->get('geo_block.enabled', false);

        $routeExempt = !empty($routeOptions['exempt']);
        $onlyMiddlewares = isset($routeOptions['only']) && is_array($routeOptions['only']) ? $routeOptions['only'] : null;
        $exceptMiddlewares = isset($routeOptions['except']) && is_array($routeOptions['except']) ? $routeOptions['except'] : [];
        $requiredMiddlewares = isset($routeOptions['require']) && is_array($routeOptions['require']) ? $routeOptions['require'] : [];

        $pathExempt = $routeExempt
            || Utils::isExemptPath($path, $runtimeConfig->get('exempt_paths', Config::$exemptPaths))
            || Utils::isExemptPath($path, self::storedPathExemptions($runtimeConfig));
        if ($pathExempt && $requiredMiddlewares === []) {
            self::$requestContext['exempt'] = true;
            return;
        }
        if ($pathExempt) {
            // Exempt, but a route attribute asked for some protections by name. Only those run
            // (through $shouldRun); the unnamed checks below (body size, manifest route risks and
            // schema, method validation) stay off, as they would on any exempt path.
            self::$requestContext['exempt'] = true;
        }

        $shouldRun = static function (string $name) use ($path, $runtimeConfig, $onlyMiddlewares, $exceptMiddlewares, $requiredMiddlewares, $pathExempt): bool {
            // Explicitly required middlewares override route/path exemptions and except lists.
            if (in_array($name, $requiredMiddlewares, true)) {
                return true;
            }
            if ($pathExempt) {
                return false;
            }
            if ($onlyMiddlewares !== null && !in_array($name, $onlyMiddlewares, true)) {
                return false;
            }
            if (in_array($name, $exceptMiddlewares, true)) {
                return false;
            }
            return self::shouldApplyMiddlewareForPath($path, $name, $runtimeConfig);
        };

        $maxBodyBytes = (int) $runtimeConfig->get('security.max_body_bytes', 1048576);
        $contentLength = $_SERVER['CONTENT_LENGTH'] ?? null;
        if (!$pathExempt && $maxBodyBytes > 0 && $contentLength !== null && ctype_digit((string) $contentLength)
            && (float) $contentLength > $maxBodyBytes) {
            self::deny($ip, 'Request body too large', 413, false, null, 'request_shape');
        }
        $providedBody = isset($routeOptions['raw_body']) && is_string($routeOptions['raw_body']) ? $routeOptions['raw_body'] : null;
        if (!$pathExempt && $maxBodyBytes > 0 && ($contentLength === null || !ctype_digit((string) $contentLength))
            && in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            if ($providedBody !== null) {
                $bodyTooLarge = strlen($providedBody) > $maxBodyBytes;
            } else {
                $bodyStream = fopen('php://input', 'rb');
                $bodyTooLarge = false;
                if ($bodyStream === false) {
                    self::unavailable('Body size check failed: cannot open the request body');
                } else {
                    try {
                        $bodyTooLarge = \AIWAF\Core\BodySizePolicy::exceeds($bodyStream, $maxBodyBytes);
                    } catch (\Throwable $e) {
                        self::unavailable('Body size check failed: ' . $e->getMessage());
                    } finally {
                        fclose($bodyStream);
                    }
                }
            }
            if ($bodyTooLarge) {
                self::deny($ip, 'Request body too large', 413, false, null, 'request_shape');
            }
        }

        $ipExempt = self::isIpExempt($ip, $runtimeConfig);
        $manifestPath = (string) $runtimeConfig->get('manifest_path', \AIWAF\Core\PathManifest::DEFAULT_MANIFEST_PATH);
        $manifest = $pathExempt ? null : \AIWAF\Core\PathManifest::loadManifest($manifestPath);
        $manifestRoutes = is_array($manifest['routes'] ?? null) ? $manifest['routes'] : [];

        $schemaMode = strtolower((string) $runtimeConfig->get('route_schema.mode', 'monitor'));
        $riskMode = strtolower((string) $runtimeConfig->get('injection_risk.mode', 'block'));
        $sqlMode = strtolower((string) $runtimeConfig->get('ip_keyword_block.sql_injection_mode', 'block'));
        $inspectionLimit = (int) $runtimeConfig->get('ip_keyword_block.payload_max_bytes', 65536);

        $sqlActive = $sqlMode !== 'off' && $ipKeywordBlockEnabled && $shouldRun('ip_keyword_block');
        $rawBody = null;
        $unreadableBody = false;

        if ($sqlActive || (!$ipExempt && ($schemaMode !== 'off' || $riskMode !== 'off') && $manifest !== null)) {
            $contentType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''), 2)[0]));
            $encoding = (string) ($_SERVER['HTTP_CONTENT_ENCODING'] ?? '');
            $inspectableType = $contentType === 'application/json' || substr($contentType, -5) === '+json'
                || $contentType === 'application/x-www-form-urlencoded' || $contentType === 'application/xml'
                || $contentType === 'text/xml' || substr($contentType, -4) === '+xml'
                || $contentType === 'multipart/form-data';
            // Other or missing types: many apps decode JSON whatever the header says (Symfony's
            // toArray(), json_decode(php://input)), so a body that looks like JSON or XML is
            // inspected too. Anything else (images, other binary data) is left alone.
            $sniffedType = !$inspectableType && in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true);
            if ($_POST === [] && ($inspectableType || $sniffedType) && !($contentType === 'multipart/form-data' && $_FILES !== [])) {
                if ($providedBody !== null) {
                    $stream = fopen('php://temp', 'r+b');
                    if ($stream !== false) {
                        fwrite($stream, $providedBody);
                        rewind($stream);
                    }
                } else {
                    $stream = fopen('php://input', 'rb');
                }
                if ($stream !== false) {
                    $rawBody = \AIWAF\Core\SqlInjectionPolicy::readBody($stream, $encoding, $inspectionLimit);
                    fclose($stream);
                    if ($sniffedType) {
                        $start = $rawBody !== null ? substr(ltrim(substr($rawBody, 0, 64)), 0, 1) : '';
                        $rawBody = in_array($start, ['{', '[', '<'], true) ? $rawBody : null;
                    } else {
                        $unreadableBody = $rawBody === null;
                    }
                } else {
                    $unreadableBody = !$sniffedType;
                }
            }
        }

        $routeRisks = null;
        if (!$ipExempt && $manifest !== null && ($schemaMode !== 'off' || $riskMode !== 'off')) {
            $manifestForRisks = $manifest;
            if ($schemaMode !== 'off' && (bool) $runtimeConfig->get('route_schema.strict_inputs', false)) {
                $manifestForRisks['strict_inputs'] = [
                    'allow' => (array) $runtimeConfig->get('route_schema.allow', []),
                    'exempt' => (array) $runtimeConfig->get('route_schema.exempt', []),
                ];
            }
            $routeRisks = new \AIWAF\Core\RouteRisks($manifestForRisks);
            // Picks the handler's schema on paths with several handlers; a framework adapter that
            // has already routed the request passes the route it matched as 'matched_route'.
            $routeRisks->setRequestContext(\AIWAF\Core\TrustedProxy::requestHost($_SERVER), $matchedRoute);
        }

        $queryStr = isset($_SERVER['QUERY_STRING']) ? (string) $_SERVER['QUERY_STRING'] : http_build_query($_GET);
        $bodyForRisks = $rawBody ?? ($_POST !== [] ? http_build_query($_POST) : '');

        $staleLogged = [];
        if (!$ipExempt && $routeRisks !== null && !$routeRisks->isEmpty() && $riskMode !== 'off') {
            $riskEvents = $routeRisks->inspect($path, $queryStr, $bodyForRisks);
            self::logStaleManifest($routeRisks, $staleLogged);
            if ($riskEvents !== []) {
                self::$requestContext['flagged'] = true;
                foreach ($riskEvents as $ev) {
                    Utils::log('Injection risk ' . $ev['rule'] . ' sink=' . $ev['sink'] . ' route=' . $ev['route']);
                }
                if ($riskMode === 'block') {
                    self::deny($ip, $riskEvents[0]['rule'], 403, true, $runtimeConfig, 'injection_risk');
                }
            }
        }

        $sqlDetailed = null;
        if ($sqlActive) {
            if ($unreadableBody) {
                $sqlDetailed = ['rule' => 'payload_inspection_limit', 'status' => 413, 'source' => 'payload'];
            } else {
                $sqlDetailed = \AIWAF\Core\SqlInjectionPolicy::inspectDetailed($_SERVER, $_GET, $_POST, $path, $inspectionLimit, $rawBody, $_FILES,
                    defined('ABSPATH') && $authenticated && $contentType === 'application/json'
                    && WordPress::canEditCode($path, $method));
            }
        }

        if (!$ipExempt && $routeRisks !== null && $routeRisks->hasInputs && $schemaMode !== 'off') {
            $foundRule = ($sqlDetailed !== null && (int) $sqlDetailed['status'] === 403) ? $sqlDetailed['rule'] : null;
            $foundSource = $sqlDetailed['source'] ?? 'payload';
            $review = $routeRisks->reviewFoundMethod($routedMethod, $path, $queryStr, $bodyForRisks, $inspectionLimit, $foundRule, $foundSource);
            self::logStaleManifest($routeRisks, $staleLogged);
            if ($review !== null) {
                $detail = $review['input'] ?? ($review['rule'] ?? '');
                Utils::log('Route schema ' . $review['action'] . ' route=' . $review['route'] . ' detail=' . substr((string) $detail, 0, 64));
                if ($schemaMode === 'enforce') {
                    if ($review['action'] === 'mismatch') {
                        self::deny($ip, 'schema_type_mismatch', 403, false, $runtimeConfig, 'request_shape');
                    } elseif ($review['action'] === 'unexpected') {
                        self::deny($ip, 'schema_unexpected_input', 403, false, $runtimeConfig, 'request_shape');
                    } elseif ($review['action'] === 'relax') {
                        $sqlDetailed = null;
                    }
                }
            }
        }

        if ($sqlDetailed !== null) {
            self::$requestContext['flagged'] = true;
            Utils::log('SQL inspection ' . $sqlDetailed['rule'] . ': ' . $ip);
            if ($sqlMode === 'block' && !$ipExempt) {
                self::deny($ip, $sqlDetailed['rule'], (int) $sqlDetailed['status'], false, $runtimeConfig, 'sql_injection');
            } elseif ($sqlMode === 'monitor' && !$ipExempt) {
                // SQL can be monitored independently of the site's enforcement profile.
                \AIWAF\Core\Telemetry::countRuntimeRule('sql_injection', 'php', 'monitor');
                self::notifyRefusal([
                    'ip' => $ip, 'status' => (int) $sqlDetailed['status'],
                    'rule' => 'sql_injection', 'reason' => $sqlDetailed['rule'], 'monitor' => true,
                ]);
            }
        }

        // Only turned off by name: AIWAF_MIDDLEWARES and #[AiwafOnly] lists written before this
        // check could be listed don't name it, and must not drop it.
        $methodPolicyEnabled = (bool) $runtimeConfig->get('method_validation.enabled', true)
            && !in_array('method_validation', $exceptMiddlewares, true)
            && !self::isDisabledMiddleware('method_validation', $runtimeConfig);
        if (!$ipExempt && !$pathExempt && $methodPolicyEnabled) {
            $allowedMethods = array_map('strtoupper', (array) $runtimeConfig->get('method_validation.allowed_methods', []));
            if ($allowedMethods !== [] && !in_array($routedMethod, $allowedMethods, true)) {
                self::deny($ip, 'Method not allowed', 405, false, $runtimeConfig, 'method_validation');
            }
            $resolvedMethods = $routeMethods ?? ($manifestRoutes !== [] ? \AIWAF\Core\PathManifest::routeMethods($manifestRoutes, $path) : null);
            if (is_array($resolvedMethods) && $resolvedMethods !== []) {
                $acceptsGet = in_array('GET', $resolvedMethods, true);
                $acceptsPost = in_array('POST', $resolvedMethods, true);
                $acceptsMethod = in_array($routedMethod, $resolvedMethods, true);
            } else {
                $acceptsGet = false;
                $acceptsPost = true;
                $acceptsMethod = true;
            }
            $methodDecision = \AIWAF\Core\MethodValidation::evaluateMethodPolicy(
                $routedMethod,
                $path,
                $acceptsGet,
                $acceptsPost,
                $acceptsMethod
            );
            if ($methodDecision->action === \AIWAF\Core\MethodDecision::ACTION_BLOCK) {
                Utils::log("Method Validation Blocked: $ip (" . $methodDecision->reason . ")");
                self::deny($ip, $methodDecision->message ?: 'Method validation', $methodDecision->statusCode, true, $runtimeConfig, 'method_validation');
            }
        }

        $headerExemptPaths = (array) $runtimeConfig->get('header_validation.exempt_paths', []);
        if ($headerValidationEnabled
            && !Exemptions::isPathExempt($path, $headerExemptPaths, true, true)
            && $shouldRun('header_validation')) {
            $headerValidationOptions = [
                'trust_legitimate_bots' => (bool) $runtimeConfig->get('header_validation.trust_legitimate_bots', false),
                'custom_suspicious_patterns' => (array) $runtimeConfig->get('header_validation.custom_suspicious_patterns', []),
                'custom_legitimate_patterns' => (array) $runtimeConfig->get('header_validation.custom_legitimate_patterns', []),
                'max_header_bytes' => (int) $runtimeConfig->get('header_validation.max_header_bytes', 32768),
                'max_header_count' => (int) $runtimeConfig->get('header_validation.max_header_count', 100),
                'max_user_agent_length' => (int) $runtimeConfig->get('header_validation.max_user_agent_length', 500),
                'max_accept_length' => (int) $runtimeConfig->get('header_validation.max_accept_length', 4096),
                'verify_crawlers' => (bool) $runtimeConfig->get('header_validation.verify_crawlers', true),
                'client_ip' => $ip,
            ];

            $headerIssue = HeaderValidation::validate(
                $_SERVER,
                $runtimeConfig->get('required_headers', Config::REQUIRED_HEADERS),
                (int) $runtimeConfig->get('header_validation.quality_threshold', (int) $runtimeConfig->get('header_min_score', Config::HEADER_MIN_SCORE)),
                $method,
                $headerValidationOptions
            );
            if ($headerIssue !== null) {
                if ($ipExempt) {
                    Utils::log("Suspicious header profile detected but exempt IP skipped blocking: $ip ($headerIssue)");
                } elseif ((bool) $runtimeConfig->get('header_validation.block_suspicious', true)) {
                    Utils::log("Suspicious header profile blocked: $ip ($headerIssue)");
                    // A user agent alone is easy to get wrong (an unverified crawler, a script), so
                    // it refuses the request but doesn't add the address to the blocklist.
                    $uaOnly = strpos($headerIssue, 'Suspicious user agent') === 0;
                    self::deny($ip, $headerIssue, 403, !$uaOnly, $runtimeConfig, 'header_validation');
                } else {
                    Utils::log("Suspicious header profile detected (block disabled): $ip ($headerIssue)");
                }
            }
        }

        $knownPaths = (array) $runtimeConfig->get('known_paths', Config::$knownPaths);
        $pathKnown = self::pathExists($path, $knownPaths) || ($manifestRoutes !== [] && \AIWAF\Core\PathManifest::routeMethods($manifestRoutes, $path) !== null);
        self::$requestContext['path_known'] = $pathKnown;

        if (!$ipExempt && $ipKeywordBlockEnabled && $shouldRun('ip_keyword_block')) {
            if (\AIWAF\Core\ProbePathPolicy::isProbe($path, $pathKnown)) {
                self::deny($ip, 'Probe path', 403, true, $runtimeConfig);
            }
            if ($clientKnown && IPBlocker::isBlocked($ip)) {
                Utils::log("Blocked IP tried to access: $ip");
                self::deny($ip, 'IP already blocklisted', 403, false, $runtimeConfig, 'blocklist');
            }
        }

        if (!$ipExempt && $geoBlockEnabled && $shouldRun('geo_block')) {
            $geoDbPath = trim((string) $runtimeConfig->get('geo_block.db_path', ''));
            $countryCode = GeoIP::lookupCountry($ip, $geoDbPath !== '' ? $geoDbPath : null,
                (int) $runtimeConfig->get('geo_block.cache_seconds', 3600),
                (string) $runtimeConfig->get('geo_block.cache_prefix', 'aiwaf:geo:'));
            if ($countryCode !== null && $countryCode !== '') {
                $dynamicCountries = \AIWAF\Core\StorageBackend::resolve($runtimeConfig)->readGeoBlockedCountries();
                $geoDecision = \AIWAF\Core\GeoPolicy::evaluate(
                    $countryCode,
                    (array) $runtimeConfig->get('geo_block.allow_countries', []),
                    (array) $runtimeConfig->get('geo_block.block_countries', []),
                    $dynamicCountries
                );
                if ($geoDecision['should_block']) {
                    self::deny($ip, $geoDecision['reason'], 403, true, $runtimeConfig, 'geo_block');
                }
            }
        }

        $recentWindow = (float) $runtimeConfig->get('ai_anomaly.recent_window_seconds', \AIWAF\Core\RequestHistory::DEFAULT_WINDOW_SECONDS);
        $recentHistory = \AIWAF\Core\RequestHistory::get($ip, microtime(true), $recentWindow, $runtimeConfig);
        $featureVector = self::extractRequestFeatures($pathKnown, $ip, $recentHistory);
        $iso = new IsolationForest();
        $disableAi = filter_var(\AIWAF\Core\Env::get('AIWAF_DISABLE_AI'), FILTER_VALIDATE_BOOLEAN);
        $anomalyThreshold = self::anomalyThreshold($runtimeConfig);
        $modelAvailable = false;
        if (!$ipExempt && $clientKnown && $aiAnomalyEnabled && $shouldRun('ai_anomaly') && !$disableAi
            && self::hasMinimumAiLogLines(self::HARD_MIN_AI_LOG_LINES)) {
            try {
                $modelAvailable = \AIWAF\Core\ModelStorage::exists($runtimeConfig);
            } catch (\Throwable $e) {
                Utils::log('AIWAF anomaly model lookup skipped: ' . $e->getMessage());
            }
        }

        if ($modelAvailable) {
            // A model that can't be loaded or doesn't fit the request's features skips this check;
            // it must not fail the request.
            $anomalous = null;
            try {
                \AIWAF\Core\ModelStorage::load($iso, $runtimeConfig);
                $anomalous = self::isAnomalous($iso, $featureVector, $anomalyThreshold);
            } catch (\Throwable $e) {
                // Once per process: the same model keeps failing until it is retrained.
                static $loggedSkip = false;
                if (!$loggedSkip) {
                    $loggedSkip = true;
                    Utils::log('AIWAF anomaly check skipped: ' . $e->getMessage());
                }
            }

            if ($anomalous === true) {
                $score = $iso->scoreSamples([$featureVector])[0];
                self::$requestContext['anomaly_score'] = $score;
                if (self::shouldBlockAfterAnomalyPrediction($featureVector)) {
                    $staticKeywords = ['.env', '.git', '.bak', 'conflg', 'shell', 'filemanager'];
                    $pathExistsFn = static function (string $candidatePath) use ($knownPaths, $manifestRoutes): bool {
                        return self::pathExists($candidatePath, $knownPaths)
                            || ($manifestRoutes !== [] && \AIWAF\Core\PathManifest::routeMethods($manifestRoutes, $candidatePath) !== null);
                    };
                    $isExemptFn = static function (string $candidatePath) use ($runtimeConfig): bool {
                        return Utils::isExemptPath($candidatePath, $runtimeConfig->get('exempt_paths', Config::$exemptPaths));
                    };
                    $behaviorAnalysis = \AIWAF\Core\Anomaly::analyzeRecentBehavior($recentHistory, $staticKeywords, $pathExistsFn, $isExemptFn);
                    if ($behaviorAnalysis === null || ($behaviorAnalysis['should_block'] ?? true)) {
                        Utils::log("Anomaly detected and blocked: $ip with score $score");
                        self::deny($ip, 'Anomaly detected', 403, true, $runtimeConfig);
                    }
                }

                Utils::log("Anomaly score exceeded threshold but runtime guard skipped blocking: $ip with score $score");
            }
        }

        if (!$ipExempt && $clientKnown && $rateLimitingEnabled && $shouldRun('rate_limit')) {
            self::configureRateLimiter($runtimeConfig);
            $maxRequests = (int) $runtimeConfig->get('rate_limiting.max_requests', Config::$rateLimitPerMinute);
            $windowSeconds = (int) $runtimeConfig->get('rate_limiting.window_seconds', 60);
            $floodThreshold = (int) $runtimeConfig->get('rate_limiting.flood_threshold', 40);
            // Path rules (hand-written, then generated ones as rate_limiting.manifest_limits allows),
            // then the route's own #[AiwafRateLimit], which is more specific.
            [$maxRequests, $windowSeconds, $floodThreshold] = \AIWAF\Core\PathRulePolicy::rateLimit(
                $path,
                (array) $runtimeConfig->get('path_rules', []),
                max(1, $maxRequests),
                max(1, $windowSeconds),
                max(2, $floodThreshold),
                strtolower((string) $runtimeConfig->get('rate_limiting.manifest_limits', \AIWAF\Core\PathRulePolicy::MANIFEST_LIMITS_TIGHTEN)),
                $routeTemplate
            );
            if (isset($routeOptions['rate_limit']) && is_array($routeOptions['rate_limit'])) {
                if (isset($routeOptions['rate_limit']['max_requests'])) {
                    $maxRequests = max(1, (int) $routeOptions['rate_limit']['max_requests']);
                }
                if (isset($routeOptions['rate_limit']['window_seconds'])) {
                    $windowSeconds = max(1, (int) $routeOptions['rate_limit']['window_seconds']);
                }
                if (isset($routeOptions['rate_limit']['flood_threshold'])) {
                    $floodThreshold = max(2, (int) $routeOptions['rate_limit']['flood_threshold']);
                }
            }
            $keyMode = strtolower((string) $runtimeConfig->get('rate_limiting.key_mode', 'ip_path'));
            $rateKey = \AIWAF\Core\RateLimitPolicy::key($ip, $path, $keyMode);
            $rateCount = 0;
            if (!self::$rateLimiterUnavailable) {
                try {
                    $rateCount = RateLimiter::count($rateKey, $windowSeconds);
                } catch (\Throwable $e) {
                    self::rateLimitUnavailable($runtimeConfig, 'Rate limiting check failed: ' . $e->getMessage());
                }
            }
            $rateAction = \AIWAF\Core\RateLimitPolicy::action($rateCount, $maxRequests, $floodThreshold);
            if ($rateAction === 'flood_block') {
                self::deny($ip, 'Flood pattern', 403, true, $runtimeConfig);
            }
            if ($rateAction === 'throttle') {
                self::deny($ip, 'Rate limit exceeded', 429,
                    (bool) $runtimeConfig->get('rate_limiting.soft_block_blocklist', false), $runtimeConfig);
            }
        }

        if (!$ipExempt && $ipKeywordBlockEnabled && $shouldRun('ip_keyword_block')) {
            $allowedKeywords = array_map('strval', (array) $runtimeConfig->get('ip_keyword_block.allowed_path_keywords', []));
            $exemptKeywords = array_map('strval', (array) $runtimeConfig->get('ip_keyword_block.exempt_keywords', []));
            $kwDecision = \AIWAF\Core\KeywordPolicy::evaluate([
                'path' => $path,
                'query_keys' => array_map('strval', array_keys($_GET)),
                'path_exists' => $pathKnown,
                'keyword_learning_enabled' => (bool) $runtimeConfig->get('ip_keyword_block.keyword_learning_enabled', true),
                'static_keywords' => ['.env', '.git', '.bak', 'conflg', 'shell', 'filemanager'],
                'dynamic_keywords' => DynamicKeywordManager::getKeywords(),
                'legitimate_keywords' => array_merge(
                    TrainingLogic::getDefaultLegitimateKeywords(),
                    self::routeKeywords($manifestRoutes, $knownPaths),
                    $allowedKeywords,
                    $exemptKeywords
                ),
                'exempt_keywords' => $exemptKeywords,
                'safe_prefixes' => [],
                'malicious_keywords' => (array) $runtimeConfig->get('ip_keyword_block.malicious_keywords', []),
                'is_malicious_context' => static function (string $seg) use ($path): bool {
                    // Request status is unknown pre-handler; do not treat benign >50-char paths as 404 probes.
                    return TrainingLogic::isMaliciousContext($path, $seg, '', ['.env', '.git', '.bak', 'conflg', 'shell', 'filemanager']);
                },
            ]);
            if ($kwDecision['learned_keywords'] !== []) {
                DynamicKeywordManager::addKeywords($kwDecision['learned_keywords']);
            }
            if ($kwDecision['block_reason'] !== null) {
                self::deny($ip, $kwDecision['block_reason'], 403, true, $runtimeConfig, 'ip_keyword_block');
            }
        }

        if (!$ipExempt && $clientKnown && $uuidTamperEnabled && $shouldRun('uuid_tamper')) {
            $uuidVal = $_GET['uuid'] ?? null;
            if (\AIWAF\Core\UuidTamper::isMalformedUuid($uuidVal)) {
                $uuidDecision = \AIWAF\Core\UuidTamper::recordUuidSignal($ip, 'malformed', null, [
                    'enabled' => (bool) $runtimeConfig->get('uuid_tamper.score_enabled', true),
                    'window_seconds' => (int) $runtimeConfig->get('uuid_tamper.window_seconds', 60),
                    'block_threshold' => (int) $runtimeConfig->get('uuid_tamper.block_threshold', 5),
                    'malformed_weight' => (int) $runtimeConfig->get('uuid_tamper.malformed_weight', 5),
                    'not_found_weight' => (int) $runtimeConfig->get('uuid_tamper.not_found_weight', 1),
                    'success_decay' => (int) $runtimeConfig->get('uuid_tamper.success_decay', 2),
                ]);
                if ($uuidDecision['blocked']) {
                    self::deny($ip, 'UUID tampering score=' . $uuidDecision['score'], 403, true, $runtimeConfig);
                }
            }
        }

        $authenticatedSession = session_status() === PHP_SESSION_ACTIVE
            && \AIWAF\Core\FormTiming::isAuthenticatedSession((array) ($_SESSION ?? []), session_id());
        $skipHoneypotAuthenticated = (bool) $runtimeConfig->get('honeypot.skip_authenticated', true);
        if (!$ipExempt && (!$skipHoneypotAuthenticated || (!$authenticated && !$authenticatedSession)) && $honeypotEnabled
            && $shouldRun('honeypot')) {
            $timingAction = null;
            if ($clientKnown) try {
                $honeypotCache = self::resolveHoneypotCache($runtimeConfig);
                $timing = new \AIWAF\Core\FormTiming(
                    (string) $runtimeConfig->get('honeypot.state_dir', \AIWAF\Core\Paths::resource('honeypot_timing')),
                    null,
                    $honeypotCache
                );
                // Only HTML form posts are timed: a JSON or other API call isn't a form someone fills in.
                $postType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''), 2)[0]));
                $formPost = in_array($postType, ['application/x-www-form-urlencoded', 'multipart/form-data'], true);
                if ($method !== 'POST' || $formPost) {
                    $referer = (string) ($_SERVER['HTTP_REFERER'] ?? '');
                    $formPage = $referer !== '' ? parse_url($referer, PHP_URL_PATH) : null;
                    $timingAction = $timing->evaluate($ip, $method, $path,
                        (float) $runtimeConfig->get('honeypot.min_form_time', 1.0),
                        (float) $runtimeConfig->get('honeypot.max_page_time', 240.0),
                        is_string($formPage) ? $formPage : null);
                }
            } catch (\Throwable $e) {
                self::unavailable('Form timing check failed: ' . $e->getMessage());
            }
            if ($timingAction === 'page_expired') {
                self::deny($ip, 'Page expired', 409, false, $runtimeConfig);
            }
            if ($timingAction === 'block') {
                self::deny($ip, 'Form submitted too quickly', 403, true, $runtimeConfig);
            }
            if (isset($_POST) && HoneypotChecker::hasTriggered($_POST, (string) $runtimeConfig->get('honeypot.field_name', HoneypotChecker::FIELD_NAME))) {
                self::deny($ip, 'Honeypot triggered', 403, true, $runtimeConfig);
            }
        }
    }

    /**
     * Record response metadata after downstream application completes:
     * updates rolling per-IP history, applies post-response UuidTamper 404/<400 signals,
     * and writes HTTP access log entries when logging_middleware is enabled.
     */
    public static function recordResponseOnce(int $statusCode): void
    {
        if (!(self::$requestContext['response_recorded'] ?? true)) {
            self::recordResponse($statusCode);
        }
    }

    public static function recordResponse(
        int $statusCode,
        ?float $responseTime = null,
        ?string $ip = null,
        ?string $path = null,
        ?string $uuidVal = null,
        int $bytes = 0
    ): void {
        $ctx = self::$requestContext;
        $runtimeConfig = $ctx['runtime_config'] ?? Config::toRuntimeConfig();
        \AIWAF\Core\StorageBackend::setActiveConfig($runtimeConfig);

        $now = microtime(true);
        $reqIp = $ip ?? (string) ($ctx['ip'] ?? Utils::getClientIp());
        $reqPath = $path ?? (string) ($ctx['path'] ?? Utils::getRequestPath());
        $reqMethod = (string) ($ctx['method'] ?? strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')));
        $elapsed = $responseTime !== null
            ? max(0.0, $responseTime)
            : max(0.0, $now - (float) ($ctx['start_time'] ?? $now));
        $exempt = (bool) ($ctx['exempt'] ?? false);

        self::$requestContext['response_recorded'] = true;

        $recentWindow = (float) $runtimeConfig->get('ai_anomaly.recent_window_seconds', \AIWAF\Core\RequestHistory::DEFAULT_WINDOW_SECONDS);
        \AIWAF\Core\RequestHistory::record($reqIp, $reqPath, $statusCode, $elapsed, $now, $recentWindow, $runtimeConfig);

        $uuidEnabled = (bool) $runtimeConfig->get('uuid_tamper.enabled', true);
        if (!$exempt && $uuidEnabled && ($ctx['client_known'] ?? true) && !self::isIpExempt($reqIp, $runtimeConfig) && self::shouldApplyMiddlewareForPath($reqPath, 'uuid_tamper', $runtimeConfig)) {
            $candidate = $uuidVal ?? ($ctx['uuid'] ?? self::extractUuidCandidate($reqPath, $_GET));
            if (is_string($candidate) && $candidate !== '' && \AIWAF\Core\UuidTamper::isValidUuid($candidate)) {
                $uuidConfig = [
                    'enabled' => (bool) $runtimeConfig->get('uuid_tamper.score_enabled', true),
                    'window_seconds' => (int) $runtimeConfig->get('uuid_tamper.window_seconds', 60),
                    'block_threshold' => (int) $runtimeConfig->get('uuid_tamper.block_threshold', 5),
                    'malformed_weight' => (int) $runtimeConfig->get('uuid_tamper.malformed_weight', 5),
                    'not_found_weight' => (int) $runtimeConfig->get('uuid_tamper.not_found_weight', 1),
                    'success_decay' => (int) $runtimeConfig->get('uuid_tamper.success_decay', 2),
                ];
                if ($statusCode === 404) {
                    $decision = \AIWAF\Core\UuidTamper::recordUuidSignal($reqIp, 'not_found', $now, $uuidConfig);
                    if (!empty($decision['blocked']) && !self::$monitorMode
                        && (bool) $runtimeConfig->get('blacklist.ip_blocking_enabled', true)) {
                        \AIWAF\Core\StorageBackend::resolve($runtimeConfig)->blockIp(
                            $reqIp,
                            'UUID tampering (404) score=' . $decision['score'],
                            null,
                            ['path' => $reqPath, 'method' => $reqMethod, 'status' => $statusCode],
                            (bool) $runtimeConfig->get('blacklist.reputation_enabled', true),
                            (int) $runtimeConfig->get('blacklist.permanent_block_threshold', 5)
                        );
                    }
                } elseif ($statusCode < 400) {
                    \AIWAF\Core\UuidTamper::recordUuidSignal($reqIp, 'success', $now, $uuidConfig);
                }
            }
        }

        // Learn inputs only from clean requests: anything a rule flagged (and monitor let through) could
        // teach the manifest attacker-chosen field names.
        // The settings come from the runtime config, which in Laravel includes config('aiwaf'), so a
        // cached config records where `aiwaf:init` reads.
        $recordTo = \AIWAF\Core\InputRecorder::fromConfig($runtimeConfig);
        if ($statusCode < 400 && empty($ctx['flagged']) && $recordTo !== null) {
            \AIWAF\Core\InputRecorder::recordFromGlobals($reqPath, $reqMethod, $recordTo);
        }

        if (self::shouldApplyMiddlewareForPath($reqPath, 'logging_middleware', $runtimeConfig)) {
            \AIWAF\Core\AccessLogger::record($runtimeConfig, [
                'ip' => $reqIp,
                'method' => $reqMethod,
                'path' => $reqPath,
                'status' => $statusCode,
                'response_time' => $elapsed,
                'bytes' => $bytes,
                'timestamp' => $now,
                'user_agent' => (string) ($ctx['user_agent'] ?? ($_SERVER['HTTP_USER_AGENT'] ?? '-')),
                'referer' => (string) ($ctx['referer'] ?? ($_SERVER['HTTP_REFERER'] ?? '-')),
            ]);
        }
    }

    private static function extractUuidCandidate(string $path, array $query): ?string
    {
        if (isset($query['uuid']) && is_string($query['uuid']) && $query['uuid'] !== '') {
            return $query['uuid'];
        }
        foreach (explode('/', trim($path, '/')) as $seg) {
            if ($seg !== '' && (\AIWAF\Core\UuidTamper::isValidUuid($seg) || \AIWAF\Core\RegexGuard::match('/^[0-9a-f-]{32,36}$/i', $seg) === 1)) {
                return $seg;
            }
        }
        return null;
    }

    private static function resolveHoneypotCache(RuntimeConfig $runtimeConfig): ?\AIWAF\Core\HoneypotCache
    {
        $backend = strtolower((string) $runtimeConfig->get('honeypot.backend', 'file'));
        if ($backend === 'redis' && class_exists(\Redis::class)) {
            return \AIWAF\Core\HoneypotCache::fromRedis(\AIWAF\Core\RedisConnection::connect($runtimeConfig));
        }
        if ($backend === 'apcu' && function_exists('apcu_enabled') && apcu_enabled()) {
            return \AIWAF\Core\HoneypotCache::fromApcu();
        }
        return null;
    }

    /**
     * A protection could not run. Balanced and strict fail closed with a 503; the monitor profile,
     * which must never affect traffic, logs it and lets the request through.
     */
    /** @var array{file:string, mtime:int|false, paths:array<int, string>}|null */
    private static ?array $storedPathExemptions = null;

    /**
     * Path exemptions saved by `bin/aiwaf exempt-path`, the route shell or a policy import
     * (path_exemptions.csv in storage.data_dir). Re-read only when the file changes.
     *
     * @return array<int, string>
     */
    private static function storedPathExemptions(RuntimeConfig $runtimeConfig): array
    {
        $dataDir = (string) $runtimeConfig->get('storage.data_dir', \AIWAF\Core\StorageSchema::DEFAULT_DATA_DIR);
        $file = rtrim($dataDir, '/\\') . DIRECTORY_SEPARATOR . \AIWAF\Core\StorageSchema::PATH_EXEMPTIONS_CSV;
        clearstatcache(true, $file);
        $mtime = @filemtime($file);
        if ($mtime === false) {
            return [];
        }
        $cached = self::$storedPathExemptions;
        if ($cached === null || $cached['file'] !== $file || $cached['mtime'] !== $mtime) {
            try {
                $paths = array_keys(\AIWAF\Core\StorageCsvImpl::readPathExemptions($dataDir));
            } catch (\Throwable $e) {
                Utils::log('Could not read stored path exemptions: ' . $e->getMessage());
                $paths = [];
            }
            self::$storedPathExemptions = ['file' => $file, 'mtime' => $mtime, 'paths' => array_map('strval', $paths)];
        }
        return self::$storedPathExemptions['paths'];
    }

    private static function unavailable(string $message): void
    {
        Utils::log($message);
        self::notifyRefusal(['ip' => Utils::getClientIp(), 'status' => 503, 'reason' => $message, 'rule' => 'unavailable']);
        if (self::$monitorMode) {
            Utils::log('AIWAF monitor: would return 503; letting the request through');
            return;
        }
        \AIWAF\Core\BlockResponses::sendUnavailableResponse();
    }

    /**
     * Logs what the route checks noted about an out-of-date manifest, each line once per request
     * (the risk checks and the schema review both look the route up).
     *
     * @param array<string, true> $logged
     */
    private static function logStaleManifest(\AIWAF\Core\RouteRisks $routeRisks, array &$logged): void
    {
        $lines = [];
        if ($routeRisks->staleTemplate !== null) {
            $lines[] = 'Route manifest out of date: matched ' . $routeRisks->staleTemplate[0] . ' used '
                . $routeRisks->staleTemplate[1] . '; run aiwaf init again';
        }
        if ($routeRisks->staleAction !== null) {
            $lines[] = 'Route manifest out of date: ' . $routeRisks->staleAction[0] . ' is served by '
                . $routeRisks->staleAction[2] . ', the manifest has ' . $routeRisks->staleAction[1]
                . '; its schema and risk rules are not applied; run aiwaf init again';
        }
        foreach ($lines as $line) {
            if (!isset($logged[$line])) {
                $logged[$line] = true;
                Utils::log($line);
            }
        }
    }

    /**
     * The request's headers (redacted and limited as the blacklist settings say), query string and
     * host, saved with a block when AIWAF_BLOCKLIST_STORE_EXTENDED_INFO is on, as the Python package does.
     *
     * @return array{headers: array<string, string>, query_string?: string, host?: string}
     */
    public static function extendedRequestInfo(RuntimeConfig $runtimeConfig): array
    {
        $maxHeaders = max(0, (int) $runtimeConfig->get('blacklist.max_headers', 50));
        $maxLength = max(0, (int) $runtimeConfig->get('blacklist.max_header_value_length', 512));
        $maxBytes = max(0, (int) $runtimeConfig->get('blacklist.extended_info_max_bytes', 0));
        $captureList = array_values(array_filter(array_map(
            static fn($h): string => strtolower(trim((string) $h)),
            (array) $runtimeConfig->get('blacklist.capture_headers', [])
        ), static fn(string $h): bool => $h !== ''));
        $captureFilter = $captureList !== [] ? array_flip($captureList) : null;
        // Credentials are always redacted; AIWAF_BLOCKLIST_REDACT_HEADERS adds to them.
        $redact = array_flip(array_map(static fn($h): string => strtolower(trim((string) $h)), array_merge(
            self::ALWAYS_REDACTED_HEADERS,
            (array) $runtimeConfig->get('blacklist.redact_headers', ['Authorization', 'Cookie', 'Set-Cookie'])
        )));
        $limit = static function (string $value) use ($maxLength): string {
            return ($maxLength > 0 && strlen($value) > $maxLength) ? substr($value, 0, $maxLength) . '...(truncated)' : $value;
        };
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (count($headers) >= $maxHeaders) {
                break;
            }
            $key = (string) $key;
            if (strpos($key, 'HTTP_') === 0) {
                $raw = substr($key, 5);
            } elseif ($key === 'CONTENT_TYPE' || $key === 'CONTENT_LENGTH') {
                $raw = $key;
            } else {
                continue;
            }
            $name = implode('-', array_map(static fn(string $part): string => ucfirst(strtolower($part)), explode('_', $raw)));
            $lower = strtolower($name);
            if ($captureFilter !== null && !isset($captureFilter[$lower])) {
                continue;
            }
            $headers[$name] = (isset($redact[$lower]) || preg_match(self::CREDENTIAL_NAME, $lower) === 1)
                ? '[redacted]' : $limit(is_scalar($value) ? (string) $value : '');
        }
        $info = ['headers' => $headers];
        $query = (string) ($_SERVER['QUERY_STRING'] ?? '');
        if ($query !== '') {
            $info['query_string'] = $limit(self::redactQuery($query));
        }
        $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
        if ($host !== '') {
            $info['host'] = $limit($host);
        }
        if ($maxBytes > 0) {
            while ($info['headers'] !== [] && strlen((string) json_encode($info)) > $maxBytes) {
                array_pop($info['headers']);
            }
        }
        return $info;
    }

    /** Headers redacted in saved request details whatever AIWAF_BLOCKLIST_REDACT_HEADERS says. */
    private const ALWAYS_REDACTED_HEADERS = ['Authorization', 'Proxy-Authorization', 'Cookie', 'Set-Cookie',
        'X-Api-Key', 'X-Auth-Token', 'X-Csrf-Token', 'X-Xsrf-Token'];

    /** Header and query names that look like credentials; their values are saved as [redacted]. */
    private const CREDENTIAL_NAME = '/token|key|secret|passw|auth|session|signature|credential|jwt|cookie/';

    /** Query values whose names look like credentials, as [redacted]; the rest of the query is kept. */
    private static function redactQuery(string $query): string
    {
        return (string) preg_replace_callback('/(^|&)([^=&]*)=([^&]*)/', static function (array $m): string {
            $name = strtolower(urldecode($m[2]));
            return (preg_match(self::CREDENTIAL_NAME, $name) === 1 || preg_match('/sig$|code$/', $name) === 1)
                ? $m[1] . $m[2] . '=[redacted]' : $m[0];
        }, $query);
    }

    /** The score threshold for models without a learned cutoff (trained before 1.3.0). */
    private const LEGACY_ANOMALY_THRESHOLD = 0.65;

    /**
     * By the model's learned cutoff, unless a fixed score threshold is set; a legacy model, which has
     * no learned cutoff, uses LEGACY_ANOMALY_THRESHOLD.
     */
    public static function isAnomalous(IsolationForest $model, array $featureVector, ?float $threshold): bool
    {
        $learned = $threshold === null ? $model->predictLearned([$featureVector]) : null;
        if ($learned !== null) {
            return $learned[0] === -1;
        }
        return $model->scoreSamples([$featureVector])[0] > ($threshold ?? self::LEGACY_ANOMALY_THRESHOLD);
    }

    /** A fixed score threshold when one is set (AIWAF_AI_ANOMALY_THRESHOLD), else null for the learned cutoff. */
    private static function anomalyThreshold(RuntimeConfig $runtimeConfig): ?float
    {
        $value = $runtimeConfig->get('ai_anomaly_threshold', Config::$aiAnomalyThreshold);
        return is_numeric($value) ? (float) $value : null;
    }

    /**
     * Training options from the AIWAF_AI_* settings, with the Python package's defaults: 100 trees,
     * samples of up to 256 rows, 5% contamination, every feature, no bootstrap, seed 42. A value that
     * isn't valid is logged and its default used.
     *
     * @return array<string, mixed>
     */
    public static function forestTrainingOptions(RuntimeConfig $runtimeConfig): array
    {
        $options = ['nEstimators' => 100, 'maxSamples' => 'auto', 'contamination' => 0.05,
            'maxFeatures' => 1.0, 'bootstrap' => false, 'randomState' => 42];
        $read = static function (string $key, string $setting, string $option, callable $valid) use ($runtimeConfig, &$options): void {
            $raw = $runtimeConfig->get('ai_training.' . $key);
            if ($raw === null || $raw === '') {
                return;
            }
            $value = $valid(is_string($raw) ? strtolower(trim($raw)) : $raw);
            if ($value === null) {
                Utils::log("Ignoring $setting=" . (is_scalar($raw) ? (string) $raw : gettype($raw)) . '; using the default');
                return;
            }
            $options[$option] = $value;
        };
        // A count (whole number) or a fraction of the rows (0 < x <= 1), as scikit-learn takes them.
        $countOrFraction = static function ($v) {
            if ($v === 'auto') return 'auto';
            if (!is_numeric($v)) return null;
            $f = (float) $v;
            if (preg_match('/^\d+$/', (string) $v) === 1 && (int) $v >= 1) return (int) $v;
            return ($f > 0.0 && $f <= 1.0) ? $f : null;
        };
        $read('n_estimators', 'AIWAF_AI_N_ESTIMATORS', 'nEstimators', static fn($v) => (is_numeric($v) && (int) $v >= 1 && (int) $v <= 1000 && (float) $v == (int) $v) ? (int) $v : null);
        $read('max_samples', 'AIWAF_AI_MAX_SAMPLES', 'maxSamples', $countOrFraction);
        $read('contamination', 'AIWAF_AI_CONTAMINATION', 'contamination', static fn($v) => $v === 'auto' ? 'auto'
            : ((is_numeric($v) && (float) $v > 0.0 && (float) $v <= 0.5) ? (float) $v : null));
        $read('max_features', 'AIWAF_AI_MAX_FEATURES', 'maxFeatures', static fn($v) => $v === 'auto' ? null : $countOrFraction($v));
        $read('bootstrap', 'AIWAF_AI_BOOTSTRAP', 'bootstrap', static fn($v) => is_bool($v) ? $v : filter_var($v, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE));
        $read('random_state', 'AIWAF_AI_RANDOM_STATE', 'randomState', static fn($v) => (is_numeric($v) && (float) $v == (int) $v && (int) $v >= 0) ? (int) $v : null);
        return $options;
    }

    /**
     * Words the app's own routes use, as Python's middleware takes them from the URL patterns: each
     * path split as KeywordPolicy splits request paths, keeping words of three or more characters
     * with a letter. Placeholders such as {id} or <int:pk> leave only short or generic parts.
     *
     * @param array<string, mixed> $manifestRoutes
     * @param array<int, mixed> $knownPaths
     * @return array<int, string>
     */
    private static function routeKeywords(array $manifestRoutes, array $knownPaths): array
    {
        static $memo = [];
        $paths = array_merge(array_map('strval', array_keys($manifestRoutes)), array_map('strval', $knownPaths));
        $key = md5(implode("\n", $paths));
        if (isset($memo[$key])) {
            return $memo[$key];
        }
        $words = [];
        foreach ($paths as $path) {
            // Drop placeholders first so their names ({token}, <slug:name>) don't become words.
            $stripped = preg_replace('/\{[^}]*\}|<[^>]*>/', ' ', strtolower($path)) ?? '';
            foreach (preg_split('/\W+/', $stripped, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $word) {
                if (strlen($word) > 2 && preg_match('/[a-z]/', $word) === 1) {
                    $words[$word] = true;
                }
            }
        }
        if (count($memo) > 8) {
            $memo = [];
        }
        return $memo[$key] = array_keys($words);
    }

    /**
     * @param string|null $rule The telemetry rule name (TelemetryHook::RUNTIME_RULES); when null it
     *                          is worked out from $reason.
     */
    private static function deny(string $ip, string $reason, int $status = 403, bool $blocklist = true, ?RuntimeConfig $runtimeConfig = null, ?string $rule = null): void
    {
        self::$requestContext['flagged'] = true;
        $event = ['ip' => $ip, 'status' => $status, 'reason' => $reason, 'rule' => $rule ?? $reason];
        if (self::$monitorMode) {
            Utils::log("AIWAF monitor: would block $ip with $status ($reason)");
            \AIWAF\Core\Telemetry::countRuntimeRule($rule ?? $reason, 'php', 'monitor');
            self::notifyRefusal($event);
            return;
        }
        \AIWAF\Core\Telemetry::countRuntimeRule($rule ?? $reason);
        // AIWAF_ENABLE_IP_BLOCKING=false still refuses the request but adds nothing to the blocklist,
        // as in the Python package.
        if ($blocklist && (self::$requestContext['client_known'] ?? true)
            && ($runtimeConfig === null || (bool) $runtimeConfig->get('blacklist.ip_blocking_enabled', true))) {
            $useReputation = $runtimeConfig ? (bool) $runtimeConfig->get('blacklist.reputation_enabled', true) : true;
            $permanentThreshold = $runtimeConfig ? (int) $runtimeConfig->get('blacklist.permanent_block_threshold', 5) : 5;
            $extendedInfo = [
                'path' => Utils::getRequestPath(),
                'method' => strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')),
                'user_agent' => substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 256),
            ];
            if ($runtimeConfig !== null && (bool) $runtimeConfig->get('blacklist.store_extended_info', false)) {
                $extendedInfo += self::extendedRequestInfo($runtimeConfig);
            }
            IPBlocker::blockIp($ip, $reason, null, $extendedInfo, $useReputation, $permanentThreshold);
            $event['blocklisted'] = true;
        }
        self::notifyRefusal($event);
        if ($status === 429) \AIWAF\Core\BlockResponses::sendThrottleResponse();
        if ($status === 409) \AIWAF\Core\BlockResponses::sendPageExpiredResponse();
        \AIWAF\Core\BlockResponses::sendBlockedResponse($reason, $status);
    }

    private static function configureRateLimiter(RuntimeConfig $runtimeConfig): void
    {
        self::$rateLimiterUnavailable = false;
        if (self::$rateLimiterConfigured || RateLimiter::hasDriver()) {
            self::$rateLimiterConfigured = true;
            return;
        }

        $backend = strtolower((string) $runtimeConfig->get('rate_limiting.backend', 'memory'));
        if ($backend === '') {
            $backend = 'memory';
        }

        try {
            if ($backend === 'db') {
                $dbPath = (string) $runtimeConfig->get('rate_limiting.db_path', \AIWAF\Core\Paths::resource('rate_limit.sqlite'));
                if ($dbPath === '') {
                    $dbPath = \AIWAF\Core\Paths::resource('rate_limit.sqlite');
                }
                $dir = dirname($dbPath);
                if (!is_dir($dir)) {
                    mkdir($dir, 0777, true);
                }
                $pdo = new \PDO('sqlite:' . $dbPath);
                $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
                $pdo->exec('PRAGMA busy_timeout = 5000');
                RateLimiter::init(new \AIWAF\RateLimit\SqliteSlidingDriver($pdo));
                self::$rateLimiterConfigured = true;
                return;
            }

            if ($backend === 'redis') {
                {
                    $redis = \AIWAF\Core\RedisConnection::connect($runtimeConfig);
                    RateLimiter::init(new \AIWAF\RateLimit\RedisSlidingDriver($redis));
                    self::$rateLimiterConfigured = true;
                    return;
                }
            }

            if ($backend === 'apcu') {
                if (!function_exists('apcu_enabled') || !apcu_enabled()) {
                    throw new \RuntimeException('APCu is unavailable.');
                } else {
                    RateLimiter::init(new \AIWAF\RateLimit\ApcuSlidingDriver());
                    self::$rateLimiterConfigured = true;
                    return;
                }
            }
        } catch (\Throwable $e) {
            self::rateLimitUnavailable($runtimeConfig, 'Rate limiting backend init failed (' . $backend . '): ' . $e->getMessage());
            if ((string) $runtimeConfig->get('rate_limiting.failure_mode', 'closed') === 'open') {
                self::$rateLimiterUnavailable = true;
                return;
            }
            $backend = 'memory'; // Monitor profile only: unavailable() has already exited otherwise.
        }

        if ($backend !== 'memory') {
            self::unavailable('Unknown rate limiting backend: ' . $backend);
        }
        // `aiwaf diagnose` warns about the memory backend (Telemetry::warnings): its counts are per process.
        RateLimiter::initAdapter(new InMemoryAdapter());
        self::$rateLimiterConfigured = true;
    }

    private static function rateLimitUnavailable(RuntimeConfig $runtimeConfig, string $reason): void
    {
        if ((string) $runtimeConfig->get('rate_limiting.failure_mode', 'closed') === 'open') {
            Utils::log($reason . ' (fail open)');
            return;
        }
        self::unavailable($reason);
    }

    private static function extractRequestFeatures(bool $pathKnown = false, ?string $ip = null, array $history = []): array
    {
        $path = Utils::getRequestPath();
        $status = isset($_SERVER['REDIRECT_STATUS']) ? (int) $_SERVER['REDIRECT_STATUS'] : 200;

        return \AIWAF\Core\Anomaly::buildFeatureVector(
            $path,
            $status,
            0.0,
            microtime(true),
            $history,
            ['.env', '.git', '.bak', 'conflg', 'shell', 'filemanager'],
            $pathKnown,
            false
        );
    }

    private static function hasMinimumAiLogLines(int $required): bool
    {
        $featureLogPath = \AIWAF\Core\Env::path('AIWAF_FEATURE_LOG');
        if (!is_string($featureLogPath) || trim($featureLogPath) === '') {
            $featureLogPath = \AIWAF\Core\Paths::resource('request_features.csv');
        }

        clearstatcache(true, $featureLogPath);
        $stat = @stat($featureLogPath);
        if ($stat === false || !is_file($featureLogPath)) {
            return false;
        }

        // The log only grows until it is rotated (a new file) or truncated (smaller). Once it has had
        // enough lines, remember the inode and the byte offset where the count was reached, so later
        // requests skip the count while the same file is at least that long.
        $proof = self::logLineProofFile($featureLogPath, $required);
        if ($proof !== null) {
            $saved = @file_get_contents($proof);
            if (is_string($saved) && preg_match('/^(\d+):(\d+)$/', $saved, $m) === 1
                && (int) $m[1] === (int) $stat['ino'] && (int) $stat['size'] >= (int) $m[2]) {
                return true;
            }
        }

        $handle = @fopen($featureLogPath, 'rb');
        if ($handle === false) {
            return false;
        }

        $count = 0;
        while (!feof($handle) && $count < $required) {
            $line = fgets($handle);
            if ($line === false) {
                continue;
            }
            if (trim($line) === '') {
                continue;
            }
            $count++;
        }
        $offset = ftell($handle);
        fclose($handle);

        if ($count >= $required && $proof !== null && $offset !== false) {
            $tmp = $proof . '.' . getmypid();
            if (@file_put_contents($tmp, $stat['ino'] . ':' . $offset) !== false) {
                @rename($tmp, $proof);
            }
        }

        return $count >= $required;
    }

    /**
     * Where hasMinimumAiLogLines() remembers a passed count: in a folder only this user can change, so
     * nobody else can switch the AI check on early. Null when that folder isn't safe.
     */
    private static function logLineProofFile(string $featureLogPath, int $required): ?string
    {
        $dir = \AIWAF\Core\PrivateDir::path('state');
        if (!\AIWAF\Core\PrivateDir::ensure($dir)) {
            return null;
        }
        return $dir . '/loglines-' . substr(hash('sha256', $featureLogPath . '|' . $required), 0, 16);
    }

    /**
     * Runtime post-prediction guard: require at least one strong suspicious signal
     * before blocking purely on AI anomaly score.
     *
     * @param array<int, float|int> $featureVector
     */
    private static function shouldBlockAfterAnomalyPrediction(array $featureVector): bool
    {
        $keywordHits = (float) ($featureVector[1] ?? 0.0);
        $statusIdx = (float) ($featureVector[3] ?? -1.0);
        $burstCount = (float) ($featureVector[4] ?? 0.0);
        $total404 = (float) ($featureVector[5] ?? 0.0);

        if ($keywordHits == 0.0 && $total404 == 0.0 && $statusIdx !== 2.0) {
            return false;
        }

        if ($statusIdx === 2.0 || $total404 >= 5.0 || $burstCount >= 25.0) {
            return true;
        }

        return $keywordHits >= self::RUNTIME_MIN_KW_HITS_FOR_AI_BLOCK;
    }

    /** Named in AIWAF_DISABLE_MIDDLEWARES (disabled_middlewares). */
    private static function isDisabledMiddleware(string $middlewareName, RuntimeConfig $runtimeConfig): bool
    {
        $disabled = array_map(static fn($name): string => strtolower(trim((string) $name)),
            (array) $runtimeConfig->get('disabled_middlewares', []));
        return in_array(strtolower(trim($middlewareName)), $disabled, true);
    }

    private static function shouldApplyMiddlewareForPath(string $path, string $middlewareName, RuntimeConfig $runtimeConfig): bool
    {
        if (self::isDisabledMiddleware($middlewareName, $runtimeConfig)) {
            return false;
        }
        $enabled = (array) $runtimeConfig->get('middlewares', []);
        if ($enabled !== []) {
            $normalized = array_map(static function ($name): string {
                return strtolower(trim((string) $name));
            }, $enabled);
            if (!in_array(strtolower($middlewareName), $normalized, true)) {
                return false;
            }
        }
        if (self::$middlewareDecisionResolver !== null) {
            try {
                $decision = call_user_func(self::$middlewareDecisionResolver, $middlewareName, $path, $_SERVER);
                if (is_bool($decision)) {
                    return $decision;
                }
            } catch (\Throwable $e) {
                // Fall through to path-rules behavior if resolver fails.
            }
        }

        $rules = (array) $runtimeConfig->get('path_rules', []);
        $target = strtolower(trim($middlewareName));
        $template = self::$requestContext['route_template'] ?? null;
        $rule = \AIWAF\Core\PathRulePolicy::bestRule($path, $rules, is_string($template) ? $template : null);
        if ($rule !== null) {
            $disable = $rule['DISABLE'] ?? $rule['disable'] ?? [];
            if (!is_array($disable)) {
                return true;
            }

            $normalized = array_map(static function ($name): string {
                return strtolower(trim((string) $name));
            }, $disable);

            if (in_array($target, $normalized, true)) {
                return false;
            }

            return true;
        }

        return true;
    }

    private static function isIpExempt(string $ip, RuntimeConfig $runtimeConfig): bool
    {
        if (!RuntimeUtils::isValidIp($ip)) {
            return false;
        }

        $exemptIps = (array) $runtimeConfig->get('rate_limiting.exempt_ips', []);
        foreach ($exemptIps as $pattern) {
            if (self::matchesIpPattern($ip, (string) $pattern)) {
                return true;
            }
        }

        if ((bool) $runtimeConfig->get('exemptions.private_ips_exempted', true) && RuntimeUtils::isPrivateIp($ip)) {
            return true;
        }

        if ((bool) $runtimeConfig->get('exemptions.localhost_exempted', true) && ($ip === '127.0.0.1' || $ip === '::1')) {
            return true;
        }

        $autoPatterns = (array) $runtimeConfig->get('exemptions.auto_exempt_patterns', []);
        foreach ($autoPatterns as $pattern) {
            if (self::matchesIpPattern($ip, (string) $pattern)) {
                return true;
            }
        }

        foreach (\AIWAF\Core\StorageBackend::resolve($runtimeConfig)->readAllowlist() as $allowPattern) {
            if (self::matchesIpPattern($ip, (string) $allowPattern)) {
                return true;
            }
        }

        return false;
    }

    private static function matchesIpPattern(string $ip, string $pattern): bool
    {
        $pattern = trim($pattern);
        if ($pattern === '') {
            return false;
        }

        if ($pattern === $ip) {
            return true;
        }

        if (strpos($pattern, '*') !== false) {
            return fnmatch($pattern, $ip);
        }

        if (strpos($pattern, '/') !== false) {
            return self::ipInCidr($ip, $pattern);
        }

        return false;
    }

    private static function ipInCidr(string $ip, string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        if (count($parts) !== 2) {
            return false;
        }

        [$subnet, $maskRaw] = $parts;
        if (!is_numeric($maskRaw)) {
            return false;
        }
        $mask = (int) $maskRaw;

        $ipBin = @inet_pton($ip);
        $subnetBin = @inet_pton($subnet);
        if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }

        $byteCount = intdiv($mask, 8);
        $bitRemainder = $mask % 8;

        if ($byteCount > 0 && substr($ipBin, 0, $byteCount) !== substr($subnetBin, 0, $byteCount)) {
            return false;
        }

        if ($bitRemainder === 0) {
            return true;
        }

        $maskByte = (0xFF << (8 - $bitRemainder)) & 0xFF;
        $ipByte = ord($ipBin[$byteCount]) & $maskByte;
        $subnetByte = ord($subnetBin[$byteCount]) & $maskByte;

        return $ipByte === $subnetByte;
    }

    /**
     * Train dynamic keyword store and anomaly model from rotated access logs.
     */
    public function detectAndTrain(bool $disableAi = false, bool $forceAi = false): void
    {
        $logPath = \AIWAF\Core\Env::path('AIWAF_ACCESS_LOG');
        if (!is_string($logPath) || trim($logPath) === '') {
            $this->runTraining($disableAi, $forceAi, null);
            return;
        }
        $directory = \AIWAF\Core\Env::path('AIWAF_TRAINING_STATE_DIR');
        if (!is_string($directory) || trim($directory) === '') {
            $directory = \AIWAF\Core\Paths::resourceDir();
        }
        $evidence = new \AIWAF\Core\TrainingEvidence($directory);
        try {
            $this->runTraining($disableAi, $forceAi, $evidence);
        } finally {
            $evidence->close();
        }
    }

    private function runTraining(bool $disableAi, bool $forceAi, ?\AIWAF\Core\TrainingEvidence $evidence): void
    {
        $telemetry = [
            'lines_total' => 0,
            'parsed_rows' => 0,
            'parse_failures' => 0,
            'feature_rows' => 0,
            'known_paths_count' => 0,
            'keyword_candidates' => 0,
            'keywords_learned' => 0,
            'keyword_exempt_skips' => 0,
            'keyword_known_path_skips' => 0,
            'keyword_status_skips' => 0,
            'anomalous_ips' => 0,
            'blocked_ips' => 0,
            'anomalous_country_top' => [],
            'blocked_country_top' => [],
        ];

        $logPath = \AIWAF\Core\Env::path('AIWAF_ACCESS_LOG');
        if (!is_string($logPath) || trim($logPath) === '') {
            Utils::log('Training skipped: AIWAF_ACCESS_LOG is not configured.');
            self::recordTrainingTelemetry($telemetry, 'skipped-no-log-path');
            return;
        }

        $lines = Logs::readRotatedLogs($logPath);
        $telemetry['lines_total'] = count($lines);
        if ($lines === []) {
            Utils::log('Training skipped: no access logs found.');
            self::recordTrainingTelemetry($telemetry, 'skipped-no-lines');
            return;
        }

        $parsed = [];
        $ip404 = [];
        $ipTimes = [];

        foreach ($lines as $line) {
            $record = Logs::parseLogLine($line);
            if ($record === null) {
                $telemetry['parse_failures'] = (int) $telemetry['parse_failures'] + 1;
                continue;
            }

            $parsed[] = $record;
            $ip = (string) ($record['ip'] ?? '');
            if (!isset($ipTimes[$ip])) {
                $ipTimes[$ip] = [];
            }

            $timestamp = $record['timestamp'] ?? new \DateTime();
            if ($timestamp instanceof \DateTimeInterface) {
                $ipTimes[$ip][] = (float) $timestamp->format('U.u');
            } else {
                $ipTimes[$ip][] = (float) $timestamp;
            }

            if ((string) ($record['status'] ?? '') === '404') {
                $ip404[$ip] = (int) ($ip404[$ip] ?? 0) + 1;
            }
        }

        if ($parsed === []) {
            Utils::log('Training skipped: no parseable log rows.');
            self::recordTrainingTelemetry($telemetry, 'skipped-no-parseable-rows');
            return;
        }

        $telemetry['parsed_rows'] = count($parsed);

        $minTrainLogsRaw = \AIWAF\Core\Env::get('AIWAF_MIN_TRAIN_LOGS');
        $minTrainLogs = $minTrainLogsRaw === false ? 50 : max(1, (int) $minTrainLogsRaw);
        if (count($parsed) < $minTrainLogs) {
            Utils::log('Training skipped: insufficient parsed logs.');
            self::recordTrainingTelemetry($telemetry, 'skipped-below-min-train-logs');
            return;
        }

        // Preserve decisions made before receipt storage was introduced. The old mark recorded
        // the last timestamp and how many rows at that timestamp were judged. Seed only once;
        // subsequent runs use receipts even when logs are rotated or reordered.
        if (!$evidence->hasStateFile()) {
            $markFile = \AIWAF\Core\Paths::resource('training_mark_' . substr(hash('sha256', $logPath), 0, 16) . '.txt');
            $savedMark = @file_get_contents($markFile);
            if (is_string($savedMark) && preg_match('/^(\d+(?:\.\d+)?)(?:\s+(\d+))?\s*$/', $savedMark, $mark) === 1) {
                $until = (float) $mark[1];
                $atMark = (int) ($mark[2] ?? 0);
                $seenAtMark = 0;
                $judged = [];
                foreach ($parsed as $record) {
                    $timestamp = $record['timestamp'] ?? null;
                    $epoch = $timestamp instanceof \DateTimeInterface ? (float) $timestamp->format('U.u') : (is_numeric($timestamp) ? (float) $timestamp : 0.0);
                    if ($epoch < $until || ($epoch === $until && ++$seenAtMark <= $atMark)) {
                        $judged[] = $record;
                    }
                }
                $evidence->seedPreviouslyJudged($judged);
            }
        }

        $runtimeConfig = Config::toRuntimeConfig();
        $knownPaths = (array) $runtimeConfig->get('known_paths', Config::$knownPaths);
        $knownPaths = array_values(array_unique(array_merge($knownPaths, self::knownPathsFromEnv())));
        $telemetry['known_paths_count'] = count($knownPaths);

        $records = FeatureExtractor::buildRecords(
            $parsed,
            $ip404,
            static function (string $path) use ($knownPaths): bool {
                return self::pathExists($path, $knownPaths);
            },
            static function (string $path) use ($runtimeConfig): bool {
                return Utils::isExemptPath($path, (array) $runtimeConfig->get('exempt_paths', Config::$exemptPaths));
            },
            Constants::STATUS_IDX
        );

        $staticKw = ['.env', '.git', '.bak', 'conflg', 'shell', 'filemanager'];
        $pythonBatchRaw = \AIWAF\Core\Env::get('AIWAF_PYTHON_FEATURE_BATCH_SIZE');
        $pythonBatchSize = $pythonBatchRaw === false ? 2000 : max(1, (int) $pythonBatchRaw);
        $pythonChunkRaw = \AIWAF\Core\Env::get('AIWAF_PYTHON_PARALLEL_CHUNK_SIZE');
        $pythonChunkSize = $pythonChunkRaw === false ? $pythonBatchSize : max(1, (int) $pythonChunkRaw);
        $pythonWorkersRaw = \AIWAF\Core\Env::get('AIWAF_PYTHON_PARALLEL_WORKERS');
        $pythonWorkers = $pythonWorkersRaw === false
            ? max(1, min((int) (getenv('NUMBER_OF_PROCESSORS') ?: 1), 32))
            : max(1, (int) $pythonWorkersRaw);

        $features = FeatureExtractor::pythonFeaturesBatched(
            $records,
            $ipTimes,
            $staticKw,
            $pythonBatchSize,
            true,
            $pythonChunkSize,
            $pythonWorkers
        );

        $telemetry['feature_rows'] = count($features);

        // The app's own words are never learned: its route words, AIWAF_ALLOWED_PATH_KEYWORDS and
        // AIWAF_EXEMPT_KEYWORDS. Those two are also taken out of what earlier runs learned.
        $manifestRoutes = [];
        try {
            $manifest = \AIWAF\Core\PathManifest::loadManifest(
                (string) $runtimeConfig->get('manifest_path', \AIWAF\Core\PathManifest::DEFAULT_MANIFEST_PATH));
            $manifestRoutes = is_array($manifest['routes'] ?? null) ? $manifest['routes'] : [];
        } catch (\Throwable $e) {
            // No manifest, or one that can't be read: known paths still count.
        }
        $ownKeywords = array_map('strtolower', array_merge(
            array_map('strval', (array) $runtimeConfig->get('ip_keyword_block.allowed_path_keywords', [])),
            array_map('strval', (array) $runtimeConfig->get('ip_keyword_block.exempt_keywords', []))
        ));
        if ($ownKeywords !== []) {
            DynamicKeywordManager::removeKeywords($ownKeywords);
        }
        $keywordTelemetry = $this->learnSuspiciousKeywords(
            $parsed,
            $staticKw,
            (array) $runtimeConfig->get('exempt_paths', Config::$exemptPaths),
            static function (string $path) use ($knownPaths, $manifestRoutes): bool {
                return self::pathExists($path, $knownPaths)
                    || ($manifestRoutes !== [] && \AIWAF\Core\PathManifest::routeMethods($manifestRoutes, $path) !== null);
            },
            array_merge($ownKeywords, self::routeKeywords($manifestRoutes, $knownPaths)),
            max(0, (int) $runtimeConfig->get('ip_keyword_block.dynamic_top_n', 10))
        );
        $telemetry['keyword_candidates'] = (int) ($keywordTelemetry['candidates'] ?? 0);
        $telemetry['keywords_learned'] = (int) ($keywordTelemetry['learned'] ?? 0);
        $telemetry['keyword_exempt_skips'] = (int) ($keywordTelemetry['exempt_skips'] ?? 0);
        $telemetry['keyword_known_path_skips'] = (int) ($keywordTelemetry['known_path_skips'] ?? 0);
        $telemetry['keyword_status_skips'] = (int) ($keywordTelemetry['status_skips'] ?? 0);

        $hardMinAiLogs = self::HARD_MIN_AI_LOG_LINES;
        if (count($parsed) < $hardMinAiLogs) {
            self::recordTrainingTelemetry($telemetry, 'completed-keyword-only-hard-min-ai-logs');
            return;
        }

        $minAiLogsRaw = \AIWAF\Core\Env::get('AIWAF_MIN_AI_LOGS');
        $minAiLogsConfigured = $minAiLogsRaw === false ? $hardMinAiLogs : max(1, (int) $minAiLogsRaw);
        $minAiLogs = max($hardMinAiLogs, $minAiLogsConfigured);
        $forceAi = $forceAi
            || filter_var(\AIWAF\Core\Env::get('AIWAF_FORCE_AI_TRAINING'), FILTER_VALIDATE_BOOLEAN)
            || filter_var(\AIWAF\Core\Env::get('AIWAF_FORCE_AI'), FILTER_VALIDATE_BOOLEAN);
        if ($disableAi || (!$forceAi && count($parsed) < $minAiLogs) || $features === []) {
            self::recordTrainingTelemetry($telemetry, 'completed-keyword-only');
            return;
        }

        $matrix = [];
        foreach ($features as $row) {
            $matrix[] = [
                (float) ($row['path_len'] ?? 0),
                (float) ($row['kw_hits'] ?? 0),
                (float) ($row['resp_time'] ?? 0),
                (float) ($row['status_idx'] ?? -1),
                (float) ($row['burst_count'] ?? 0),
                (float) ($row['total_404'] ?? 0),
            ];
        }

        if ($matrix === []) {
            self::recordTrainingTelemetry($telemetry, 'completed-empty-matrix');
            return;
        }

        $forest = new IsolationForest();
        $forest->fit($matrix, self::forestTrainingOptions($runtimeConfig));
        \AIWAF\Core\ModelStorage::save($forest, $runtimeConfig);

        $anomalyThreshold = self::anomalyThreshold($runtimeConfig);
        $predictions = $anomalyThreshold === null
            ? (array) $forest->predictLearned($matrix)
            : $forest->predict($matrix, $anomalyThreshold);

        // Fit on all history, but enforce only against requests without a committed receipt.
        // The ledger's lock covers reading, scoring, and committing this training run.
        $fresh = array_fill_keys($evidence->freshIndices($parsed), true);
        $anomalousIps = [];
        $statsByIp = [];
        foreach ($predictions as $idx => $pred) {
            if (!isset($fresh[$idx])) {
                continue;
            }
            if ($pred !== -1) {
                continue;
            }

            $ip = (string) ($features[$idx]['ip'] ?? '');
            if ($ip === '') {
                continue;
            }

            $anomalousIps[$ip] = true;
            if (!isset($statsByIp[$ip])) {
                $statsByIp[$ip] = [
                    'kw_hits_total' => 0.0,
                    'max_404' => 0.0,
                    'burst_total' => 0.0,
                    'requests' => 0,
                ];
            }

            $statsByIp[$ip]['kw_hits_total'] += (float) ($features[$idx]['kw_hits'] ?? 0);
            $statsByIp[$ip]['max_404'] = max($statsByIp[$ip]['max_404'], (float) ($features[$idx]['total_404'] ?? 0));
            $statsByIp[$ip]['burst_total'] += (float) ($features[$idx]['burst_count'] ?? 0);
            $statsByIp[$ip]['requests']++;
        }

        $telemetry['anomalous_ips'] = count($anomalousIps);
        $telemetry['anomalous_country_top'] = self::countryTop(array_keys($anomalousIps));

        $blockedIps = [];
        $blockingEnabled = (bool) $runtimeConfig->get('blacklist.ip_blocking_enabled', true);
        foreach ($statsByIp as $ip => $stats) {
            if (!$blockingEnabled || self::isIpExempt((string) $ip, $runtimeConfig)) {
                continue;
            }
            $requests = max(1, (int) $stats['requests']);
            $avgKwHits = (float) $stats['kw_hits_total'] / $requests;
            $avgBurst = (float) $stats['burst_total'] / $requests;
            $max404 = (float) $stats['max_404'];

            // Keep burst-only traffic with no suspicious keyword/404 footprint unblocked.
            if ($max404 == 0.0 && $avgKwHits == 0.0) {
                continue;
            }

            // Conservative threshold to avoid blocking normal users with mild anomalies.
            if ($avgKwHits < 2.0 && $max404 < 10.0 && $avgBurst < 15.0 && $requests < 100) {
                continue;
            }

            if ($evidence->canBlock((string) $ip)) {
                IPBlocker::blockIp((string) $ip);
                $evidence->commit((string) $ip);
                $blockedIps[] = (string) $ip;
            }
        }

        $telemetry['blocked_ips'] = count($blockedIps);
        $telemetry['blocked_country_top'] = self::countryTop($blockedIps);
        self::recordTrainingTelemetry($telemetry, 'completed-ai');
    }

    /**
     * @param array<int, array<string, mixed>> $parsed
     * @param array<int, string> $staticKw
     * @param array<int, string> $exemptPaths
     * @param callable|null $pathExistsFn fn(string $path): bool
     * @param array<int, string> $appKeywords Words of the app's own that are never learned.
     * @param int $topN At most this many keywords are learned per run (AIWAF_DYNAMIC_TOP_N).
     * @return array<string, int>
     */
    private function learnSuspiciousKeywords(array $parsed, array $staticKw, array $exemptPaths, ?callable $pathExistsFn = null,
        array $appKeywords = [], int $topN = 10): array
    {
        $legitimate = array_flip(array_merge(TrainingLogic::getDefaultLegitimateKeywords(), $appKeywords));
        $staticLookup = [];
        foreach ($staticKw as $kw) {
            $staticLookup[strtolower($kw)] = true;
        }

        $telemetry = [
            'candidates' => 0,
            'learned' => 0,
            'exempt_skips' => 0,
            'known_path_skips' => 0,
            'status_skips' => 0,
        ];

        $tokenCounts = [];
        foreach ($parsed as $record) {
            $status = (string) ($record['status'] ?? '');
            if ($status === '' || ($status[0] !== '4' && $status[0] !== '5')) {
                $telemetry['status_skips']++;
                continue;
            }

            $path = (string) ($record['path'] ?? '');
            if (Utils::isExemptPath($path, $exemptPaths)) {
                $telemetry['exempt_skips']++;
                continue;
            }

            if ($pathExistsFn !== null) {
                try {
                    if ((bool) $pathExistsFn($path)) {
                        $telemetry['known_path_skips']++;
                        continue;
                    }
                } catch (\Throwable $e) {
                    // Preserve permissive fallback behavior if path resolver fails.
                }
            }

            $segments = preg_split('/\W+/', strtolower($path), -1, PREG_SPLIT_NO_EMPTY);
            if ($segments === false) {
                continue;
            }

            foreach ($segments as $segment) {
                if (strlen($segment) < 4) {
                    continue;
                }
                if (isset($staticLookup[$segment]) || isset($legitimate[$segment])) {
                    continue;
                }
                if (!TrainingLogic::isMaliciousContext($path, $segment, $status, $staticKw, $pathExistsFn)) {
                    continue;
                }

                $tokenCounts[$segment] = (int) ($tokenCounts[$segment] ?? 0) + 1;
            }
        }

        $telemetry['candidates'] = count($tokenCounts);

        if ($tokenCounts === [] || $topN <= 0) {
            return $telemetry;
        }

        arsort($tokenCounts);
        $toLearn = [];
        $i = 0;
        foreach ($tokenCounts as $token => $count) {
            if ($count < 2) {
                continue;
            }
            $toLearn[] = $token;
            $i++;
            if ($i >= $topN) {
                break;
            }
        }

        if ($toLearn !== []) {
            DynamicKeywordManager::addKeywords($toLearn);
        }

        $telemetry['learned'] = count($toLearn);
        return $telemetry;
    }

    /**
     * @param array<int, string> $knownPaths
     */
    private static function pathExists(string $path, array $knownPaths): bool
    {
        if (self::$pathExistsResolver !== null) {
            try {
                return (bool) call_user_func(self::$pathExistsResolver, $path);
            } catch (\Throwable $e) {
                // Fallback to known-path matching if resolver fails.
            }
        }

        if (defined('ABSPATH') && WordPress::knownPath($path, ABSPATH)) {
            return true;
        }

        $candidate = self::normalizePath($path);
        if ($candidate === '') {
            return false;
        }

        foreach ($knownPaths as $knownPath) {
            $known = self::normalizePath((string) $knownPath);
            if ($known === '') {
                continue;
            }

            if ($candidate === $known) {
                return true;
            }

            if (strpos($candidate, $known . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int, string>
     */
    private static function knownPathsFromEnv(): array
    {
        $raw = \AIWAF\Core\Env::get('AIWAF_KNOWN_PATHS');
        if ($raw === false) {
            return [];
        }

        $parts = array_map('trim', explode(',', (string) $raw));
        return array_values(array_filter($parts, static function (string $part): bool {
            return $part !== '';
        }));
    }

    private static function normalizePath(string $path): string
    {
        $parsed = parse_url($path, PHP_URL_PATH);
        $base = is_string($parsed) ? $parsed : $path;
        $normalized = '/' . trim($base, '/');
        return $normalized === '/' ? '/' : rtrim($normalized, '/');
    }

    /**
     * @param array<int, string> $ips
     * @return array<int, array{country:string,count:int}>
     */
    private static function countryTop(array $ips): array
    {
        $counts = [];
        foreach ($ips as $ip) {
            $code = GeoIP::lookupCountry((string) $ip);
            if ($code === null || $code === '') {
                $code = 'UNKNOWN';
            }
            $counts[$code] = (int) ($counts[$code] ?? 0) + 1;
        }

        arsort($counts);
        $top = [];
        $i = 0;
        foreach ($counts as $country => $count) {
            $top[] = ['country' => (string) $country, 'count' => (int) $count];
            $i++;
            if ($i >= 10) {
                break;
            }
        }
        return $top;
    }

    /**
     * @param array<string, mixed> $telemetry
     */
    private static function recordTrainingTelemetry(array $telemetry, string $status): void
    {
        $telemetry['status'] = $status;
        $telemetry['at'] = date(DATE_ATOM);
        self::$lastTrainingTelemetry = $telemetry;

        $json = json_encode($telemetry);
        if ($json !== false) {
            Utils::log('Trainer telemetry: ' . $json);
        }
    }
}
