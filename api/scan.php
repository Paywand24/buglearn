<?php
/**
 * BugFond — Real HTTP Vulnerability Scanner
 *
 * POST { url, types[], manualParams }
 * Sends actual HTTP requests and analyses responses for:
 *   sqli, xss, lfi, ssti, cmdi, open-redirect, ssrf, xxe, headers
 *
 * Returns: { success, target, summary, findings[], logs[], remediation }
 */

require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/vulnerabilities-data.php';

ini_set('display_errors', 0);
error_reporting(E_ALL);
ob_start();

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'error' => 'Only POST is allowed.']);
    exit;
}

try {

// ─── Parse input ───
$input        = json_decode(file_get_contents('php://input'), true);
$targetUrl    = trim($input['url'] ?? '');
$scanTypes    = $input['types'] ?? ['sqli', 'xss', 'lfi', 'ssti', 'cmdi', 'open-redirect', 'ssrf', 'xxe', 'headers'];
$manualParams = trim($input['manualParams'] ?? '');

if (!$targetUrl || !filter_var($targetUrl, FILTER_VALIDATE_URL)) {
    echo json_encode(['success' => false, 'error' => 'A valid URL is required.']);
    exit;
}

// ─── Parse URL ───
$parsedUrl = parse_url($targetUrl);
$host      = $parsedUrl['host'] ?? 'unknown';
$port      = $parsedUrl['port'] ?? null;
$scheme    = $parsedUrl['scheme'] ?? 'http';
$path      = $parsedUrl['path'] ?? '/';
$basePath  = $scheme . '://' . $host . ($port ? ":{$port}" : '') . $path;

// Merge URL query params + manual params
$params = [];
if (!empty($parsedUrl['query'])) {
    parse_str($parsedUrl['query'], $params);
}
if ($manualParams) {
    parse_str($manualParams, $manualParamsParsed);
    $params = array_merge($params, $manualParamsParsed);
}
$paramCount = count($params);

$findings = [];
$logs     = [];

function addLog(string $level, string $msg): void {
    global $logs;
    $logs[] = ['ts' => date('H:i:s'), 'level' => $level, 'message' => $msg];
}

function enrichFindings(array &$findings, array $vulnData): void {
    foreach ($findings as &$f) {
        $typeKey = null;
        $scanType = strtolower($f['type'] ?? '');
        foreach ($vulnData as $key => $v) {
            if (strtolower($v['titleShort'] ?? '') === $scanType || strtolower($v['scanType'] ?? '') === $scanType) {
                $typeKey = $key;
                break;
            }
        }
        if ($typeKey && isset($vulnData[$typeKey])) {
            $v = $vulnData[$typeKey];
            $f['cvssScore'] = $f['cvssScore'] ?? $v['cvssScore'] ?? 0;
            $f['cwe']       = $f['cwe'] ?? $v['cwe'] ?? 'N/A';
            $f['owasp']     = $f['owasp'] ?? $v['owasp'] ?? 'N/A';
            $f['secureCode'] = $f['secureCode'] ?? $v['secureCode'] ?? null;
        }
    }
}

// ─── Curl helper ───
function sendRequest(string $url, int $timeout = 5): array {
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL            => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS      => 3,
        CURLOPT_TIMEOUT        => $timeout,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        CURLOPT_HEADER         => true,
    ]);
    $start = microtime(true);
    $raw   = curl_exec($ch);
    $time  = round((microtime(true) - $start) * 1000);
    $info  = curl_getinfo($ch);
    $errno = curl_errno($ch);
    $error = curl_error($ch);
    curl_close($ch);

    if ($errno) {
        return ['error' => $error, 'http_code' => 0, 'size' => 0, 'time' => $time, 'body' => '', 'headers' => ''];
    }
    $headerSize = $info['header_size'];
    return [
        'http_code' => $info['http_code'],
        'size'      => strlen($raw),
        'time'      => $time,
        'body'      => (string) substr($raw, $headerSize),
        'headers'   => (string) substr($raw, 0, $headerSize),
        'redirect'  => $info['redirect_url'] ?? '',
    ];
}

function sendPostRequest(string $url, array $postData, int $timeout = 10): array {
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL            => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS      => 3,
        CURLOPT_TIMEOUT        => $timeout,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        CURLOPT_HEADER         => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => http_build_query($postData),
    ]);
    $start = microtime(true);
    $raw   = curl_exec($ch);
    $time  = round((microtime(true) - $start) * 1000);
    $info  = curl_getinfo($ch);
    $errno = curl_errno($ch);
    $error = curl_error($ch);
    curl_close($ch);

    if ($errno) {
        return ['error' => $error, 'http_code' => 0, 'size' => 0, 'time' => $time, 'body' => '', 'headers' => ''];
    }
    $headerSize = $info['header_size'];
    return [
        'http_code' => $info['http_code'],
        'size'      => strlen($raw),
        'time'      => $time,
        'body'      => (string) substr($raw, $headerSize),
        'headers'   => (string) substr($raw, 0, $headerSize),
        'redirect'  => $info['redirect_url'] ?? '',
    ];
}

function buildTestUrl(string $basePath, array $params, string $param, $value): string {
    $testParams = $params;
    $testParams[$param] = $value;
    return $basePath . '?' . http_build_query($testParams);
}

// ─── Database error signatures ───
$dbErrorPatterns = [
    '/SQL syntax.*MySQL/i',
    '/You have an error in your SQL/i',
    '/ORA-\d{5}/i',
    '/ODBC.*SQL Server/i',
    '/PostgreSQL.*ERROR/i',
    '/SQLite3::query/i',
    '/Incorrect syntax near/i',
    '/Unclosed quotation mark/i',
    '/Unknown column/i',
    '/Table.*doesn.*exist/i',
    '/supplied argument is not a valid/i',
    '/Warning.*mysql_/i',
    '/PDOException/i',
    '/mysql_fetch/i',
    '/mysqli_/i',
    '/SQLSTATE\[/i',
    '/Fatal error.*Uncaught/i',
    '/Invalid query/i',
];

function hasDbError(string $body): ?string {
    global $dbErrorPatterns;
    foreach ($dbErrorPatterns as $pattern) {
        if (preg_match($pattern, $body, $m)) {
            return $m[0];
        }
    }
    return null;
}

// ─── Build baseline for comparison ───
addLog('info', '=== BugFond Real Scanner ===');
addLog('info', "Target: <strong>{$host}{$path}</strong>");
addLog('info', "Parameters: <strong>{$paramCount}</strong>");
addLog('info', "Scan types: <strong>" . implode(', ', array_map('strtoupper', $scanTypes)) . "</strong>");

foreach ($params as $k => $v) {
    $type = preg_match('/^\d+$/', $v) ? 'Numeric' : 'String';
    addLog('info', "  &rarr; <span class=\"text-white\">{$k}</span> = <span class=\"text-[#22c55e]\">{$v}</span> ({$type})");
}

$baselineBody = '';
$baselineSize = 0;
if ($paramCount > 0) {
    $firstParam = array_key_first($params);
    $baselineUrl = buildTestUrl($basePath, $params, $firstParam, $params[$firstParam]);
    $baseline = sendRequest($baselineUrl, 8);
    $baselineBody = $baseline['body'] ?? '';
    $baselineSize = $baseline['size'] ?? 0;
}

addLog('ok', "Baseline response: {$baselineSize} bytes, HTTP " . ($baseline['http_code'] ?? 0));

// ═══════════════════════════════════════════════════════════════
//  SCAN ENGINE — test each parameter × each vulnerability type
// ═══════════════════════════════════════════════════════════════

foreach ($params as $paramName => $paramValue) {
    // TIMEOUT GUARD: stop scanning if running too long
    if ((microtime(true) - $scanStartTime) > 90) {
        addLog('warn', "Scan timeout reached — skipping remaining parameters");
        break;
    }
    addLog('warn', "--- Testing parameter: <strong>{$paramName}</strong> ---");

    // ─── SQL Injection ───
    if (in_array('sqli', $scanTypes)) {
        $sqliPayloads = [
            "'" => ['desc' => 'Single quote — triggers SQL syntax error if unescaped'],
            "' OR '1'='1" => ['desc' => 'Auth bypass — always-true condition'],
            "1' AND 1=2-- -" => ['desc' => 'Boolean false — response should differ from baseline'],
            "' AND SLEEP(3)-- -" => ['desc' => 'Time-based blind — 3s delay if vulnerable'],
        ];

        foreach ($sqliPayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 8);
            if (isset($res['error'])) continue;

            $dbErr = hasDbError($res['body']);
            $bodyDiff = abs($res['size'] - $baselineSize);
            $isVulnerable = false;
            $evidence = '';

            if ($dbErr) {
                $isVulnerable = true;
                $evidence = "Database error detected: " . htmlspecialchars($dbErr);
            } elseif ($payload === "' AND SLEEP(3)-- -" && $res['time'] > 2500) {
                // Time-based: must have significant delay AND no DB error in response
                $isVulnerable = true;
                $evidence = "Time-based blind confirmed — response took {$res['time']}ms (expected ~5000ms)";
            } elseif ($payload === "1' AND 1=2-- -" && $bodyDiff > 200 && $res['http_code'] === $baseline['http_code']) {
                // Boolean blind: response must differ significantly AND same HTTP code
                $isVulnerable = true;
                $evidence = "Boolean-based blind — response differs by {$bodyDiff} bytes between true/false conditions";
            }
            // REMOVED: version string matching — false positive generator
            // A version string like 5.3.0 in HTML/JS/CSS is NOT evidence of SQLi

            if ($isVulnerable) {
                // VERIFY: send a second payload to confirm it's not a false positive
                $verifyPayload = ($payload === "'") ? "' OR '1'='1" : "'";
                $verifyUrl = buildTestUrl($basePath, $params, $paramName, $verifyPayload);
                $verifyRes = sendRequest($verifyUrl, 8);
                $verifyErr = hasDbError($verifyRes['body'] ?? '');
                $confirmed = !empty($verifyErr);

                if (!$confirmed) {
                    $isVulnerable = false;
                    addLog('warn', "  Potential SQLi on {$paramName} NOT confirmed — likely false positive");
                }
            }

            if ($isVulnerable) {
                $findings[] = [
                    'title'        => 'SQL Injection (SQLi)',
                    'type'         => 'SQL Injection',
                    'severity'     => 'critical',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => $evidence . ($confirmed ? " Verified with second payload." : ""),
                    'cvssScore'    => 9.8,
                    'cwe'          => 'CWE-89',
                    'owasp'        => 'A03:2021 — Injection',
                    'secureCode'   => [
                        'language' => 'PHP (PDO)',
                        'code'     => '$stmt = $pdo->prepare(\'SELECT * FROM users WHERE email = :email\');' . "\n" . '$stmt->execute([\'email\' => $_POST[\'email\']]);',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 500),
                    'httpAnalysis' => "Payload <code>" . htmlspecialchars($payload) . "</code> caused an anomaly. {$evidence}",
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Append <code>" . htmlspecialchars($payload) . "</code> to the <strong>{$paramName}</strong> parameter",
                        "Observe whether the page returns a database error or unexpected content",
                        "If a SQL error appears, the parameter is vulnerable to SQL injection",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>SQLi detected</strong> on <span class=\"text-white\">{$paramName}</span>: " . htmlspecialchars($evidence));
                break;
            }
        }
    }

    // ─── XSS ───
    if (in_array('xss', $scanTypes)) {
        $xssPayloads = [
            '<script>alert(1)</script>' => ['desc' => 'Basic script injection'],
            '<img src=x onerror=alert(1)>' => ['desc' => 'Image tag XSS via onerror'],
            "'\"><svg onload=alert(1)>" => ['desc' => 'SVG onload XSS'],
        ];

        foreach ($xssPayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 8);
            if (isset($res['error'])) continue;

            $reflected = str_contains($res['body'], $payload);
            $encoded   = str_contains($res['body'], htmlspecialchars($payload, ENT_QUOTES));

            if ($reflected && !$encoded) {
                $findings[] = [
                    'title'        => 'Cross-Site Scripting (XSS)',
                    'type'         => 'XSS',
                    'severity'     => 'high',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => "Payload reflected unencoded in response body",
                    'cvssScore'    => 6.1,
                    'cwe'          => 'CWE-79',
                    'owasp'        => 'A03:2021 — Injection',
                    'secureCode'   => [
                        'language' => 'PHP (HTML encoding)',
                        'code'     => 'echo htmlspecialchars($userInput, ENT_QUOTES | ENT_HTML5, \'UTF-8\');',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 500),
                    'httpAnalysis' => "Payload <code>" . htmlspecialchars($payload) . "</code> was reflected in the response without HTML encoding. This allows an attacker to inject arbitrary JavaScript.",
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Inject <code>" . htmlspecialchars($payload) . "</code> into the <strong>{$paramName}</strong> parameter",
                        "Check if the payload appears in the page source without encoding",
                        "If it appears unescaped, the XSS payload will execute in the browser",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>XSS detected</strong> on <span class=\"text-white\">{$paramName}</span>");
                break;
            }
        }
    }

    // ─── LFI / RFI ───
    if (in_array('lfi', $scanTypes)) {
        $lfiPayloads = [
            '../../../etc/passwd' => ['desc' => 'Unix file read via path traversal', 'pattern' => '/root:.*:0:0:.*\/bin/i'],
            '....//....//....//etc/passwd' => ['desc' => 'Double-encoded traversal', 'pattern' => '/root:.*:0:0:.*\/bin/i'],
            '../../../windows/win.ini' => ['desc' => 'Windows file read', 'pattern' => '/\[fonts\]/i'],
        ];

        foreach ($lfiPayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 5);
            if (isset($res['error'])) continue;

            // Only flag if pattern found AND response differs from baseline (not just echoed back)
            if (preg_match($meta['pattern'], $res['body']) && abs($res['size'] - $baselineSize) > 50) {
                $findings[] = [
                    'title'        => 'Local File Inclusion (LFI)',
                    'type'         => 'LFI',
                    'severity'     => 'critical',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => "Sensitive file content detected in response — response changed by " . abs($res['size'] - $baselineSize) . " bytes",
                    'cvssScore'    => 7.5,
                    'cwe'          => 'CWE-22',
                    'owasp'        => 'A01:2021 — Broken Access Control',
                    'secureCode'   => [
                        'language' => 'PHP (whitelist)',
                        'code'     => '$whitelist = ["page1" => "home.php", "page2" => "about.php"];' . "\n" . 'if (isset($whitelist[$_GET["page"]])) { include $whitelist[$_GET["page"]]; }',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 500),
                    'httpAnalysis' => "Payload <code>" . htmlspecialchars($payload) . "</code> caused the server to include file contents. " . $meta['desc'] . ".",
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Inject <code>" . htmlspecialchars($payload) . "</code> into the <strong>{$paramName}</strong> parameter",
                        "Check if the response contains sensitive file contents (e.g., /etc/passwd)",
                        "If file contents are returned, the server is vulnerable to file inclusion",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>LFI detected</strong> on <span class=\"text-white\">{$paramName}</span>");
                break;
            }
        }
    }

    // ─── SSTI ───
    if (in_array('ssti', $scanTypes)) {
        $sstiPayloads = [
            '{{7*7}}' => ['desc' => 'Twig/Jinja2 math expression', 'pattern' => '/\b49\b/'],
            '${7*7}' => ['desc' => 'Expression language injection', 'pattern' => '/\b49\b/'],
        ];

        foreach ($sstiPayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 8);
            if (isset($res['error'])) continue;

            $clean = strip_tags(html_entity_decode($res['body'], ENT_QUOTES | ENT_HTML5));
            $baselineClean = strip_tags(html_entity_decode($baselineBody, ENT_QUOTES | ENT_HTML5));
            // Only flag if "49" appears in response AND was NOT in baseline (prevents false positives)
            if (preg_match($meta['pattern'], $clean) && str_contains($clean, '49') && !str_contains($baselineClean, '49')) {
                $findings[] = [
                    'title'        => 'Server-Side Template Injection (SSTI)',
                    'type'         => 'SSTI',
                    'severity'     => 'critical',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => "Template engine evaluated input: 7*7 = 49",
                    'cvssScore'    => 9.8,
                    'cwe'          => 'CWE-1336',
                    'owasp'        => 'A03:2021 — Injection',
                    'secureCode'   => [
                        'language' => 'Twig (sandbox)',
                        'code'     => '$twig = new \\Twig\\Environment(new \\Twig\\Loader\\ArrayLoader());' . "\n" . '$sandbox = new \\Twig\\Extension\\SandboxExtension(new \\Twig\\Sandbox\\SecurityPolicy());' . "\n" . '$twig->addExtension($sandbox);',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 500),
                    'httpAnalysis' => "Payload <code>" . htmlspecialchars($payload) . "</code> was evaluated by the server-side template engine. The expression 7*7 was computed to 49.",
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Inject <code>" . htmlspecialchars($payload) . "</code> into the <strong>{$paramName}</strong> parameter",
                        "Check if the response contains <strong>49</strong> (the result of 7*7)",
                        "If the math expression was evaluated, the server is vulnerable to SSTI",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>SSTI detected</strong> on <span class=\"text-white\">{$paramName}</span>");
                break;
            }
        }
    }

    // ─── Command Injection ───
    if (in_array('cmdi', $scanTypes)) {
        $cmdiPayloads = [
            '; id' => ['desc' => 'Unix command execution via semicolon', 'pattern' => '/uid=\d+/i'],
            '| whoami' => ['desc' => 'Pipe to whoami command', 'pattern' => '/\b(www-data|root|apache|nginx|nobody)\b/i'],
            '`id`' => ['desc' => 'Backtick command execution', 'pattern' => '/uid=\d+/i'],
        ];

        foreach ($cmdiPayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 8);
            if (isset($res['error'])) continue;

            if (preg_match($meta['pattern'], $res['body'], $m)) {
                $findings[] = [
                    'title'        => 'Command Injection',
                    'type'         => 'Command Injection',
                    'severity'     => 'critical',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => "Command output detected: " . htmlspecialchars($m[0]),
                    'cvssScore'    => 9.8,
                    'cwe'          => 'CWE-78',
                    'owasp'        => 'A03:2021 — Injection',
                    'secureCode'   => [
                        'language' => 'PHP (native API)',
                        'code'     => '// Instead of: exec(\'ls \' . $dir);' . "\n" . '$files = scandir($dir);' . "\n" . 'foreach ($files as $f) { echo $f; }',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 500),
                    'httpAnalysis' => "Payload <code>" . htmlspecialchars($payload) . "</code> caused the server to execute a command. Output: " . htmlspecialchars($m[0]),
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Inject <code>" . htmlspecialchars($payload) . "</code> into the <strong>{$paramName}</strong> parameter",
                        "Check if the response contains command output (e.g., uid=33(www-data))",
                        "If command output appears, the server is vulnerable to command injection",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>CMDi detected</strong> on <span class=\"text-white\">{$paramName}</span>: " . htmlspecialchars($m[0]));
                break;
            }
        }
    }

    // ─── Open Redirect ───
    if (in_array('open-redirect', $scanTypes)) {
        $redirectPayloads = [
            'https://evil.com' => ['desc' => 'External URL redirect'],
            '//evil.com' => ['desc' => 'Protocol-relative redirect'],
        ];

        foreach ($redirectPayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 8);
            if (isset($res['error'])) continue;

            $location = '';
            if (preg_match('/Location:\s*(.+)/i', $res['headers'], $lm)) {
                $location = trim($lm[1]);
            }

            if ($location && (str_contains($location, 'evil.com') || $location === $payload || $location === '//' . parse_url($payload, PHP_URL_HOST))) {
                $findings[] = [
                    'title'        => 'Open Redirect',
                    'type'         => 'Open Redirect',
                    'severity'     => 'medium',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => "Redirect to external domain: " . htmlspecialchars($location),
                    'cvssScore'    => 6.1,
                    'cwe'          => 'CWE-601',
                    'owasp'        => 'A01:2021 — Broken Access Control',
                    'secureCode'   => [
                        'language' => 'PHP (whitelist)',
                        'code'     => '$allowed = [\'https://trusted.com/page1\', \'https://trusted.com/page2\'];' . "\n" . 'if (in_array($_GET[\'redirect\'], $allowed, true)) {' . "\n" . '    header(\'Location: \' . $_GET[\'redirect\']);' . "\n" . '} else {' . "\n" . '    header(\'Location: /default.php\');' . "\n" . '}',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\nLocation: " . htmlspecialchars($location),
                    'httpAnalysis' => "Payload <code>" . htmlspecialchars($payload) . "</code> caused a redirect to an external domain. This allows phishing attacks via the trusted domain.",
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Inject <code>" . htmlspecialchars($payload) . "</code> into the <strong>{$paramName}</strong> parameter",
                        "Check if the browser is redirected to the external URL",
                        "If the redirect occurs, the application is vulnerable to open redirect",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>Open Redirect detected</strong> on <span class=\"text-white\">{$paramName}</span>");
                break;
            }
        }
    }

    // ─── SSRF ───
    if (in_array('ssrf', $scanTypes)) {
        $ssrfPayloads = [
            'http://127.0.0.1' => ['desc' => 'Internal loopback request'],
            'http://localhost' => ['desc' => 'Localhost access attempt'],
        ];

        foreach ($ssrfPayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 8);
            if (isset($res['error'])) continue;

            // SSRF detection: if the server fetches the internal URL, we see different content
            $bodyDiff = abs($res['size'] - $baselineSize);
            $hasInternalContent = preg_match('/(nginx|apache|iis|tomcat|php|server)/i', $res['body']);

            if ($hasInternalContent && $bodyDiff > 200) {
                $findings[] = [
                    'title'        => 'Server-Side Request Forgery (SSRF)',
                    'type'         => 'SSRF',
                    'severity'     => 'high',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => "Internal server content leaked via SSRF",
                    'cvssScore'    => 8.6,
                    'cwe'          => 'CWE-918',
                    'owasp'        => 'A10:2021 — Server-Side Request Forgery',
                    'secureCode'   => [
                        'language' => 'PHP (URL validation)',
                        'code'     => '$allowed = [\'https://trusted.com\', \'https://api.example.com\'];' . "\n" . 'if (!in_array(parse_url($url, PHP_URL_HOST), $allowed)) {' . "\n" . '    throw new Exception("Invalid URL");' . "\n" . '}',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 500),
                    'httpAnalysis' => "Payload <code>" . htmlspecialchars($payload) . "</code> caused the server to fetch internal resources. Response differs by {$bodyDiff} bytes from baseline.",
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Inject <code>" . htmlspecialchars($payload) . "</code> into the <strong>{$paramName}</strong> parameter",
                        "Check if the response contains internal server content",
                        "If internal resources are accessed, the application is vulnerable to SSRF",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>SSRF detected</strong> on <span class=\"text-white\">{$paramName}</span>");
                break;
            }
        }
    }

    // ─── XXE ───
    if (in_array('xxe', $scanTypes)) {
        $xxePayloads = [
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>' => ['desc' => 'XXE file read via entity', 'pattern' => '/root:.*:0:0:/i'],
        ];

        foreach ($xxePayloads as $payload => $meta) {
            $testUrl = buildTestUrl($basePath, $params, $paramName, $payload);
            $res = sendRequest($testUrl, 8);
            if (isset($res['error'])) continue;

            if (preg_match($meta['pattern'], $res['body'])) {
                $findings[] = [
                    'title'        => 'XML External Entity (XXE)',
                    'type'         => 'XXE',
                    'severity'     => 'critical',
                    'param'        => $paramName,
                    'desc'         => $meta['desc'],
                    'evidence'     => "File contents leaked via XXE",
                    'cvssScore'    => 8.5,
                    'cwe'          => 'CWE-611',
                    'owasp'        => 'A05:2021 — Security Misconfiguration',
                    'secureCode'   => [
                        'language' => 'PHP (libxml)',
                        'code'     => 'libxml_disable_entity_loader(true);' . "\n" . '$doc = new DOMDocument();' . "\n" . '$doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);',
                    ],
                    'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                    'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 500),
                    'httpAnalysis' => "XXE payload caused the server to include file contents. " . $meta['desc'] . ".",
                    'howToTest'    => [
                        "Navigate to the target URL in a browser",
                        "Inject <code>" . htmlspecialchars($payload) . "</code> into the <strong>{$paramName}</strong> parameter",
                        "Check if the response contains sensitive file contents",
                        "If file contents are returned, the server is vulnerable to XXE",
                    ],
                ];
                addLog('ok', "  &#9888; <strong>XXE detected</strong> on <span class=\"text-white\">{$paramName}</span>");
                break;
            }
        }
    }

    // ─── Security Headers ───
    if (in_array('headers', $scanTypes)) {
        $testUrl = buildTestUrl($basePath, $params, $paramName, $paramValue);
        $res = sendRequest($testUrl, 8);
        if (isset($res['error'])) continue;

        $headersLower = strtolower($res['headers']);
        $missingHeaders = [];

        if (!str_contains($headersLower, 'x-frame-options:')) {
            $missingHeaders[] = 'X-Frame-Options';
        }
        if (!str_contains($headersLower, 'x-content-type-options:')) {
            $missingHeaders[] = 'X-Content-Type-Options';
        }
        if (!str_contains($headersLower, 'strict-transport-security:')) {
            $missingHeaders[] = 'Strict-Transport-Security';
        }
        if (!str_contains($headersLower, 'content-security-policy:')) {
            $missingHeaders[] = 'Content-Security-Policy';
        }
        if (!str_contains($headersLower, 'x-xss-protection:')) {
            $missingHeaders[] = 'X-XSS-Protection';
        }

        if (!empty($missingHeaders)) {
            $findings[] = [
                'title'        => 'Missing Security Headers',
                'type'         => 'Security Headers',
                'severity'     => 'low',
                'param'        => $paramName,
                'desc'         => 'Server is missing recommended security headers',
                'evidence'     => "Missing: " . implode(', ', $missingHeaders),
                'cvssScore'    => 2.0,
                'cwe'          => 'CWE-693',
                'owasp'        => 'A05:2021 — Security Misconfiguration',
                'secureCode'   => [
                    'language' => 'PHP (headers)',
                    'code'     => 'header(\'X-Frame-Options: DENY\');' . "\n" . 'header(\'X-Content-Type-Options: nosniff\');' . "\n" . 'header(\'Strict-Transport-Security: max-age=31536000; includeSubDomains\');' . "\n" . 'header(\'Content-Security-Policy: default-src \'self\'\');',
                ],
                'httpRequest'  => "GET {$testUrl}\nHost: {$host}",
                'httpResponse' => "HTTP {$res['http_code']}\n" . $res['headers'],
                'httpAnalysis' => "Missing security headers: " . implode(', ', $missingHeaders) . ". These headers protect against clickjacking, MIME sniffing, and other attacks.",
                'howToTest'    => [
                    "Navigate to the target URL in a browser",
                    "Open Developer Tools → Network tab",
                    "Check the response headers for the missing headers listed above",
                    "Missing headers leave the application vulnerable to various attacks",
                ],
            ];
            addLog('warn', "  &#9888; Missing security headers on <span class=\"text-white\">{$paramName}</span>: " . implode(', ', $missingHeaders));
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  SENSITIVE FILE DETECTION
// ═══════════════════════════════════════════════════════════════
$sensitiveFiles = [
    '/.git/HEAD' => ['pattern' => '/ref:\s+refs\/heads\//i', 'title' => 'Git Repository Exposed', 'severity' => 'critical'],
    '/.env' => ['pattern' => '/(DB_PASSWORD|APP_KEY|SECRET|AWS_ACCESS)/i', 'title' => '.env File Exposed', 'severity' => 'critical'],
    '/.htaccess' => ['pattern' => '/(RewriteRule|RewriteEngine|AuthType)/i', 'title' => '.htaccess File Exposed', 'severity' => 'high'],
    '/.htpasswd' => ['pattern' => '/\w+:\$\w+/i', 'title' => '.htpasswd File Exposed', 'severity' => 'critical'],
    '/robots.txt' => ['pattern' => '/(Disallow|Allow|Sitemap)/i', 'title' => 'robots.txt Found', 'severity' => 'info'],
    '/server-status' => ['pattern' => '/Apache Server Status/i', 'title' => 'Apache Status Page', 'severity' => 'high'],
    '/phpinfo.php' => ['pattern' => '/phpinfo\(\)|PHP Version/i', 'title' => 'phpinfo() Exposed', 'severity' => 'critical'],
    '/wp-config.php.bak' => ['pattern' => '/(DB_NAME|DB_USER|DB_PASSWORD)/i', 'title' => 'WordPress Config Backup', 'severity' => 'critical'],
];

foreach ($sensitiveFiles as $file => $config) {
    if ((microtime(true) - $scanStartTime) > 85) break;
    $testUrl = $scheme . '://' . $host . $file;
    $res = sendRequest($testUrl, 3);
    if (isset($res['error'])) continue;
    if ($res['http_code'] === 200 && preg_match($config['pattern'], $res['body'])) {
        $findings[] = [
            'title' => $config['title'],
            'type' => 'Information Disclosure',
            'severity' => $config['severity'],
            'param' => 'Path',
            'desc' => $config['title'] . ' is publicly accessible at ' . htmlspecialchars($file),
            'evidence' => "GET " . htmlspecialchars($file) . " returned HTTP 200 with matching content.",
            'cvssScore' => $config['severity'] === 'critical' ? 9.0 : ($config['severity'] === 'high' ? 7.5 : 2.0),
            'cwe' => 'CWE-200',
            'owasp' => 'A05:2021 — Security Misconfiguration',
            'httpRequest' => "GET {$file} HTTP/1.1\nHost: {$host}",
            'httpResponse' => "HTTP {$res['http_code']}\n" . substr($res['body'], 0, 300),
            'httpAnalysis' => "Sensitive file {$file} is publicly accessible.",
            'howToTest' => [
                "Open {$testUrl} in your browser",
                "If the file loads, it's publicly accessible",
                "Review contents for credentials, API keys, or source code",
            ],
        ];
        addLog('warn', "  &#9888; <strong>{$config['title']}</strong> found at <span class=\"text-white\">{$file}</span>");
    }
}

// ═══════════════════════════════════════════════════════════════
//  CORS MISCONFIGURATION
// ═══════════════════════════════════════════════════════════════
if ((microtime(true) - $scanStartTime) < 88) {
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $scheme . '://' . $host . $path,
        CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_USERAGENT => 'Mozilla/5.0', CURLOPT_HEADER => true,
        CURLOPT_HTTPHEADER => ['Origin: https://evil.com'],
    ]);
    $raw = curl_exec($ch);
    $info = curl_getinfo($ch);
    curl_close($ch);

    $hs = $info['header_size'] ?? 0;
    $hdrs = (string) substr($raw, 0, $hs);
    $corsHeader = '';
    if (preg_match('/access-control-allow-origin:\s*(.+)/i', $hdrs, $cm)) {
        $corsHeader = trim($cm[1]);
    }

    if ($corsHeader === '*') {
        $findings[] = [
            'title' => 'CORS Wildcard (Access-Control-Allow-Origin: *)',
            'type' => 'CORS Misconfiguration',
            'severity' => 'medium',
            'param' => 'CORS Header',
            'desc' => 'Server responds with wildcard CORS, allowing any website to make cross-origin requests.',
            'evidence' => 'Access-Control-Allow-Origin: * detected.',
            'cvssScore' => 5.0, 'cwe' => 'CWE-942', 'owasp' => 'A05:2021 — Security Misconfiguration',
            'httpAnalysis' => 'CORS wildcard allows any origin to read responses cross-origin.',
            'howToTest' => ['Create an HTML page with fetch() to this domain', 'Check if cross-origin data is returned.'],
        ];
        addLog('warn', "  &#9888; <strong>CORS wildcard</strong> detected");
    } elseif ($corsHeader && stripos($corsHeader, 'evil.com') !== false) {
        $findings[] = [
            'title' => 'CORS Origin Reflection',
            'type' => 'CORS Misconfiguration',
            'severity' => 'high',
            'param' => 'CORS Header',
            'desc' => 'Server reflects arbitrary origins — attacker-controlled sites can steal data via AJAX.',
            'evidence' => "Sent Origin: evil.com, received Access-Control-Allow-Origin: {$corsHeader}",
            'cvssScore' => 7.5, 'cwe' => 'CWE-942', 'owasp' => 'A05:2021 — Security Misconfiguration',
            'httpAnalysis' => 'Origin reflection allows attacker-controlled sites to steal authenticated data.',
            'howToTest' => ['Host an exploit page on evil.com that fetches this domain', 'User visiting the exploit page leaks their data.'],
        ];
        addLog('warn', "  &#9888; <strong>CORS origin reflection</strong> detected");
    }
}

// ═══════════════════════════════════════════════════════════════
//  COOKIE SECURITY ANALYSIS
// ═══════════════════════════════════════════════════════════════
if ((microtime(true) - $scanStartTime) < 89 && !empty($baseline['headers'])) {
    $headerLines = explode("\r\n", $baseline['headers']);
    foreach ($headerLines as $line) {
        if (preg_match('/^set-cookie:\s*(.+)/i', $line, $m)) {
            $cookie = $m[1];
            $cookieName = explode('=', $cookie)[0];
            $cookieIssues = [];
            if (stripos($cookie, 'HttpOnly') === false) $cookieIssues[] = 'Missing HttpOnly — XSS can steal this cookie';
            if (stripos($cookie, 'Secure') === false) $cookieIssues[] = 'Missing Secure — sent over HTTP';
            if (stripos($cookie, 'SameSite') === false) $cookieIssues[] = 'Missing SameSite — CSRF possible';
            if (!empty($cookieIssues)) {
                $findings[] = [
                    'title' => "Cookie \"{$cookieName}\" Missing Security Flags",
                    'type' => 'Cookie Security',
                    'severity' => 'medium',
                    'param' => "Cookie: {$cookieName}",
                    'desc' => implode('. ', $cookieIssues) . '.',
                    'evidence' => 'Set-Cookie: ' . htmlspecialchars($cookie, ENT_QUOTES),
                    'cvssScore' => 5.0, 'cwe' => 'CWE-614', 'owasp' => 'A05:2021 — Security Misconfiguration',
                    'httpAnalysis' => 'Cookie lacks security flags: ' . implode(', ', $cookieIssues),
                    'howToTest' => ['Open browser DevTools → Application → Cookies', 'Check the flagged cookie attributes.'],
                ];
                addLog('warn', "  &#9888; Cookie <span class=\"text-white\">{$cookieName}</span>: " . implode(', ', $cookieIssues));
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  HTTP TRACE METHOD (XST Risk)
// ═══════════════════════════════════════════════════════════════
if ((microtime(true) - $scanStartTime) < 89) {
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $scheme . '://' . $host . $path,
        CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_USERAGENT => 'Mozilla/5.0', CURLOPT_HEADER => true,
        CURLOPT_CUSTOMREQUEST => 'TRACE',
    ]);
    $raw = curl_exec($ch);
    $traceInfo = curl_getinfo($ch);
    curl_close($ch);

    $traceBody = (string) substr($raw, $traceInfo['header_size'] ?? 0);
    if ($traceInfo['http_code'] === 200 && str_contains($traceBody, 'TRACE')) {
        $findings[] = [
            'title' => 'HTTP TRACE Enabled (XST Risk)',
            'type' => 'HTTP TRACE',
            'severity' => 'high',
            'param' => 'HTTP Method',
            'desc' => 'TRACE method reflects request headers — enables Cross-Site Tracing to steal HttpOnly cookies via XSS.',
            'evidence' => 'TRACE request returned the full request in response body.',
            'cvssScore' => 7.5, 'cwe' => 'CWE-693', 'owasp' => 'A05:2021 — Security Misconfiguration',
            'httpAnalysis' => 'TRACE method reflects request headers back, bypassing HttpOnly cookie protection.',
            'howToTest' => ['curl -X TRACE the target URL', 'If full request headers appear, XST is possible.'],
        ];
        addLog('warn', "  &#9888; <strong>TRACE method enabled</strong> — XST risk");
    }
}

// ═══════════════════════════════════════════════════════════════
//  Summary
// ═══════════════════════════════════════════════════════════════
if (empty($findings)) {
    addLog('ok', 'No vulnerabilities detected from live HTTP probes.');
} else {
    $critCount = 0; $highCount = 0; $medCount = 0;
    foreach ($findings as $f) {
        if ($f['severity'] === 'critical') $critCount++;
        elseif ($f['severity'] === 'high') $highCount++;
        elseif ($f['severity'] === 'medium') $medCount++;
    }
    addLog('ok', count($findings) . " vulnerability(ies) detected: <span class=\"text-red-400\">{$critCount} critical</span>, <span class=\"text-red-400\">{$highCount} high</span>, <span class=\"text-orange-400\">{$medCount} medium</span>.");
}

$vulnData = require __DIR__ . '/../includes/vulnerabilities-data.php';
enrichFindings($findings, $vulnData);

$vulnCount = count($findings);
$severityOrder = ['critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1, 'info' => 0];
$highest = 'info';
foreach ($findings as $f) {
    if (($severityOrder[$f['severity']] ?? 0) > ($severityOrder[$highest] ?? 0)) {
        $highest = $f['severity'];
    }
}
$affected = [];
foreach ($findings as $f) {
    if (!in_array($f['param'], $affected, true)) $affected[] = $f['param'];
}

$report = [
    'success'     => true,
    'target'      => ['host' => $host, 'port' => $port, 'scheme' => $scheme, 'path' => $path, 'params' => $params, 'paramCount' => $paramCount],
    'summary'     => ['vulnerabilities' => $vulnCount, 'highestSeverity' => $highest, 'affectedParams' => $affected],
    'findings'    => $findings,
    'logs'        => $logs,
    'remediation' => [
        'Parameterised Queries'  => 'Use prepared statements (PDO/MySQLi) for all database interactions.',
        'Output Encoding'        => 'Context-aware encoding (HTML, JS, CSS, URL) prevents XSS.',
        'Input Validation'       => 'Whitelist expected input types. Reject non-matching input.',
        'File Inclusion Controls'=> 'Never include files based on user input. Use a whitelist map.',
        'Shell Execution Safety'  => 'Never pass user input to exec(), system(), passthru().',
        'Least Privilege'        => 'Database and system accounts should have minimum required permissions.',
        'Security Headers'       => 'Deploy HSTS, CSP, X-Frame-Options, X-Content-Type-Options.',
        'WAF / Firewall'         => 'Deploy a WAF to detect and block exploit patterns.',
        'Regular Audits'         => 'Use automated scanners and manual penetration testing.',
    ],
];

echo json_encode($report, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
ob_end_flush();

} catch (Throwable $e) {
    ob_clean();
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage(), 'logs' => $logs ?? []]);
    ob_end_flush();
    exit;
}
