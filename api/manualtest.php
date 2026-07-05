<?php
/**
 * BugFond — Manual Payload Tester
 *
 * Sends a user-crafted payload to a target URL and returns
 * full response details: status code, headers, body snippet,
 * timing, content-type, and automated analysis.
 *
 * POST { url, param, payload, method }
 */

require_once __DIR__ . '/../includes/config.php';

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
    echo json_encode(['error' => 'Only POST allowed.']);
    exit;
}

try {

$input   = json_decode(file_get_contents('php://input'), true);
$url     = trim($input['url'] ?? '');
$param   = trim($input['param'] ?? '');
$payload = $input['payload'] ?? '';
$method  = strtoupper($input['method'] ?? 'GET');
$extraHeaders = $input['headers'] ?? '';

if (!$url || !filter_var($url, FILTER_VALIDATE_URL)) {
    echo json_encode(['success' => false, 'error' => 'Valid URL required.']);
    exit;
}
if (!$payload) {
    echo json_encode(['success' => false, 'error' => 'Payload required.']);
    exit;
}

$parsedUrl = parse_url($url);
$host = $parsedUrl['host'] ?? 'unknown';
$path = $parsedUrl['path'] ?? '/';
$base = ($parsedUrl['scheme'] ?? 'http') . '://' . $host . ($parsedUrl['port'] ? ':' . $parsedUrl['port'] : '') . $path;

// Build test URL with payload in the parameter
$existingParams = [];
if (isset($parsedUrl['query'])) parse_str($parsedUrl['query'], $existingParams);
if ($param) {
    $existingParams[$param] = $payload;
}
$testUrl = $base . '?' . http_build_query($existingParams);

// Send request
$ch = curl_init();
curl_setopt_array($ch, [
    CURLOPT_URL            => $testUrl,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_MAXREDIRS      => 5,
    CURLOPT_TIMEOUT        => 15,
    CURLOPT_CONNECTTIMEOUT => 8,
    CURLOPT_SSL_VERIFYPEER => false,
    CURLOPT_SSL_VERIFYHOST => false,
    CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    CURLOPT_HEADER         => true,
    CURLOPT_CUSTOMREQUEST  => $method,
]);
if ($method === 'POST') {
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($existingParams));
}
if ($extraHeaders) {
    $headerArr = array_filter(array_map('trim', explode("\n", $extraHeaders)));
    curl_setopt($ch, CURLOPT_HTTPHEADER, $headerArr);
}

$start = microtime(true);
$raw   = curl_exec($ch);
$time  = round((microtime(true) - $start) * 1000);
$info  = curl_getinfo($ch);
$errno = curl_errno($ch);
$error = curl_error($ch);
curl_close($ch);

if ($errno) {
    echo json_encode(['success' => false, 'error' => $error]);
    ob_end_flush();
    exit;
}

$headerSize = $info['header_size'];
$headersRaw = (string) substr($raw, 0, $headerSize);
$body       = (string) substr($raw, $headerSize);

// Parse response headers
$headers = [];
$headerLines = explode("\r\n", trim($headersRaw));
foreach ($headerLines as $line) {
    if (strpos($line, ':') !== false) {
        [$key, $val] = explode(':', $line, 2);
        $headers[strtolower(trim($key))] = trim($val);
    }
}

// ── Automated analysis ──
$analysis = [];
$bodySnippet = substr($body, 0, 5000);

// SQLi analysis
$dbError = null;
$dbPatterns = [
    '/SQL syntax.*MySQL/i', '/You have an error in your SQL/i', '/ORA-\d{5}/i',
    '/ODBC.*SQL Server/i', '/PostgreSQL.*ERROR/i', '/SQLite3::query/i',
    '/Incorrect syntax near/i', '/Unclosed quotation mark/i', '/Unknown column/i',
    '/Table.*doesn.*exist/i', '/supplied argument is not a valid/i',
    '/Warning.*mysql_/i', '/PDOException/i',
];
foreach ($dbPatterns as $p) {
    if (preg_match($p, $body, $m)) { $dbError = $m[0]; break; }
}
if ($dbError) $analysis[] = ['type' => 'SQL Error Detected', 'detail' => htmlspecialchars($dbError), 'severity' => 'critical'];

// XSS analysis
$payloadReflected = str_contains($body, $payload);
$payloadEncoded = str_contains($body, htmlspecialchars($payload, ENT_QUOTES));
if ($payloadReflected && !$payloadEncoded) {
    $analysis[] = ['type' => 'XSS: Payload Reflected Unencoded', 'detail' => 'Your payload was found in the response body without HTML encoding.', 'severity' => 'high'];
} elseif ($payloadEncoded) {
    $analysis[] = ['type' => 'XSS: Payload Reflected (Encoded)', 'detail' => 'Payload reflected but HTML-encoded. XSS may be mitigated.', 'severity' => 'info'];
}

// LFI analysis
if (preg_match('/root:.*:0:0:.*\/bin/i', $body)) {
    $analysis[] = ['type' => 'LFI: /etc/passwd Contents Detected', 'detail' => 'Unix user entries found in response.', 'severity' => 'critical'];
}
if (preg_match('/\[fonts\]/i', $body)) {
    $analysis[] = ['type' => 'LFI: Windows win.ini Detected', 'detail' => 'Windows configuration file contents found.', 'severity' => 'high'];
}

// Command injection analysis
if (preg_match('/uid=\d+\(\w+\)/i', $body)) {
    $analysis[] = ['type' => 'CMDi: Unix Identity Output', 'detail' => 'User ID output detected — command execution confirmed.', 'severity' => 'critical'];
}
if (str_contains($body, 'VERIFIED_CMDI_12345')) {
    $analysis[] = ['type' => 'CMDi: Echo Probe Confirmed', 'detail' => 'Custom echo string found in response — direct command execution.', 'severity' => 'critical'];
}

// SSTI analysis
$clean = html_entity_decode(strip_tags($body), ENT_QUOTES | ENT_HTML5);
if (preg_match('/\{\{.*\}\}/', $payload) && preg_match('/\b49\b/', $clean) && preg_match('/\b7\b/', $payload)) {
    $analysis[] = ['type' => 'SSTI: Math Expression Evaluated', 'detail' => 'Template engine computed the expression.', 'severity' => 'critical'];
}

// Base64 detection
if (preg_match('/^[A-Za-z0-9+/=]{20,}$/', trim($body))) {
    $decoded = base64_decode(trim($body));
    if ($decoded !== false && (str_contains($decoded, '<?php') || str_contains($decoded, 'root:'))) {
        $analysis[] = ['type' => 'Base64-Encoded Sensitive Data', 'detail' => 'Response contains base64-encoded content with PHP/Unix markers.', 'severity' => 'high'];
    }
}

// Redirect analysis
if ($info['http_code'] >= 300 && $info['http_code'] < 400) {
    $loc = $headers['location'] ?? '';
    $analysis[] = ['type' => 'Redirect Detected', 'detail' => "HTTP {$info['http_code']} → {$loc}", 'severity' => str_starts_with($loc, 'http') ? 'medium' : 'info'];
}

// Error page detection
if (preg_match('/<title>\s*(404|500|Error|Not Found|Internal Server Error)\s*<\/title>/i', $body)) {
    $analysis[] = ['type' => 'Verbose Error Page', 'detail' => 'Server returned a default error page.', 'severity' => 'low'];
}

// Stack trace detection
if (preg_match('/stack\s*trace|exception|at\s+.*\.php\s*:\s*\d+/i', $body)) {
    $analysis[] = ['type' => 'Stack Trace / Exception Leak', 'detail' => 'Internal error details exposed.', 'severity' => 'medium'];
}

// Sensitive file patterns
if (preg_match('/DB_PASSWORD|AWS_SECRET|API_KEY|PRIVATE_KEY/i', $body)) {
    $analysis[] = ['type' => 'Credentials / Secrets Detected', 'detail' => 'Sensitive credential patterns found.', 'severity' => 'critical'];
}

// Response size anomaly
$baselineSize = 0;
if ($param) {
    $checkParams = $existingParams;
    unset($checkParams[$param]);
    $baselineUrl = $base . '?' . http_build_query($checkParams);
    $bch = curl_init();
    curl_setopt_array($bch, [
        CURLOPT_URL => $baselineUrl, CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 8, CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_USERAGENT => 'Mozilla/5.0 Chrome/120',
    ]);
    $baselineRaw = curl_exec($bch);
    $baselineSize = strlen($baselineRaw);
    curl_close($bch);
}
$sizeDelta = abs(strlen($body) - $baselineSize);
if ($sizeDelta > 500 && $baselineSize > 0) {
    $analysis[] = ['type' => 'Response Size Anomaly', 'detail' => "Size changed by {$sizeDelta}B (baseline: {$baselineSize}B, injected: " . strlen($body) . "B).", 'severity' => 'info'];
}

echo json_encode([
    'success'    => true,
    'request'    => [
        'method'  => $method,
        'url'     => $testUrl,
        'payload' => $payload,
        'param'   => $param,
        'headers' => $extraHeaders,
    ],
    'response'   => [
        'http_code'    => $info['http_code'],
        'size'         => strlen($body),
        'time_ms'      => $time,
        'content_type' => $headers['content-type'] ?? '',
        'headers'      => $headersRaw,
        'headers_parsed' => $headers,
        'body'         => $bodySnippet,
        'body_full_size' => strlen($body),
        'redirect_url' => $headers['location'] ?? '',
    ],
    'analysis'   => $analysis,
    'findings'   => count($analysis),
], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

ob_end_flush();

} catch (Throwable $e) {
    ob_clean();
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => $e->getMessage()]);
    ob_end_flush();
    exit;
}
