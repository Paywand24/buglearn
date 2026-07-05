<?php
/**
 * code.php — GET endpoint
 * Returns raw HTML response body for a given URL (used to preview
 * response content in the detail modal).
 *
 * Query params:
 *   url  — the full URL that was tested (URL-encoded)
 */

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed.']);
    exit;
}

$targetUrl = $_GET['url'] ?? '';
if ($targetUrl === '') {
    http_response_code(400);
    echo json_encode(['error' => 'Missing url parameter.']);
    exit;
}

if (!filter_var($targetUrl, FILTER_VALIDATE_URL)) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid URL.']);
    exit;
}

// Re-fetch the URL to show the raw response in the modal
$ch = curl_init();
curl_setopt_array($ch, [
    CURLOPT_URL            => $targetUrl,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_TIMEOUT        => 10,
    CURLOPT_SSL_VERIFYPEER => false,
    CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    CURLOPT_HEADER         => true,
]);
$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
curl_close($ch);

if ($response === false) {
    http_response_code(502);
    echo json_encode(['error' => 'Could not fetch URL.']);
    exit;
}

$headers = substr($response, 0, $headerSize);
$body    = substr($response, $headerSize);

echo json_encode([
    'url'       => $targetUrl,
    'http_code' => $httpCode,
    'headers'   => $headers,
    'body'      => mb_substr($body, 0, 5000),  // limit to 5K chars
], JSON_UNESCAPED_UNICODE);
