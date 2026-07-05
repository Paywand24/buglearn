<?php
/**
 * scan.php — POST endpoint (dynamic SQLi scanner)
 *
 * Expects JSON body: { "url": "http://..." }
 * Returns full scan results as JSON.
 */

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed. Use POST.']);
    exit;
}

require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/Scanner.php';

try {
    set_time_limit(SCAN_TIMEOUT);

    $input = json_decode(file_get_contents('php://input'), true);
    $url   = trim($input['url'] ?? '');

    if ($url === '') {
        throw new InvalidArgumentException('URL is required.');
    }

    $scanner = new Scanner();
    $result  = $scanner->scan($url);

    echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
} catch (\Throwable $e) {
    http_response_code(422);
    echo json_encode([
        'error' => $e->getMessage(),
    ]);
}
