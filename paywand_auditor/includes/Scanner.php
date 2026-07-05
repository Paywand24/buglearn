<?php
/**
 * Scanner.php — Dynamic HTTP-based SQL Injection Detector
 *
 * Fetches a target URL, parses every HTML form and URL query parameter,
 * injects SQLi payloads into each input, sends the requests, and
 * analyses responses for database error signatures.
 */

class Scanner
{
    private array $payloads;
    private array $signatures;
    private array $results    = [];
    private int    $total     = 0;
    private int    $timeout   = 15;

    public function __construct()
    {
        $this->payloads = [
            ['id' => 'sq',  'name' => 'Single Quote',        'value' => "'"],
            ['id' => 'dq',  'name' => 'Double Quote',        'value' => '"'],
            ['id' => 'ab',  'name' => 'Auth Bypass',         'value' => "1' OR '1'='1"],
            ['id' => 'la',  'name' => 'Logical AND',         'value' => "1 AND 1=1"],
            ['id' => 'pb',  'name' => 'Paren Bypass',        'value' => "') OR ('1'='1"],
            ['id' => 'laf', 'name' => 'Logical AND False',   'value' => "1 AND 1=2"],
            ['id' => 'uq',  'name' => 'Union Select',        'value' => "1 UNION SELECT 1"],
        ];

        $this->signatures = [
            'SQLSTATE[',
            'You have an error in your SQL syntax',
            'Warning: mysqli_',
            'Uncaught PDOException',
            'Fatal error: Uncaught PDOException',
            'mysql_fetch_array',
            'mysql_num_rows',
            'mysql_fetch_assoc',
            'mysqli_fetch_array',
            'mysqli_num_rows',
            'mysql_fetch_object',
            'mysql_query',
            'mysqli_query',
            'mysqli_error',
            'mysql_error',
            'ORA-',
            'PG::',
            'SQLite3::',
            'SQLite_',
            'Microsoft OLE DB',
            'ODBC Driver',
            'DB2 SQL Error',
            'Driver\{',
            'Syntax error in string in query',
        ];
    }

    // ─────────────────────────────────────────────────────────
    //  PUBLIC API
    // ─────────────────────────────────────────────────────────

    public function scan(string $url): array
    {
        $this->results = [];
        $this->total   = 0;
        $start         = microtime(true);

        if (!filter_var($url, FILTER_VALIDATE_URL)) {
            throw new InvalidArgumentException('Invalid URL format.');
        }

        $html = $this->httpGet($url);
        if ($html === null) {
            throw new RuntimeException("Target unreachable or returned HTTP error: $url");
        }

        // ── Parse & test forms ──
        $forms       = $this->parseForms($html, $url);
        $inputsFound = 0;

        foreach ($forms as $form) {
            foreach ($form['inputs'] as $input) {
                if ($inputsFound >= MAX_INPUTS) break 2;
                $inputsFound++;
                foreach ($this->payloads as $payload) {
                    if ($this->total >= MAX_TESTS) break 3;
                    $this->testFormInput($form, $input, $payload);
                }
            }
        }

        // ── Test URL query parameters ──
        $parsed = parse_url($url);
        if (!empty($parsed['query'])) {
            parse_str($parsed['query'], $queryParams);
            foreach ($queryParams as $param => $origVal) {
                if ($inputsFound >= MAX_INPUTS) break;
                $inputsFound++;
                foreach ($this->payloads as $payload) {
                    if ($this->total >= MAX_TESTS) break 2;
                    $this->testUrlParam($url, $param, $payload);
                }
            }
        }

        $elapsed   = microtime(true) - $start;
        $vulns     = array_filter($this->results, fn($r) => $r['vulnerable']);
        $vulnCount = count($vulns);

        return [
            'target_url'      => $url,
            'total_tests'     => $this->total,
            'vuln_count'      => $vulnCount,
            'vuln_percent'    => $this->total > 0 ? round($vulnCount / $this->total * 100, 1) : 0,
            'forms_found'     => count($forms),
            'inputs_found'    => $inputsFound,
            'score'           => $this->calculateScore($vulnCount),
            'scan_time'       => round($elapsed, 2),
            'vulnerabilities' => array_values($vulns),
        ];
    }

    // ─────────────────────────────────────────────────────────
    //  HTTP
    // ─────────────────────────────────────────────────────────

    private function httpGet(string $url): ?string
    {
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL            => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 5,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            CURLOPT_HEADER         => false,
        ]);
        $body     = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($body === false || $httpCode >= 400) return null;
        return $body;
    }

    private function httpRequest(string $url, string $method, ?array $data = null): ?array
    {
        $ch = curl_init();
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_USERAGENT      => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            CURLOPT_HEADER         => false,
        ];

        if ($method === 'POST') {
            $opts[CURLOPT_URL]              = $url;
            $opts[CURLOPT_POST]             = true;
            $opts[CURLOPT_POSTFIELDS]       = http_build_query($data);
        } else {
            $opts[CURLOPT_URL] = $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($data);
        }

        curl_setopt_array($ch, $opts);
        $body     = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($body === false) return null;
        return ['body' => $body, 'http_code' => $httpCode];
    }

    // ─────────────────────────────────────────────────────────
    //  FORM PARSER
    // ─────────────────────────────────────────────────────────

    private function parseForms(string $html, string $baseUrl): array
    {
        $dom = new DOMDocument();
        @$dom->loadHTML(mb_convert_encoding($html, 'HTML-ENTITIES', 'UTF-8'));
        $xpath = new DOMXPath($dom);
        $forms = [];

        foreach ($xpath->query('//form') as $node) {
            $action = $node->getAttribute('action');
            $action = $action !== '' ? $this->resolveUrl($baseUrl, $action) : $baseUrl;
            $method = strtoupper($node->getAttribute('method') ?: 'GET');

            $inputs = [];
            foreach ($xpath->query('.//input', $node) as $inp) {
                $type = strtolower($inp->getAttribute('type') ?: 'text');
                $name = $inp->getAttribute('name');
                if ($name === '' || in_array($type, ['submit','reset','button','image','file'], true)) continue;
                $inputs[] = ['name' => $name, 'value' => $inp->getAttribute('value') ?? ''];
            }
            foreach ($xpath->query('.//textarea', $node) as $ta) {
                $name = $ta->getAttribute('name');
                if ($name !== '') $inputs[] = ['name' => $name, 'value' => $ta->textContent];
            }
            foreach ($xpath->query('.//select', $node) as $sel) {
                $name = $sel->getAttribute('name');
                if ($name !== '') {
                    $first = $xpath->query('.//option', $sel)->item(0);
                    $inputs[] = ['name' => $name, 'value' => $first ? $first->getAttribute('value') : ''];
                }
            }

            if ($inputs !== []) {
                $forms[] = ['action' => $action, 'method' => $method, 'inputs' => $inputs];
            }
        }
        return $forms;
    }

    private function resolveUrl(string $base, string $rel): string
    {
        if (str_starts_with($rel, 'http://') || str_starts_with($rel, 'https://')) return $rel;
        if (str_starts_with($rel, '//')) return parse_url($base, PHP_URL_SCHEME) . ':' . $rel;

        $parts = parse_url($base);
        $basePath = ($parts['path'] ?? '');
        $basePath = dirname($basePath);
        if ($basePath === '\\' || $basePath === '/') $basePath = '';

        // Handle absolute path
        if (str_starts_with($rel, '/')) {
            return ($parts['scheme'] ?? 'http') . '://' . ($parts['host'] ?? '')
                . (isset($parts['port']) ? ":$parts[port]" : '') . $rel;
        }

        return ($parts['scheme'] ?? 'http') . '://' . ($parts['host'] ?? '')
            . (isset($parts['port']) ? ":$parts[port]" : '')
            . $basePath . '/' . $rel;
    }

    // ─────────────────────────────────────────────────────────
    //  TEST ENGINES
    // ─────────────────────────────────────────────────────────

    private function testFormInput(array $form, array $input, array $payload): void
    {
        $this->total++;

        // Build form data with payload injected into the target field
        $formData = [];
        foreach ($form['inputs'] as $inp) {
            $formData[$inp['name']] = $inp['value'];
        }
        $formData[$input['name']] = $payload['value'];

        $resp = $this->httpRequest($form['action'], $form['method'], $formData);
        $vuln = null;
        $code = 0;

        if ($resp !== null) {
            $code = $resp['http_code'];
            $vuln = $this->hasSignature($resp['body']);
        }

        $this->results[] = [
            'id'               => count($this->results) + 1,
            'input'            => $input['name'],
            'method'           => $form['method'],
            'type'             => 'form',
            'url'              => $form['action'],
            'payload_name'     => $payload['name'],
            'payload_value'    => $payload['value'],
            'vulnerable'       => $vuln !== null,
            'matched_signature'=> $vuln,
            'http_code'        => $code,
            'response_preview' => $vuln ? $this->extractSnippet($resp['body'], $vuln) : null,
        ];
    }

    private function testUrlParam(string $url, string $param, array $payload): void
    {
        $this->total++;

        $parsed  = parse_url($url);
        parse_str($parsed['query'] ?? '', $params);
        $params[$param] = $payload['value'];

        $newQuery = http_build_query($params);
        $testUrl  = (($parsed['scheme'] ?? 'http') . '://' . ($parsed['host'] ?? '')
                    . (isset($parsed['port']) ? ":{$parsed['port']}" : '')
                    . ($parsed['path'] ?? '/') . '?' . $newQuery);

        $resp = $this->httpGet($testUrl);
        $vuln = null;
        $code = 0;

        if ($resp !== null) {
            $code = 200; // approximate
            $vuln = $this->hasSignature($resp);
        }

        $this->results[] = [
            'id'               => count($this->results) + 1,
            'input'            => $param,
            'method'           => 'GET',
            'type'             => 'url_param',
            'url'              => $testUrl,
            'payload_name'     => $payload['name'],
            'payload_value'    => $payload['value'],
            'vulnerable'       => $vuln !== null,
            'matched_signature'=> $vuln,
            'http_code'        => $code,
            'response_preview' => $vuln ? $this->extractSnippet($resp, $vuln) : null,
        ];
    }

    // ─────────────────────────────────────────────────────────
    //  SIGNATURE DETECTION
    // ─────────────────────────────────────────────────────────

    private function hasSignature(string $body): ?string
    {
        $lower = mb_strtolower($body);
        foreach ($this->signatures as $sig) {
            if (str_contains($lower, mb_strtolower($sig))) {
                return $sig;
            }
        }
        return null;
    }

    private function extractSnippet(string $body, string $signature): string
    {
        $pos = mb_strpos(mb_strtolower($body), mb_strtolower($signature));
        if ($pos === false) return mb_substr($body, 0, 300);

        $start = max(0, $pos - 80);
        $len   = mb_strlen($signature) + 160;
        $snip  = mb_substr($body, $start, $len);

        if ($start > 0) $snip = '…' . $snip;
        if ($start + $len < mb_strlen($body)) $snip .= '…';

        return $snip;
    }

    // ─────────────────────────────────────────────────────────
    //  SCORE
    // ─────────────────────────────────────────────────────────

    private function calculateScore(int $vulnCount): int
    {
        if ($this->total === 0) return 100;
        $ratio = $vulnCount / $this->total;
        return max(0, min(100, (int)round(100 - ($ratio * 100))));
    }
}
