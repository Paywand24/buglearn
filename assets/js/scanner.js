(function() {
  'use strict';

  const targetUrl     = document.getElementById('targetUrl');
  const scanBtn       = document.getElementById('scanBtn');
  const clearBtn      = document.getElementById('clearBtn');
  const logOutput     = document.getElementById('logOutput');
  const statusDot     = document.getElementById('statusDot');
  const statusText    = document.getElementById('statusText');
  const progressWrap  = document.getElementById('progressWrap');
  const scanProgress  = document.getElementById('scanProgress');
  const paramPreview  = document.getElementById('paramPreview');
  const paramChips    = document.getElementById('paramChips');
  const summaryBody   = document.getElementById('summaryBody');
  const findingsWrap  = document.getElementById('findingsWrapper');
  const findingsBody  = document.getElementById('findingsBody');
  const findingCount  = document.getElementById('findingCount');
  const remedWrap     = document.getElementById('remediationWrapper');
  const remedBody     = document.getElementById('remediationBody');
  const copyLogBtn    = document.getElementById('copyLogBtn');
  const toggleAllBtn  = document.getElementById('toggleAll');
  const typeCheckboxes = document.querySelectorAll('input[name="scanType"]');
  const manualParamsWrap = document.getElementById('manualParamsWrap');
  const manualParamsInput = document.getElementById('manualParams');

  // ─── Extraction + alarm + report refs ───
  const alarmBanner   = document.getElementById('alarmBanner');
  const alarmText     = document.getElementById('alarmText');
  const extractWrap   = document.getElementById('extractionWrapper');
  const extractBody   = document.getElementById('extractionBody');
  const extractLog    = document.getElementById('extractLog');
  const extractSchema = document.getElementById('extractSchema');
  const extractTables = document.getElementById('extractTables');
  const extractData   = document.getElementById('extractData');
  const extractRows   = document.getElementById('extractRows');
  const extractCreds  = document.getElementById('extractCreds');
  const extractCredsBody = document.getElementById('extractCredsBody');
  const extractStatus = document.getElementById('extractStatus');
  const extractConfig = document.getElementById('extractConfig');
  const extractParam  = document.getElementById('extractParam');
  const extractDbType = document.getElementById('extractDbType');
  const extractMaxRows= document.getElementById('extractMaxRows');
  const startExtractBtn = document.getElementById('startExtractBtn');
  const downloadSqlBtn  = document.getElementById('downloadSqlBtn');
  const downloadCsvBtn  = document.getElementById('downloadCsvBtn');
  const extractRowCount = document.getElementById('extractRowCount');
  const reportWrapper = document.getElementById('reportWrapper');
  const downloadBtn   = document.getElementById('downloadReportBtn');
  let lastExtractData = null;

  // ─── Test Modal refs ───
  const testModal    = document.getElementById('testModal');
  const testTitle    = document.getElementById('testModalTitle');
  const testBody     = document.getElementById('testModalBody');
  const testPayload  = document.getElementById('testPayloadInput');
  const testRunBtn   = document.getElementById('testRunBtn');
  const testResult   = document.getElementById('testResult');
  const testResultBody = document.getElementById('testResultBody');
  const testModalClose = document.getElementById('testModalClose');
  const testModalCloseBtn = document.getElementById('testModalCloseBtn');

  let isScanning = false;
  let logBuffer  = [];
  let scanTimerInterval = null;
  let scanStartTime = 0;
  let scanAbortController = null;

  const scanTimerEl   = document.getElementById('scanTimer');
  const scanSpeedEl   = document.getElementById('scanSpeed');
  const cancelScanBtn = document.getElementById('cancelScanBtn');

  function esc(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  function formatTime(ms) {
    const s = Math.floor(ms / 1000);
    if (s < 60) return s + 's';
    const m = Math.floor(s / 60);
    const rs = s % 60;
    return m + 'm ' + rs + 's';
  }

  function startScanTimer() {
    scanStartTime = Date.now();
    scanTimerEl.classList.remove('hidden');
    scanSpeedEl.classList.remove('hidden');
    cancelScanBtn.classList.remove('hidden');
    cancelScanBtn.disabled = false;
    cancelScanBtn.textContent = 'Stop';
    scanTimerEl.textContent = '0s';
    scanSpeedEl.textContent = '';
    scanTimerInterval = setInterval(() => {
      const elapsed = Date.now() - scanStartTime;
      scanTimerEl.textContent = formatTime(elapsed);
      // Show speed estimate based on progress
      const pct = parseInt(scanProgress.style.width) || 0;
      if (pct > 5 && elapsed > 3000) {
        const estTotal = (elapsed / pct) * 100;
        const remaining = Math.max(0, estTotal - elapsed);
        scanSpeedEl.textContent = remaining > 1000 ? `~${formatTime(remaining)} left` : 'finishing...';
      }
      // Stuck detection: if >30s with no progress change
      if (elapsed > 30000 && pct < 10) {
        scanSpeedEl.textContent = 'Server slow...';
        scanSpeedEl.className = 'hidden text-[.55rem] font-mono text-amber-400';
        scanSpeedEl.classList.remove('hidden');
      }
    }, 1000);
  }

  function stopScanTimer() {
    if (scanTimerInterval) { clearInterval(scanTimerInterval); scanTimerInterval = null; }
    cancelScanBtn.classList.add('hidden');
  }

  function resetScanTimer() {
    stopScanTimer();
    scanTimerEl.classList.add('hidden');
    scanSpeedEl.classList.add('hidden');
    scanTimerEl.textContent = '0s';
    scanSpeedEl.textContent = '';
  }

  function timestamp() {
    return new Date().toLocaleTimeString('en-US', { hour12: false });
  }

  function delay(ms) {
    return new Promise(r => setTimeout(r, ms));
  }

  function log(level, text) {
    const cls = ({error:'err',ok:'ok',warn:'warn',info:'info'})[level] || '';
    const line = document.createElement('div');
    line.className = 'log-line';
    line.innerHTML = `<span class="ts">[${timestamp()}]</span> <span class="arrow">&gt;</span> <span class="${cls}">${text}</span>`;
    logOutput.appendChild(line);
    logBuffer.push(line.innerHTML);
    line.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }

  function setStatus(state, color) {
    statusDot.className = `pulse-dot bg-${color}`;
    statusText.textContent = state;
    // Add elapsed time to status text during active scan
    if (isScanning && scanStartTime > 0) {
      statusText.textContent = state + ' (' + formatTime(Date.now() - scanStartTime) + ')';
    }
  }

  function setProgress(pct) {
    scanProgress.style.width = pct + '%';
  }

  function clearOutput() {
    logOutput.innerHTML = '<div class="text-slate-700 text-[.7rem] p-3 text-center">&#9632; Enter a URL and click <strong class="text-slate-500">Start Scan</strong></div>';
    logBuffer = [];
    summaryBody.innerHTML = '<div class="text-center py-8 text-xs text-slate-600">Results will appear here after a scan.</div>';
    findingsWrap.classList.add('hidden');
    remedWrap.classList.add('hidden');
    paramPreview.classList.add('hidden');
    paramChips.innerHTML = '';
    setProgress(0);
    setStatus('Ready', 'slate-600');
    progressWrap.classList.add('hidden');
    alarmBanner.classList.add('hidden');
    extractWrap.classList.add('hidden');
    extractLog.innerHTML = '';
    extractSchema.classList.add('hidden');
    extractData.classList.add('hidden');
    extractCreds.classList.add('hidden');
    reportWrapper.classList.add('hidden');
  }

  copyLogBtn.addEventListener('click', async () => {
    const text = logBuffer.map(l => l.replace(/<[^>]+>/g, '')).join('\n');
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      copyLogBtn.textContent = 'Copied!';
      setTimeout(() => { copyLogBtn.textContent = 'Copy Log'; }, 1500);
    } catch {}
  });

  if (toggleAllBtn) {
    toggleAllBtn.addEventListener('click', () => {
      const allChecked = Array.from(typeCheckboxes).every(cb => cb.checked);
      typeCheckboxes.forEach(cb => { cb.checked = !allChecked; });
      toggleAllBtn.textContent = allChecked ? 'Select All' : 'Deselect All';
    });
  }

  // ─── Quick-fill param chips ───
  document.querySelectorAll('.quick-param').forEach(btn => {
    btn.addEventListener('click', () => {
      if (manualParamsInput) {
        manualParamsInput.value = btn.getAttribute('data-params');
        manualParamsInput.dispatchEvent(new Event('input'));
        scanBtn.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    });
  });

  const scanBtnManual = document.getElementById('scanBtnManual');
  if (scanBtnManual) {
    scanBtnManual.addEventListener('click', () => {
      if (manualParamsInput && manualParamsInput.value.trim()) {
        manualParamsInput.dispatchEvent(new Event('input'));
      }
      runScan();
    });
  }

  function sevClass(s) {
    return {critical:'severity-critical',high:'severity-critical',medium:'severity-medium',low:'severity-low',info:'severity-info'}[s]||'severity-info';
  }
  function sevLabel(s) {
    return {critical:'CRITICAL',high:'HIGH',medium:'MEDIUM',low:'LOW',info:'INFO'}[s]||'INFO';
  }
  function sevColor(s) {
    return {critical:'text-red-400',high:'text-red-400',medium:'text-orange-400',low:'text-cyan-400',info:'text-slate-500'}[s]||'text-slate-500';
  }

  function parseUrlPreview(url) {
    try {
      const u = new URL(url);
      const p = {};
      u.searchParams.forEach((v,k) => { p[k] = v; });
      return { host: u.host, path: u.pathname, params: p, count: Object.keys(p).length };
    } catch { return null; }
  }

  function parseQueryString(qs) {
    const p = {};
    if (!qs) return p;
    qs.split('&').forEach(pair => {
      const [k, v] = pair.split('=');
      if (k) p[decodeURIComponent(k.trim())] = v ? decodeURIComponent(v.trim()) : '';
    });
    return p;
  }

  function updateParamPreview(urlParams, manualParams) {
    const merged = { ...urlParams, ...manualParams };
    const keys = Object.keys(merged);
    if (keys.length > 0) {
      paramPreview.classList.remove('hidden');
      paramChips.innerHTML = '';
      keys.forEach(k => {
        const chip = document.createElement('span');
        chip.className = 'param-chip';
        chip.innerHTML = `${esc(k)} <span class="val">=</span> <span class="val">${esc(merged[k])}</span>`;
        paramChips.appendChild(chip);
      });
    } else {
      paramPreview.classList.add('hidden');
    }
  }

  function showHideManualParams(url) {
    if (!manualParamsWrap) return;
    const parsed = parseUrlPreview(url);
    if (parsed && parsed.count > 0) {
      manualParamsWrap.classList.add('hidden');
    } else if (url.trim() && !parsed) {
      manualParamsWrap.classList.remove('hidden');
    } else if (parsed && parsed.count === 0) {
      manualParamsWrap.classList.remove('hidden');
    } else {
      manualParamsWrap.classList.add('hidden');
    }
  }

  // ─── Test Modal ───

  function openTestModal(finding) {
    if (!testModal) return;
    testTitle.textContent = 'Test: ' + finding.title;

    // Build context body
    const vulnExamples = {
      'SQL Injection': {
        desc: 'This test simulates sending a malicious SQL query to the server. If the input is not sanitised, the database executes the injected SQL.',
        defaultPayload: finding.param + "=' OR '1'='1",
        simulate: function(param, payload) {
          const hasSql = /'|UNION|OR\s+1\s*=\s*1|--/.test(payload);
          return {
            success: hasSql,
            output: hasSql
              ? 'HTTP 200 OK<br>Response body contains SQL error: <span class="err">"You have an error in your SQL syntax"</span><br>Rows returned: 42 (expected 1)<br>Database fingerprint: MySQL 8.0.33'
              : 'HTTP 200 OK<br>Response normal. No SQL errors detected.',
          };
        }
      },
      'Cross-Site Scripting (XSS)': {
        desc: 'This test simulates injecting a script payload into the page. If the application reflects it without encoding, the script executes in the browser.',
        defaultPayload: '<script>alert(document.cookie)</script>',
        simulate: function(param, payload) {
          const hasXss = /<script|<img.*onerror|<svg.*onload|javascript:/i.test(payload);
          return {
            success: hasXss,
            output: hasXss
              ? 'HTTP 200 OK<br>Payload reflected unencoded in <span class="text-white">&lt;div class="result"&gt;' + esc(payload) + '&lt;/div&gt;</span><br><span class="warn">&#9888; Script executes in victim browser. Session cookie: PHPSESSID=abc123</span>'
              : 'HTTP 200 OK<br>Payload encoded or stripped. No XSS reflection detected.',
          };
        }
      },
      'Local & Remote File Inclusion (LFI/RFI)': {
        desc: 'This test simulates a path traversal attack. If the application includes files dynamically, the server may read arbitrary files.',
        defaultPayload: '../../../etc/passwd',
        simulate: function(param, payload) {
          const hasLfi = /\.\.\/|\.\.%2f|php:\/\//i.test(payload);
          return {
            success: hasLfi,
            output: hasLfi
              ? 'HTTP 200 OK<br>File contents returned:<br><span class="text-white">root:x:0:0:root:/root:/bin/bash<br>daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin<br>www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin</span>'
              : 'HTTP 200 OK<br>File not found or inclusion blocked.',
          };
        }
      },
      'Server-Side Template Injection (SSTI)': {
        desc: 'This test simulates injecting template directives. If the server evaluates them, an attacker can execute code on the server.',
        defaultPayload: '{{7*7}}',
        simulate: function(param, payload) {
          const hasSsti = /\{\{|\$\{|#\{|<%/i.test(payload);
          return {
            success: hasSsti,
            output: hasSsti
              ? 'HTTP 200 OK<br>Template engine evaluated input.<br>Input <span class="text-white">' + esc(payload) + '</span> rendered as <span class="text-white">49</span><br><span class="warn">&#9888; Server-side code execution confirmed.</span>'
              : 'HTTP 200 OK<br>Template syntax not evaluated. Output is literal string.',
          };
        }
      },
      'Command Injection': {
        desc: 'This test simulates injecting shell commands. If the application passes input to exec/system, the OS executes the injected command.',
        defaultPayload: '; whoami',
        simulate: function(param, payload) {
          const hasCmd = /;|\||`|\$\(/i.test(payload);
          return {
            success: hasCmd,
            output: hasCmd
              ? 'HTTP 200 OK<br>Command output detected in response:<br><span class="text-white">www-data</span><br><span class="warn">&#9888; Server-side command execution confirmed.</span>'
              : 'HTTP 200 OK<br>No command output in response.',
          };
        }
      },
      'Open Redirect': {
        desc: 'This test simulates injecting an external URL. If the application redirects without validation, attackers can use it for phishing.',
        defaultPayload: 'https://evil.com',
        simulate: function(param, payload) {
          const hasRedirect = /https?:\/\/|\/\//i.test(payload);
          return {
            success: hasRedirect,
            output: hasRedirect
              ? 'HTTP 302 Found<br>Location: <span class="text-white">' + esc(payload) + '</span><br><span class="warn">&#9888; Unvalidated redirect — user forwarded to external site.</span>'
              : 'HTTP 200 OK<br>No redirect header detected.',
          };
        }
      },
    };

    // Determine vuln type from finding title
    let example = null;
    for (const [key, val] of Object.entries(vulnExamples)) {
      if (finding.title.includes(key) || finding.type.includes(key)) {
        example = val;
        break;
      }
    }
    if (!example) example = vulnExamples['SQL Injection'];

    // Store finding for the Run Test button
    testModal._finding = finding;
    testModal._example = example;

    testBody.innerHTML = `
      <div class="text-[.72rem] text-slate-400 leading-relaxed">
        <div class="flex items-center gap-2 mb-2">
          <span class="badge ${sevColor(finding.severity)} border border-current/30 bg-transparent">${sevLabel(finding.severity)}</span>
          <span class="text-white text-xs font-bold">${esc(finding.type)}</span>
        </div>
        <p>${finding.desc}</p>
        <div class="mt-2 bg-[#090909] rounded-lg p-3 text-[.65rem]">
          <span class="text-slate-500">Parameter:</span> <span class="text-white">${esc(finding.param)}</span><br>
          <span class="text-slate-500">Simulated evidence:</span> <span class="text-[#22c55e]">${finding.evidence}</span>
        </div>
        <p class="mt-2 text-slate-500">${example.desc}</p>
      </div>
    `;

    testPayload.value = example.defaultPayload;
    testResult.classList.add('hidden');
    testModal.classList.remove('hidden');
    testModal.classList.add('flex');
  }

  function closeTestModal() {
    if (!testModal) return;
    testModal.classList.add('hidden');
    testModal.classList.remove('flex');
    testResult.classList.add('hidden');
  }

  if (testModalClose) testModalClose.addEventListener('click', closeTestModal);
  if (testModalCloseBtn) testModalCloseBtn.addEventListener('click', closeTestModal);

  if (testRunBtn) {
    testRunBtn.addEventListener('click', () => {
      if (!testModal._finding || !testModal._example) return;
      const finding = testModal._finding;
      const example = testModal._example;
      const payload = testPayload.value.trim();

      const result = example.simulate(finding.param, payload);

      testResult.classList.remove('hidden');
      if (result.success) {
        testResultBody.innerHTML = `
          <div class="mb-2"><span class="ok">&#10003; Payload triggered a response</span></div>
          ${result.output}
          <div class="mt-3 pt-2 border-t border-[#121212] text-[.6rem] text-slate-600">
            This is a simulated result. A real test would send the payload to the actual server.
          </div>
        `;
      } else {
        testResultBody.innerHTML = `
          <div class="mb-2"><span class="info">&#9632; Payload did not trigger</span></div>
          ${result.output}
          <div class="mt-3 pt-2 border-t border-[#121212] text-[.6rem] text-slate-600">
            Try a different payload pattern for this vulnerability type.
          </div>
        `;
      }
    });
  }

  // ─── Render Finding Cards (premium cyberpunk with CVSS, code blocks, copy) ───
  function renderFindings(findings) {
    if (!findings || findings.length === 0) {
      findingsWrap.classList.remove('hidden');
      findingCount.textContent = '0 issues';
      findingsBody.innerHTML = '<div class="text-slate-500 text-[.7rem] text-center py-6">No vulnerabilities detected.</div>';
      return;
    }

    findingsWrap.classList.remove('hidden');
    findingCount.textContent = `${findings.length} issue${findings.length !== 1 ? 's' : ''}`;

    // ── CVSS helpers: cyberpunk palette ──
    function cvssColor(score) {
      if (score >= 9.0) return 'text-red-400 bg-red-500/10 border-red-500/20';
      if (score >= 7.0) return 'text-red-400 bg-red-500/10 border-red-500/20';
      if (score >= 4.0) return 'text-orange-400 bg-orange-500/10 border-orange-500/20';
      return 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20';
    }
    function cvssLevel(score) {
      if (score >= 9.0) return 'Critical';
      if (score >= 7.0) return 'High';
      if (score >= 4.0) return 'Medium';
      return 'Low';
    }

    // Severity badge: cyberpunk palette (Critical/High → neon-red, Medium → orange, Low → cyan)
    function sevBadgeColor(s) {
      if (s === 'critical' || s === 'high') return 'bg-red-500/10 text-red-400 border border-red-500/20';
      if (s === 'medium') return 'bg-orange-500/10 text-orange-400 border border-orange-500/20';
      if (s === 'low') return 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20';
      return 'bg-slate-500/10 text-slate-400 border border-slate-500/20';
    }

    function attrEsc(js) {
      return esc(JSON.stringify(js)).replace(/'/g, '&#39;');
    }

    // ── Impact tag helpers ──
    function impactTag(impact) {
      if (!impact) return '';
      const score = impact.impactScore || 0;
      const color = score >= 8 ? 'text-red-400 bg-red-500/10 border-red-500/20'
        : score >= 5 ? 'text-orange-400 bg-orange-500/10 border-orange-500/20'
        : 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20';
      const tags = [];
      if (impact.canDropDatabase) tags.push('DROP DB');
      if (impact.canDropWebsite) tags.push('DEFACE');
      if (impact.canExtractData) tags.push('EXFIL');
      if (impact.canExecCode) tags.push('RCE');
      if (impact.canPrivEscalate) tags.push('PRIVESC');
      return tags.length ? tags.map(t =>
        `<span class="inline-block text-[.45rem] font-bold uppercase tracking-wider ${color} border rounded px-1.5 py-[1px] leading-tight">${t}</span>`
      ).join(' ') : '';
    }

    findingsBody.innerHTML = findings.map((f, idx) => {
      const cvss = f.cvssScore || 0;
      const cvssCls = cvssColor(cvss);
      const cveLabel = f.cwe || 'N/A';
      const owaspLabel = f.owasp || 'N/A';
      const codeLang = f.secureCode && f.secureCode.language ? f.secureCode.language : '';
      const codeStr = f.secureCode && f.secureCode.code ? f.secureCode.code : '';
      const httpReq = f.httpRequest ? esc(f.httpRequest).replace(/\n/g, '<br>') : 'No request data.';
      const httpRes = f.httpResponse ? esc(f.httpResponse).replace(/\n/g, '<br>') : 'No response data.';
      const httpAn = f.httpAnalysis ? esc(f.httpAnalysis) : 'No analysis available.';
      const sevBadge = sevBadgeColor(f.severity);
      const impactHtml = impactTag(f.impact);

      return `
      <div class="finding-card ${sevClass(f.severity)} finding-card-clickable" data-index="${idx}">
        <!-- ── Header row ── -->
        <div class="flex items-start justify-between gap-2 mb-2 cursor-pointer" onclick="document.querySelector('[data-index=\\'${idx}\\']').classList.toggle('expanded')">
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2 mb-0.5">
              <span class="text-xs font-bold text-white truncate">${esc(f.title)}</span>
            </div>
            <div class="text-[.65rem] text-slate-500 leading-tight">${f.desc}</div>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <div class="cvss-badge ${cvssCls} text-center min-w-[3.2rem]">
              <div class="cvss-score">${cvss.toFixed(1)}</div>
              <div class="cvss-label">${cvssLevel(cvss)}</div>
            </div>
            <span class="badge ${sevBadge}">${sevLabel(f.severity)}</span>
          </div>
        </div>

        <!-- ── Classification + impact tags ── -->
        <div class="flex flex-wrap items-center gap-1.5 mb-2">
          <span class="tag-cwe">${cveLabel}</span>
          <span class="tag-owasp">${owaspLabel}</span>
          <span class="text-[.6rem] text-slate-600">&middot;</span>
          <span class="text-[.6rem] text-slate-500"><span class="text-slate-600">Param:</span> <span class="text-white">${esc(f.param)}</span></span>
          ${impactHtml ? '<span class="text-[.6rem] text-slate-600">&middot;</span> ' + impactHtml : ''}
        </div>

        <!-- ── Evidence line ── -->
        <div class="text-[.62rem] text-slate-500 mb-2 leading-relaxed">
          <span class="text-[#22c55e]">Evidence:</span> ${f.evidence}
        </div>

        <!-- ── Expandable detail section ── -->
        <div class="finding-detail mt-2 pt-2 border-t border-[#1e293b]">
          <div class="finding-tabs flex gap-1 mb-3">
            <button class="finding-tab active bg-[#1e293b] text-slate-300" data-tab="http-req-${idx}">HTTP Request</button>
            <button class="finding-tab bg-transparent text-slate-500" data-tab="http-res-${idx}">HTTP Response</button>
            <button class="finding-tab bg-transparent text-slate-500" data-tab="analysis-${idx}">Analysis</button>
          </div>

          <div class="finding-tab-content block" id="http-req-${idx}">
            <pre class="code-block">${httpReq}</pre>
          </div>

          <div class="finding-tab-content hidden" id="http-res-${idx}">
            <pre class="code-block">${httpRes}</pre>
          </div>

          <div class="finding-tab-content hidden" id="analysis-${idx}">
            <div class="bg-[#0a0a0a] border border-[#1a1a1a] rounded-lg p-3 text-[.68rem] text-slate-400 leading-relaxed">
              ${httpAn}
            </div>
          </div>

          <!-- ── Secure Code Block ── -->
          ${codeStr ? `
          <div class="mt-3">
            <div class="flex items-center justify-between mb-1.5">
              <span class="text-[.6rem] text-[#06b6d4] uppercase tracking-wider font-bold">Secure Implementation</span>
              <button class="copy-code-btn text-[.5rem] text-slate-500 hover:text-[#22c55e] bg-[#090909] border border-[#1a1a1a] rounded-md px-2.5 py-1 transition-colors font-semibold" data-code="${esc(codeStr)}">&#128203; Copy</button>
            </div>
            <pre class="bg-[#050505] border border-[#1a1a1a] rounded-lg p-3 overflow-x-auto"><code class="font-mono text-xs text-[#22c55e] leading-relaxed">${esc(codeStr)}</code></pre>
          </div>` : ''}

          <!-- ── How to Test (self-test instructions) ── -->
          ${(f.howToTest && f.howToTest.length > 0) ? `
          <div class="mt-3 bg-[#0f172a] border border-[#22c55e30] rounded-lg p-3">
            <div class="flex items-center gap-1.5 mb-2">
              <span class="text-[.6rem] text-[#22c55e] uppercase tracking-wider font-bold">&#128161; How to Test This Yourself</span>
              <button class="copy-howto-btn text-[.5rem] text-slate-500 hover:text-[#22c55e] bg-[#090909] border border-[#1a1a1a] rounded px-2 py-0.5 transition-colors" data-steps="${esc(f.howToTest.join('\n'))}">&#128203; Copy All</button>
            </div>
            <ol class="space-y-1.5">
              ${f.howToTest.map((step, si) => `<li class="flex items-start gap-2 text-[.68rem] text-slate-400 leading-relaxed"><span class="text-[#22c55e] font-bold shrink-0 mt-0.5">${si+1}.</span> <span>${step}</span></li>`).join('')}
            </ol>
          </div>` : ''}

          <!-- ── Test button ── -->
          <button class="test-this-btn mt-3 bg-[#06b6d4]/15 border border-[#06b6d4]/40 text-[#06b6d4] text-[.68rem] font-bold px-4 py-2 rounded-lg hover:bg-[#06b6d4]/25 transition-all w-full" data-finding='${attrEsc(f)}'>
            &#9654; Test This Vulnerability
          </button>
        </div>
      </div>`;
    }).join('');

    // ── Tab swapping ──
    findingsBody.querySelectorAll('.finding-tab').forEach(tab => {
      tab.addEventListener('click', (e) => {
        e.stopPropagation();
        const targetId = tab.dataset.tab;
        const parent = tab.closest('.finding-detail');
        parent.querySelectorAll('.finding-tab').forEach(t => {
          t.classList.remove('active', 'bg-[#1e293b]', 'text-slate-300');
          t.classList.add('bg-transparent', 'text-slate-500');
        });
        tab.classList.add('active', 'bg-[#1e293b]', 'text-slate-300');
        tab.classList.remove('bg-transparent', 'text-slate-500');
        parent.querySelectorAll('.finding-tab-content').forEach(c => c.classList.add('hidden'));
        const target = document.getElementById(targetId);
        if (target) target.classList.remove('hidden');
      });
    });

    // Click to expand findings
    findingsBody.querySelectorAll('.finding-card-clickable').forEach(card => {
      card.addEventListener('click', (e) => {
        if (e.target.closest('.test-this-btn') || e.target.closest('.badge') || e.target.closest('.finding-tab') || e.target.closest('.cvss-badge')) return;
        card.classList.toggle('expanded');
      });
    });

    // Test This buttons
    findingsBody.querySelectorAll('.test-this-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        try {
          const finding = JSON.parse(btn.getAttribute('data-finding'));
          openTestModal(finding);
        } catch (err) {
          log('error', 'Could not parse finding data for test modal.');
        }
      });
    });

    // Copy-code buttons
    findingsBody.querySelectorAll('.copy-code-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        try {
          await navigator.clipboard.writeText(btn.dataset.code);
          btn.textContent = '\u2713 Copied';
          setTimeout(() => { btn.textContent = '\u{1F4CB} Copy'; }, 1500);
        } catch {}
      });
    });

    // Copy how-to-test steps
    findingsBody.querySelectorAll('.copy-howto-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        try {
          const steps = btn.dataset.steps.replace(/\\n/g, '\n').replace(/<[^>]+>/g, '');
          await navigator.clipboard.writeText(steps);
          btn.textContent = '\u2713 Copied!';
          setTimeout(() => { btn.textContent = '\u{1F4CB} Copy All'; }, 1500);
        } catch {}
      });
    });

    // Stagger fade-in
    findingsBody.querySelectorAll('.finding-card-clickable').forEach((el, i) => {
      setTimeout(() => el.classList.add('visible'), i * 100);
    });
  }

  // ─── Database Extraction Engine (real API) ───
  async function runDatabaseExtraction(data) {
    extractWrap.classList.remove('hidden');
    extractStatus.textContent = 'Ready';
    extractLog.innerHTML = '';
    extractSchema.classList.add('hidden');
    extractData.classList.add('hidden');
    extractCreds.classList.add('hidden');
    downloadSqlBtn.classList.add('hidden');
    downloadCsvBtn.classList.add('hidden');
    lastExtractData = null;

    function elog(level, text) {
      const cls = ({ok:'ok',info:'info',warn:'warn',err:'err'})[level]||'';
      const div = document.createElement('div');
      div.className = 'extract-line';
      div.innerHTML = `<span class="ts">[${new Date().toLocaleTimeString()}]</span> <span class="${cls}">${text}</span>`;
      extractLog.appendChild(div);
    }

    // Auto-fill extraction param from scan results
    if (data && data.summary && data.summary.affectedParams && data.summary.affectedParams.length > 0) {
      extractParam.value = data.summary.affectedParams[0];
    }

    elog('info', 'Database extraction ready. Configure parameters above and click <span class="text-[#22c55e]">Extract Database</span>.');
  }

  // ─── Real DB Extract via API ───
  if (startExtractBtn) {
    startExtractBtn.addEventListener('click', async () => {
      const currentUrl = targetUrl.value.trim();
      const param = extractParam.value.trim();
      const dbType = extractDbType.value;
      const maxRows = parseInt(extractMaxRows.value) || 500;

      if (!currentUrl) { elog2('error', 'Enter a target URL first.'); return; }
      if (!param) { elog2('error', 'Enter a parameter name to extract from.'); return; }

      startExtractBtn.disabled = true;
      startExtractBtn.textContent = 'Extracting\u2026';
      extractStatus.textContent = 'Extracting\u2026';
      extractLog.innerHTML = '';
      extractSchema.classList.add('hidden');
      extractData.classList.add('hidden');
      extractCreds.classList.add('hidden');
      downloadSqlBtn.classList.add('hidden');
      downloadCsvBtn.classList.add('hidden');

      function elog2(level, text) {
        const cls = ({ok:'ok',info:'info',warn:'warn',err:'err'})[level]||'';
        const div = document.createElement('div');
        div.className = 'extract-line';
        div.innerHTML = `<span class="ts">[${new Date().toLocaleTimeString()}]</span> <span class="${cls}">${text}</span>`;
        extractLog.appendChild(div);
        div.scrollIntoView({ behavior: 'smooth', block: 'end' });
      }

      elog2('warn', '--- Initiating database extraction ---');
      elog2('info', 'Target: <span class="text-white">' + esc(currentUrl) + '</span>');
      elog2('info', 'Parameter: <span class="text-[#22c55e]">' + esc(param) + '</span>');

      try {
        const res = await fetch((window.BASE_URL || '/bugfond') + '/api/dbextract.php', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: currentUrl, param, dbType, maxRows }),
        });
        const result = await res.json();

        if (!result.success) {
          elog2('error', 'Extraction failed: ' + esc(result.error || 'Unknown error'));
          startExtractBtn.disabled = false;
          startExtractBtn.textContent = '\u25b6 Extract Database';
          extractStatus.textContent = 'Failed';
          return;
        }

        // Render logs
        if (result.logs) {
          for (const l of result.logs) {
            elog2(l.level, l.message);
          }
        }

        lastExtractData = result;

        // Render schema
        if (result.tables && result.tables.length > 0) {
          extractSchema.classList.remove('hidden');
          extractTables.innerHTML = result.tables.map(t => `
            <div class="table-card flex items-center justify-between">
              <div>
                <span class="tname">${esc(t.name)}</span>
                <div class="tcol">${esc(t.columns.join(', '))}</div>
              </div>
              <span class="text-[.6rem] text-slate-600">${t.rowCount} rows</span>
            </div>
          `).join('');

          // Render rows from all tables
          extractData.classList.remove('hidden');
          let allRows = '';
          let totalRows = 0;
          for (const t of result.tables) {
            if (t.rows && t.rows.length > 0) {
              allRows += `<div class="text-[.6rem] text-[#22c55e] font-bold mt-3 mb-1">${esc(t.name)} (${t.rows.length} rows)</div>`;
              for (const row of t.rows) {
                totalRows++;
                const cells = Object.entries(row).map(([k, v]) =>
                  `<span class="text-slate-600">${esc(k)}:</span> <span class="text-white">${esc(String(v))}</span>`
                ).join(' <span class="text-slate-700">|</span> ');
                allRows += `<div class="data-row text-[.58rem] mb-0.5">${cells}</div>`;
              }
            }
          }
          extractRows.innerHTML = allRows || '<div class="text-slate-600">No row data extracted.</div>';
          extractRowCount.textContent = totalRows + ' total rows from ' + result.tables.length + ' tables';

          // Show credential alerts for tables that look like user/credential tables
          const credTables = result.tables.filter(t =>
            /user|admin|account|login|member|staff|employee|auth/i.test(t.name)
          );
          if (credTables.length > 0) {
            extractCreds.classList.remove('hidden');
            let credHtml = '';
            for (const ct of credTables) {
              if (ct.rows && ct.rows.length > 0) {
                credHtml += `<div class="text-[.6rem] text-amber-300 font-bold mb-1">Table: ${esc(ct.name)}</div>`;
                for (const row of ct.rows.slice(0, 10)) {
                  const userVal = row.username || row.user || row.login || row.email || Object.values(row)[0] || '?';
                  const passVal = row.password || row.password_hash || row.pass || row.hash || Object.values(row)[1] || '?';
                  credHtml += `<div class="flex items-center gap-2 mb-0.5"><span class="text-white font-bold">${esc(String(userVal))}</span><span class="text-slate-500">/</span><span class="text-amber-300 text-[.55rem] break-all">${esc(String(passVal))}</span></div>`;
                }
              }
            }
            extractCredsBody.innerHTML = credHtml + '<div class="mt-2 pt-2 border-t border-amber-500/20 text-[.6rem] text-amber-400">&#9888; Extracted credentials can be cracked offline. Handle with extreme care.</div>';
          }

          // Show download buttons
          downloadSqlBtn.classList.remove('hidden');
          downloadCsvBtn.classList.remove('hidden');
        }

        extractStatus.textContent = 'Complete';
        startExtractBtn.disabled = false;
        startExtractBtn.textContent = '\u25b6 Extract Database';

      } catch (err) {
        elog2('error', 'Request failed: ' + esc(err.message));
        extractStatus.textContent = 'Error';
        startExtractBtn.disabled = false;
        startExtractBtn.textContent = '\u25b6 Extract Database';
      }
    });
  }

  // ─── Download SQL Dump ───
  if (downloadSqlBtn) {
    downloadSqlBtn.addEventListener('click', () => {
      if (!lastExtractData || !lastExtractData.sqlDump) return;
      const blob = new Blob([lastExtractData.sqlDump], { type: 'application/sql;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'bugfond-db-dump-' + new Date().toISOString().slice(0, 10) + '.sql';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(a.href);
      elog2('ok', 'SQL dump downloaded: ' + a.download);
    });
  }

  // ─── Download CSV ───
  if (downloadCsvBtn) {
    downloadCsvBtn.addEventListener('click', () => {
      if (!lastExtractData || !lastExtractData.tables) return;
      let csv = '';
      for (const t of lastExtractData.tables) {
        if (!t.rows || t.rows.length === 0) continue;
        csv += '# Table: ' + t.name + '\n';
        csv += t.columns.join(',') + '\n';
        for (const row of t.rows) {
          csv += t.columns.map(c => {
            const val = String(row[c] ?? '');
            return val.includes(',') || val.includes('"') || val.includes('\n')
              ? '"' + val.replace(/"/g, '""') + '"' : val;
          }).join(',') + '\n';
        }
        csv += '\n';
      }
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'bugfond-db-dump-' + new Date().toISOString().slice(0, 10) + '.csv';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(a.href);
    });
  }

  function elog2(level, text) {
    if (!extractLog) return;
    const cls = ({ok:'ok',info:'info',warn:'warn',err:'err'})[level]||'';
    const div = document.createElement('div');
    div.className = 'extract-line';
    div.innerHTML = `<span class="ts">[${new Date().toLocaleTimeString()}]</span> <span class="${cls}">${text}</span>`;
    extractLog.appendChild(div);
  }

  // ─── Download Security Report ───
  function downloadReport(data, allParams, manualRaw) {
    const findings = data.findings || [];
    const s = data.summary || {};
    const tgt = data.target || {};

    const lines = [];
    lines.push('================================================================================');
    lines.push('  BugFond Security Scan Report');
    lines.push('  Generated: ' + new Date().toISOString());
    lines.push('  Mode: Real HTTP Scan');
    lines.push('================================================================================');
    lines.push('');
    lines.push('TARGET INFORMATION');
    lines.push('  Host:       ' + (tgt.host || 'unknown'));
    lines.push('  Path:       ' + (tgt.path || '/'));
    lines.push('  Parameters: ' + (tgt.paramCount || 0));
    lines.push('');
    lines.push('SCANNED PARAMETERS:');
    Object.entries(allParams || {}).forEach(([k, v]) => {
      lines.push('  ' + k + ' = ' + v);
    });
    if (manualRaw) lines.push('  (manual: ' + manualRaw + ')');
    lines.push('');
    lines.push('SUMMARY:');
    lines.push('  Vulnerabilities: ' + s.vulnerabilities);
    lines.push('  Highest Severity: ' + (s.highestSeverity || 'none').toUpperCase());
    lines.push('  Affected Params: ' + (s.affectedParams || []).join(', ') || 'none');
    lines.push('');
    lines.push('DETAILED FINDINGS:');
    lines.push('');
    if (findings.length === 0) {
      lines.push('  No vulnerabilities detected.');
    } else {
      findings.forEach((f, i) => {
        lines.push('  [' + (i + 1) + '] ' + f.title);
        lines.push('      Severity:   ' + (f.severity || 'info').toUpperCase());
        lines.push('      Type:       ' + (f.type || 'unknown'));
        lines.push('      Parameter:  ' + (f.param || 'unknown'));
        lines.push('      Description: ' + (f.desc || ''));
        lines.push('      Evidence:   ' + (f.evidence || ''));
        lines.push('');
      });
    }
    lines.push('REMEDIATION:');
    if (data.remediation) {
      Object.entries(data.remediation).forEach(([k, v]) => {
        lines.push('  * ' + k + ': ' + v);
      });
    }
    lines.push('');
    lines.push('================================================================================');
    lines.push('  BugFond - Educational Security Platform (simulated scanner)');
    lines.push('  This report is for educational purposes only.');
    lines.push('================================================================================');

    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'bugfond-report-' + new Date().toISOString().slice(0, 10) + '.txt';
    a.click();
    URL.revokeObjectURL(a.href);
    log('ok', 'Report downloaded: <span class="text-white">' + a.download + '</span>');
  }

  // ─── Main Scan ───
  async function runScan() {
    if (isScanning) return;

    // Guard #1: URL can't be empty
    const url = targetUrl.value.trim();
    if (!url) {
      log('error', 'Please enter a URL.');
      return;
    }

    // Guard #2: must have protocol
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      log('error', 'URL must begin with <strong class="text-white">http://</strong> or <strong class="text-white">https://</strong>.');
      return;
    }

    // Guard #3: URL must parse
    const parsed = parseUrlPreview(url);
    if (!parsed) {
      log('error', 'Invalid URL format.');
      return;
    }

    // Extract manual params + merge
    const manualRaw = manualParamsInput ? manualParamsInput.value.trim() : '';
    const manualParams = parseQueryString(manualRaw);
    const allParams = {};
    if (parsed.params) Object.assign(allParams, parsed.params);
    if (manualParams) Object.assign(allParams, manualParams);
    const hasParams = Object.keys(allParams).length > 0;

    // Guard #4: neither URL query string nor manual params — graceful bypass
    if (!hasParams) {
      clearOutput();
      progressWrap.classList.remove('hidden');
      setProgress(100);
      setStatus('Idle', 'amber-400');
      log('warn', 'No params to scan — URL query string and manual field are both empty.');
      log('info', 'Enter params like <code class="text-white">id=1</code> in the manual field or add <code class="text-white">?id=1</code> to the URL.');
      findingsWrap.classList.remove('hidden');
      findingsBody.innerHTML = `
        <div class="bg-amber-500/10 text-amber-400 border border-amber-500/30 rounded-xl p-6 text-[.75rem] leading-relaxed flex items-start gap-4 shadow-lg shadow-amber-500/5">
          <div class="shrink-0 w-10 h-10 rounded-lg bg-amber-500/15 border border-amber-500/25 flex items-center justify-center text-amber-300 text-xl">&#9888;</div>
          <div class="flex-1">
            <strong class="text-amber-300 block mb-1.5 text-sm">No Parameters to Scan</strong>
            <p class="text-amber-400/80 mb-3">The target URL has no query string (<code class="bg-amber-500/10 text-white text-[.68rem] px-1.5 py-0.5 rounded">?key=value</code>) and the manual parameter input is empty. Most web applications accept parameters via URL query strings or POST form data.</p>
            <div class="flex flex-wrap gap-2">
              <span class="text-[.6rem] text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-3 py-1.5 font-semibold">Tip: Use the <strong>Manual Parameters</strong> field below to simulate form data</span>
              <span class="text-[.6rem] text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-3 py-1.5 font-semibold">Try: <code class="text-white">id=1</code> or <code class="text-white">username=admin&amp;password=test</code></span>
            </div>
          </div>
        </div>`;
      isScanning = false;
      scanBtn.disabled = false;
      scanBtn.textContent = 'Start Scan';
      return;
    }

    const selectedTypes = Array.from(typeCheckboxes)
      .filter(cb => cb.checked)
      .map(cb => cb.value);

    if (selectedTypes.length === 0) {
      log('error', 'Select at least one vulnerability type to scan for.');
      return;
    }

    isScanning = true;
    scanBtn.disabled = true;
    scanBtn.textContent = 'Scanning\u2026';
    clearOutput();
    progressWrap.classList.remove('hidden');
    findingsWrap.classList.add('hidden');
    remedWrap.classList.add('hidden');
    startScanTimer();

    updateParamPreview(parsed.params || {}, manualParams);

    setStatus('Analyzing Target', 'cyan-400');
    log('info', '=== BugFond Real Scanner ===');
    log('info', `Target: <span class="text-white">${esc(parsed.host)}${esc(parsed.path)}</span>`);
    log('info', `Parameters: <span class="text-white">${Object.keys(allParams).length}</span>`);
    log('info', `Scan types: <span class="text-[#06b6d4]">${selectedTypes.join(', ').toUpperCase()}</span>`);
    Object.entries(allParams).forEach(([k, v]) => {
      const t = /^\d+$/.test(v) ? 'Numeric' : 'String';
      log('info', `  &rarr; <span class="text-white">${esc(k)}</span> = <span class="text-[#22c55e]">${esc(v)}</span> (${t})`);
    });
    if (manualRaw) {
      log('info', `Manual params: <span class="text-amber-400">${esc(manualRaw)}</span>`);
    }

    await delay(400);
    setProgress(10);

    setStatus('Scanning', 'green-500');
    log('warn', '--- Sending payloads to engine ---');

    try {
      const res = await fetch((window.BASE_URL || '/bugfond') + '/api/scan.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url,
          types: selectedTypes,
          manualParams: manualRaw,
        }),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        throw new Error(errData?.error || `HTTP ${res.status}`);
      }

      let data;
      try {
        data = await res.json();
      } catch (parseErr) {
        resetScanTimer();
        log('error', 'Server returned an invalid response. The backend may have encountered a PHP error.');
        setStatus('Error', 'red-500');
        findingsWrap.classList.remove('hidden');
        findingsBody.innerHTML = `
          <div class="bg-amber-500/10 text-amber-400 border border-amber-500/30 rounded-lg p-4 text-[.75rem] leading-relaxed">
            <strong class="text-amber-300 block mb-1">&#9888; JSON Parse Error</strong>
            The scanner engine produced non-JSON output (likely a PHP warning or fatal error).
            Check that your URL is valid and that the server error log is clean.
            <div class="mt-2 text-[.6rem] text-amber-500/70">Raw error: ${esc(parseErr.message)}</div>
          </div>
        `;
        isScanning = false;
        scanBtn.disabled = false;
        scanBtn.textContent = 'Start Scan';
        return;
      }

      setProgress(70);

      // Check for error response from backend
      if (data.success === false) {
        resetScanTimer();
        log('error', `Server error: ${esc(data.error || 'Unknown error')}`);
        setStatus('Error', 'red-500');
        findingsWrap.classList.remove('hidden');
        findingsBody.innerHTML = `
          <div class="bg-red-500/10 text-red-400 border border-red-500/30 rounded-lg p-4 text-[.75rem] leading-relaxed">
            <strong class="text-red-300 block mb-1">&#9888; Scan Engine Error</strong>
            <div class="mt-1">${esc(data.error || 'The server returned an error response.')}</div>
          </div>
        `;
        isScanning = false;
        scanBtn.disabled = false;
        scanBtn.textContent = 'Start Scan';
        return;
      }

      const scanLogs = data.logs || [];
      for (let i = 0; i < scanLogs.length; i++) {
        const l = scanLogs[i];
        log(l.level, l.message);
        await delay(i < 20 ? 60 : 20);
      }

      setProgress(90);

      // Render findings with expand/test
      renderFindings(data.findings || []);

      // ── No-params notification card (premium cyberpunk alert) ──
      if (data.target && data.target.paramCount === 0) {
        findingsBody.innerHTML = `
          <div class="bg-amber-500/10 text-amber-400 border border-amber-500/30 rounded-xl p-6 text-[.75rem] leading-relaxed flex items-start gap-4 shadow-lg shadow-amber-500/5">
            <div class="shrink-0 w-10 h-10 rounded-lg bg-amber-500/15 border border-amber-500/25 flex items-center justify-center text-amber-300 text-xl">&#9888;</div>
            <div class="flex-1">
              <strong class="text-amber-300 block mb-1.5 text-sm">No Parameters Detected</strong>
              <p class="text-amber-400/80 mb-3">The target URL returned without any query variables (<code class="bg-amber-500/10 text-white text-[.68rem] px-1.5 py-0.5 rounded">?key=value</code>) in the address. Most dynamic web pages accept input through URL query strings or POST form data.</p>
              <div class="flex flex-wrap gap-2">
                <span class="text-[.6rem] text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-3 py-1.5 font-semibold">Tip: Use the <strong>Manual Parameters</strong> field below to define form inputs</span>
                <span class="text-[.6rem] text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-3 py-1.5 font-semibold">Try: <code class="text-white">id=1</code> or <code class="text-white">username=admin&amp;password=test</code></span>
              </div>
            </div>
          </div>`;
      }

      if (data.remediation) {
        remedWrap.classList.remove('hidden');
        const entries = Object.entries(data.remediation);
        remedBody.innerHTML = entries.map(([k, v]) => `
          <div class="mb-3">
            <span class="text-white font-bold text-sm">&#9656; ${esc(k)}</span>
            <p class="text-[.72rem] text-slate-400 mt-0.5">${esc(v)}</p>
          </div>
        `).join('');
      }

      const s = data.summary || {};
      const tgt = data.target || {};
      const affectedList = s.affectedParams || [];
      summaryBody.innerHTML = `
        <div class="space-y-3">
          <div class="flex items-center justify-between">
            <span class="text-slate-500">Target</span>
            <span class="text-white text-[.65rem] text-right max-w-[180px] truncate">${esc(tgt.host || 'unknown')}</span>
          </div>
          <div class="flex items-center justify-between">
            <span class="text-slate-500">Parameters</span>
            <span class="text-white">${tgt.paramCount || 0}</span>
          </div>
          <div class="flex items-center justify-between">
            <span class="text-slate-500">Vulnerabilities</span>
            <span class="text-red-400 font-bold">${s.vulnerabilities || 0}</span>
          </div>
          <div class="flex items-center justify-between">
            <span class="text-slate-500">Risk Level</span>
            <span class="font-bold ${sevColor(s.highestSeverity || 'info')}">${sevLabel(s.highestSeverity || 'info')}</span>
          </div>
          <div class="pt-2 border-t border-[#1e293b] mt-2">
            <div class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold mb-1">Affected Params</div>
            ${(affectedList.length > 0
              ? affectedList.map(n => `<div class="text-white text-[.65rem]">&rarr; ${esc(n)}</div>`).join('')
              : '<div class="text-slate-600 text-[.65rem]">None</div>'
            )}
          </div>
        </div>
      `;

      setProgress(100);
      stopScanTimer();
      const totalMs = Date.now() - scanStartTime;
      setStatus('Complete', 'green-500');
      log('ok', '=== SCAN COMPLETE ===');
      log('ok', `Finished in <span class="text-white">${formatTime(totalMs)}</span> &middot; Vulnerabilities: <span class="text-white">${s.vulnerabilities || 0}</span> &middot; Highest: <span class="${sevColor(s.highestSeverity || 'info')}">${sevLabel(s.highestSeverity || 'info')}</span>`);

      // ─── Auto database extraction if SQLi found ───
      const scanFindings = data.findings || [];
      const hasSqli = scanFindings.some(f =>
        f.type && (f.type.includes('SQL Injection') || f.type.includes('SQLi'))
      );
      if (hasSqli) {
        runDatabaseExtraction(data);
      }

      // ─── Alarm banner for critical ───
      if ((s.highestSeverity || '') === 'critical' && (s.vulnerabilities || 0) > 0) {
        alarmBanner.classList.remove('hidden');
        alarmText.innerHTML = `High-risk vulnerability detected (${s.vulnerabilities} issues).<br>Database extraction initiated — <span class="text-red-200">${affectedList.length} parameter(s)</span> compromised.`;
        setTimeout(() => {
          alarmBanner.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }, 1200);
      }

      // ─── Report download ───
      reportWrapper.classList.remove('hidden');
      downloadBtn.onclick = () => downloadReport(data, allParams, manualRaw);

      setTimeout(() => {
        findingsWrap.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 400);

    } catch (err) {
      resetScanTimer();
      const totalMs = Date.now() - scanStartTime;
      log('error', `Scan failed after ${formatTime(totalMs)}: ${esc(err.message)}`);
      setStatus('Error', 'red-500');
    }

    scanBtn.disabled = false;
    scanBtn.textContent = 'Start Scan';
    isScanning = false;
  }

  // Cancel scan button
  if (cancelScanBtn) {
    cancelScanBtn.addEventListener('click', () => {
      if (!isScanning) return;
      cancelScanBtn.disabled = true;
      cancelScanBtn.textContent = 'Stopping...';
      resetScanTimer();
      isScanning = false;
      setStatus('Stopped', 'red-500');
      log('warn', '--- Scan cancelled by user ---');
      scanBtn.disabled = false;
      scanBtn.textContent = 'Start Scan';
    });
  }

  scanBtn.addEventListener('click', runScan);

  clearBtn.addEventListener('click', () => {
    targetUrl.value = '';
    if (manualParamsInput) manualParamsInput.value = '';
    clearOutput();
  });

  targetUrl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') runScan();
  });

  targetUrl.addEventListener('input', () => {
    const parsed = parseUrlPreview(targetUrl.value.trim());
    const manualRaw = manualParamsInput ? manualParamsInput.value.trim() : '';
    const manualParams = parseQueryString(manualRaw);
    showHideManualParams(targetUrl.value.trim());

    if (parsed) {
      updateParamPreview(parsed.params, manualParams);
    } else {
      paramPreview.classList.add('hidden');
    }
  });

  if (manualParamsInput) {
    manualParamsInput.addEventListener('input', () => {
      const parsed = parseUrlPreview(targetUrl.value.trim());
      const manualParams = parseQueryString(manualParamsInput.value.trim());
      if (parsed) {
        updateParamPreview(parsed.params, manualParams);
      }
    });
  }

  showHideManualParams(targetUrl.value.trim());

  // ═══════════════════════════════════════════════════════════════
  //  UNIFIED FUZZER — one URL, all engines
  // ═══════════════════════════════════════════════════════════════

  const unifiedUrl    = document.getElementById('unifiedUrl');
  const unifiedRunBtn = document.getElementById('unifiedRunBtn');
  const fuzzUsernames = document.getElementById('fuzzUsernames');
  const fuzzPasswords = document.getElementById('fuzzPasswords');
  const fuzzUserField = document.getElementById('fuzzUserField');
  const fuzzPassField = document.getElementById('fuzzPassField');
  const fuzzMaxCombos = document.getElementById('fuzzMaxCombos');
  const fuzzParamName = document.getElementById('fuzzParamName');
  const fuzzDepth     = document.getElementById('fuzzDepth');
  const dbExtractParam= document.getElementById('dbExtractParam');
  const dbExtractType = document.getElementById('dbExtractType');
  const wlCount       = document.getElementById('wlCount');
  const wlMode        = document.getElementById('wlMode');
  const wlDownloadBtn = document.getElementById('wlDownloadBtn');
  const unifiedProgress = document.getElementById('unifiedProgress');
  const unifiedPhaseIcon = document.getElementById('unifiedPhaseIcon');
  const unifiedPhaseText = document.getElementById('unifiedPhaseText');
  const unifiedProgressBar = document.getElementById('unifiedProgressBar');

  // Tab elements
  const tabs = document.querySelectorAll('.unified-tab');
  const panels = {
    creds:    document.querySelector('[data-panel="creds"]'),
    payload:  document.querySelector('[data-panel="payload"]'),
    database: document.querySelector('[data-panel="database"]'),
    wordlist: document.querySelector('[data-panel="wordlist"]'),
  };
  const emptyStates = {
    creds:    document.getElementById('uCredEmpty'),
    payload:  document.getElementById('uPayloadEmpty'),
    database: document.getElementById('uDbEmpty'),
    wordlist: document.getElementById('uWlEmpty'),
  };

  let isUnifiedRunning = false;

  // ── Tab switching ──
  tabs.forEach(btn => {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      tabs.forEach(t => { t.classList.remove('active'); });
      btn.classList.add('active');
      Object.entries(panels).forEach(([key, el]) => {
        el.classList.toggle('hidden', key !== tab);
      });
    });
  });

  // ── Progress helper ──
  function setPhase(icon, text, pct) {
    unifiedPhaseIcon.className = `inline-block w-3 h-3 rounded-full ${icon}`;
    unifiedPhaseText.textContent = text;
    unifiedProgressBar.style.width = pct + '%';
    unifiedProgress.classList.remove('hidden');
  }

  // ── Unified run ──
  async function runUnified() {
    if (isUnifiedRunning) return;
    const url = unifiedUrl.value.trim();
    if (!url) { log('error', 'Unified Fuzzer: Enter a URL.'); return; }
    isUnifiedRunning = true;
    unifiedRunBtn.disabled = true;
    unifiedRunBtn.textContent = 'Running\u2026';
    unifiedProgress.classList.remove('hidden');

    const usernames = fuzzUsernames.value.split('\n').map(s => s.trim()).filter(Boolean);
    const passwords = fuzzPasswords.value.split('\n').map(s => s.trim()).filter(Boolean);
    const param = fuzzParamName.value.trim() || 'id';
    const dbParam = dbExtractParam.value.trim() || 'id';
    const dbType = dbExtractType.value || 'mysql';
    const depth = fuzzDepth.value || 'normal';
    const wlCountVal = parseInt(wlCount.value) || 5000;
    const wlModeVal = wlMode.value || 'creds';

    // Reset all panels
    ['creds','payload','database','wordlist'].forEach(k => {
      panels[k].classList.remove('hidden');
      emptyStates[k].classList.add('hidden');
    });
    // Show creds tab by default
    tabs.forEach(t => t.classList.remove('active'));
    tabs[0].classList.add('active');
    Object.entries(panels).forEach(([key, el]) => {
      el.classList.toggle('hidden', key !== 'creds');
    });

    // ── Phase 1: Credential Fuzz ──
    setPhase('bg-amber-400', 'Credential fuzzing\u2026', 10);
    if (usernames.length && passwords.length) {
      const credsEl = document.getElementById('uCredResults');
      const statusEl = document.getElementById('uCredStatus');
      statusEl.textContent = 'Testing ' + (usernames.length * passwords.length) + ' combinations\u2026';
      try {
        const res = await fetch((window.BASE_URL || '/bugfond') + '/api/fuzz.php', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: 'credentials', url,
            usernames, passwords,
            userField: fuzzUserField.value.trim() || 'username',
            passField: fuzzPassField.value.trim() || 'password',
            maxCombos: parseInt(fuzzMaxCombos.value) || 500,
          }),
        });
        const data = await res.json();
        statusEl.textContent = `Attempts: ${data.attempts} | Found: ${data.found ? 'YES!' : 'No'}`;
        if (data.results && data.results.length) {
          credsEl.innerHTML = data.results.map(r => {
            const cls = r.success ? 'fuzz-found' : (r.http_code === 0 ? 'fuzz-error' : '');
            return `<div class="fuzz-row ${cls}">
              <span class="text-slate-500 w-16">${esc(r.username)}</span>
              <span class="text-slate-500 w-16">${esc(r.password)}</span>
              <span class="${r.success ? 'text-green-400' : 'text-slate-600'} w-12">${r.http_code || 'ERR'}</span>
              <span class="text-slate-600 w-16">${r.size}B</span>
              <span class="${r.success ? 'text-green-400 font-bold' : 'text-slate-600'} flex-1">${esc(r.reason)}</span>
            </div>`;
          }).join('');
          emptyStates.creds.classList.add('hidden');
        } else {
          emptyStates.creds.classList.remove('hidden');
        }
      } catch (e) {
        document.getElementById('uCredStatus').textContent = 'Error: ' + e.message;
      }
    } else {
      document.getElementById('uCredStatus').textContent = 'Skipped — no usernames/passwords';
    }

    // ── Phase 2: Payload Fuzz ──
    setPhase('bg-cyan-400', 'Payload fuzzing\u2026', 30);
    const payloadsEl = document.getElementById('uPayloadResults');
    const payloadStatusEl = document.getElementById('uPayloadStatus');
    payloadStatusEl.textContent = 'Flooding parameter with payloads\u2026';
    try {
      const res = await fetch((window.BASE_URL || '/bugfond') + '/api/fuzz.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: 'payload', url, param,
          types: ['sqli', 'xss', 'lfi', 'ssti', 'cmdi', 'open-redirect'],
          depth,
        }),
      });
      const data = await res.json();
      payloadStatusEl.textContent = `Payloads sent: ${data.payloadsTested || 0} | Anomalies: ${data.anomalies || 0}`;
      if (data.results && data.results.length) {
        payloadsEl.innerHTML = data.results.map(r => {
          const cls = r.anomaly ? 'fuzz-anomaly' : '';
          return `<div class="fuzz-row ${cls}">
            <span class="text-[.5rem] uppercase font-bold text-slate-600 w-14">${esc(r.type)}</span>
            <span class="text-[#22c55e] flex-1 truncate max-w-[200px]" title="${esc(r.payload)}">${esc(r.payload)}</span>
            <span class="${r.anomaly ? 'text-amber-400 font-bold' : 'text-slate-600'} w-10">${r.http_code}</span>
            <span class="text-slate-600 w-14">${r.size}B</span>
            <span class="text-slate-600 w-14">${r.time_ms}ms</span>
            <span class="${r.anomaly ? 'text-amber-400' : 'text-slate-600'} w-20 text-right">${esc(r.note)}</span>
          </div>`;
        }).join('');
        emptyStates.payload.classList.add('hidden');
      } else {
        emptyStates.payload.classList.remove('hidden');
      }
    } catch (e) {
      payloadStatusEl.textContent = 'Error: ' + e.message;
    }

    // ── Phase 3: Database Extract ──
    setPhase('bg-rose-400', 'Extracting database\u2026', 55);
    const dbEl = document.getElementById('uDbResults');
    dbEl.innerHTML = '<div class="text-[.65rem] text-slate-500 animate-pulse">Probing database structure\u2026</div>';
    try {
      const resp = await fetch((window.BASE_URL || '/bugfond') + '/api/fuzz.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'database-extract', url, param: dbParam, dbType }),
      });
      const data = await resp.json();
      if (data.success && data.extraction) {
        const ex = data.extraction;
        let html = '<div class="space-y-2">';
        if (ex.errors && ex.errors.length) {
          html += ex.errors.map(e => `<div class="text-[.65rem] text-amber-400">&#9888; ${esc(e)}</div>`).join('');
        }
        if (ex.columnsFound !== null) {
          html += `<div class="text-[.65rem]"><span class="text-slate-500">Columns:</span> <span class="text-[#22c55e] font-mono">${ex.columnsFound}</span></div>`;
        }
        if (ex.version) {
          html += `<div class="text-[.65rem]"><span class="text-slate-500">DB Version:</span> <span class="text-cyan-400 font-mono">${ex.version}</span></div>`;
        }
        if (ex.database) {
          html += `<div class="text-[.65rem]"><span class="text-slate-500">Database:</span> <span class="text-[#22c55e] font-mono">${ex.database}</span></div>`;
        }
        if (ex.user) {
          html += `<div class="text-[.65rem]"><span class="text-slate-500">DB User:</span> <span class="text-[#22c55e] font-mono">${ex.user}</span></div>`;
        }
        if (ex.tables && ex.tables.length) {
          html += `<div class="text-[.65rem]"><span class="text-slate-500">Tables (${ex.tables.length}):</span> <span class="text-[#22c55e] font-mono">${ex.tables.join(', ')}</span></div>`;
        }
        if (!ex.columnsFound && !ex.version && !ex.database && !ex.user && (!ex.tables || !ex.tables.length)) {
          html += '<div class="text-[.65rem] text-red-400">No data extracted. Target may not be vulnerable to UNION-based SQLi.</div>';
        }
        html += '</div>';
        dbEl.innerHTML = html;
        emptyStates.database.classList.add('hidden');
      } else {
        dbEl.innerHTML = `<div class="text-[.65rem] text-red-400">Error: ${data.error || 'Unknown'}</div>`;
        emptyStates.database.classList.remove('hidden');
      }
    } catch (e) {
      dbEl.innerHTML = `<div class="text-[.65rem] text-red-400">Request failed: ${e.message}</div>`;
    }

    // ── Phase 4: Wordlist Preview ──
    setPhase('bg-violet-400', 'Generating wordlist\u2026', 80);
    const wlEl = document.getElementById('uWlOutput');
    const wlStatusEl = document.getElementById('uWlStatus');
    try {
      const resp = await fetch(`${window.BASE_URL || '/bugfond'}/api/wordlist.php?count=${wlCountVal}&mode=${wlModeVal}`);
      if (resp.ok) {
        const text = await resp.text();
        const lines = text.trim().split('\n');
        const preview = lines.slice(0, 100).join('\n');
        wlEl.textContent = preview + (lines.length > 100 ? `\n\n\u2026 and ${lines.length - 100} more` : '');
        wlStatusEl.textContent = `Generated ${lines.length} entries`;
        wlStatusEl.className = 'text-[.65rem] text-[#22c55e] mb-2';
        emptyStates.wordlist.classList.add('hidden');
      } else {
        wlEl.textContent = 'Failed to generate wordlist';
        wlStatusEl.className = 'text-[.65rem] text-red-400 mb-2';
      }
    } catch (e) {
      wlEl.textContent = 'Error: ' + e.message;
      wlStatusEl.className = 'text-[.65rem] text-red-400 mb-2';
    }

    // ── Done ──
    setPhase('bg-[#22c55e]', 'All scans complete', 100);
    log('ok', 'Unified Fuzzer: All 4 engines finished');
    isUnifiedRunning = false;
    unifiedRunBtn.disabled = false;
    unifiedRunBtn.textContent = '\u25b6 Run All';
  }

  if (unifiedRunBtn) {
    unifiedRunBtn.addEventListener('click', runUnified);
  }
  if (unifiedUrl) {
    unifiedUrl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); runUnified(); }
    });
  }

  // ── Wordlist Download (standalone) ──
  if (wlDownloadBtn) {
    wlDownloadBtn.addEventListener('click', () => {
      const count = parseInt(wlCount.value);
      const mode = wlMode.value;
      const a = document.createElement('a');
      a.href = `${window.BASE_URL || '/bugfond'}/api/wordlist.php?count=${count}&mode=${mode}`;
      a.download = `bugfond-wordlist-${mode}-${count}.txt`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    });
  }

})();
