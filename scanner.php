<?php
$pageTitle = 'Multi-Vulnerability Scanner';
$activePage = 'scanner';
require_once 'includes/config.php';
include 'includes/header.php';
?>

<section class="max-w-6xl mx-auto px-4 pt-14 pb-6">
  <div class="text-center">
    <span class="text-xs font-bold tracking-[.2em] uppercase text-[#06b6d4]">Scanning Engine</span>
    <h1 class="text-4xl md:text-5xl font-bold text-white mt-2 leading-tight">
      Multi-Vulnerability<br>
      <span class="text-[#22c55e] text-neon">URL Scanner</span>
    </h1>
    <p class="text-slate-400 mt-3 text-sm max-w-2xl mx-auto">
      Paste any URL with query parameters. Select the bug classes you want to test for,
      then launch the scan. The engine sends real HTTP requests and analyses actual responses
      for vulnerability indicators.
    </p>
    <div class="inline-flex items-center gap-2 mt-4 bg-red-500/15 border border-red-500/40 rounded-xl px-4 py-2.5 max-w-2xl mx-auto">
      <span class="text-red-400 text-lg">&#9888;&#65039;</span>
      <span class="text-[.65rem] text-red-300 font-bold text-left">
        Real scanner — sends actual HTTP requests to the target. Only use on systems you own
        or have explicit written authorization to test. Unauthorised scanning is illegal.
      </span>
    </div>
  </div>
</section>

<!-- ─── INPUT + CONFIG ─── -->
<section class="max-w-6xl mx-auto px-4 pb-6">
  <div class="scanner-card p-5">
    <div class="flex flex-col md:flex-row gap-4">
      <div class="flex-1">
        <label class="text-xs font-bold text-slate-500 tracking-wider uppercase mb-1.5 block">Target URL</label>
        <input id="targetUrl" type="url"
          class="w-full bg-transparent border border-[#1e293b] rounded-lg px-4 py-3 text-sm text-[#22c55e] font-mono outline-none transition-colors focus:border-[#22c55e]"
          placeholder="https://example.com/page.php?id=5&cat=3"
          value="http://testphp.vulnweb.com/artists.php?artist=1">
      </div>
      <div class="flex md:flex-col gap-2 md:justify-end">
        <button id="scanBtn"
          class="bg-[#22c55e] text-[#0f172a] font-bold px-6 py-3 rounded-lg text-sm hover:bg-[#16a34a] transition-colors disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap">Start Scan</button>
        <button id="clearBtn"
          class="border border-[#1e293b] text-slate-500 px-4 py-3 rounded-lg text-sm hover:border-[#334155] hover:text-slate-300 transition-all whitespace-nowrap">Clear</button>
      </div>
    </div>

    <!-- Param preview (from URL) -->
    <div id="paramPreview" class="mt-4 hidden">
      <span class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold">Detected Parameters</span>
      <div id="paramChips" class="flex flex-wrap gap-2 mt-1.5"></div>
    </div>

    <!-- Manual params fallback -->
    <div id="manualParamsWrap" class="mt-4 hidden">
      <div class="bg-amber-500/10 border border-amber-500/30 rounded-lg p-4">
        <span class="text-[.6rem] text-amber-400 uppercase tracking-wider font-bold">&#9888;&#65039; No Query Parameters in URL</span>
        <p class="text-[.7rem] text-slate-400 mt-1">This URL has no <code class="text-white">?key=value</code> in the address bar. Most PHP pages accept parameters through forms (POST). <strong class="text-white">Tell me what parameters this page uses</strong> — or click a suggestion below — and I will test them.</p>
        <div class="mt-3 flex flex-col sm:flex-row gap-2">
          <input id="manualParams" type="text"
            class="flex-1 bg-[#090909] border border-[#1a1a1a] rounded-lg px-4 py-2.5 text-sm text-[#22c55e] font-mono outline-none focus:border-[#22c55e] transition-colors"
            placeholder="e.g., username=admin&password=test"
            value="username=admin&password=test">
          <button id="scanBtnManual"
            class="bg-[#22c55e] text-[#0f172a] font-bold px-5 py-2.5 rounded-lg text-sm hover:bg-[#16a34a] transition-colors whitespace-nowrap">Scan</button>
        </div>
        <div class="mt-3">
          <span class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold">Quick Fill</span>
          <div class="flex flex-wrap gap-1.5 mt-1">
            <button class="quick-param" data-params="username=admin&password=test">Login Page</button>
            <button class="quick-param" data-params="id=1">Simple ID</button>
            <button class="quick-param" data-params="id=1&cat=3&page=home">Multi-Param</button>
            <button class="quick-param" data-params="user=admin&pass=test&submit=1">Admin Form</button>
            <button class="quick-param" data-params="search=test&category=books">Search Box</button>
            <button class="quick-param" data-params="id=1&action=view&lang=en">CMS Pattern</button>
          </div>
        </div>
        <div class="mt-2 text-[.6rem] text-slate-700">Tip: Check your browser's Network tab &rarr; copy the <strong class="text-slate-500">Form Data</strong> or <strong class="text-slate-500">Query String Parameters</strong> from any POST/GET request on that page.</div>
      </div>
    </div>

    <!-- Scan Type Selector (from centralized data) -->
    <div class="mt-5 pt-4 border-t border-[#1e293b]">
      <div class="flex items-center justify-between mb-2.5">
        <span class="text-xs font-bold text-slate-500 tracking-wider uppercase">Scan For</span>
        <button id="toggleAll" class="text-[.6rem] text-[#06b6d4] hover:text-[#22c55e] transition-colors bg-transparent border-none cursor-pointer font-semibold">Deselect All</button>
      </div>
      <div class="flex flex-wrap gap-3">
        <?php $vulns = require 'includes/vulnerabilities-data.php'; foreach ($vulns as $v): ?>
        <label class="scan-type-option">
          <input type="checkbox" name="scanType" value="<?= $v['scanType'] ?>" checked>
          <span class="type-dot" style="background:<?= $v['color'] ?>"></span>
          <span><?= $v['titleShort'] ?></span>
        </label>
        <?php endforeach; ?>
        <label class="scan-type-option">
          <input type="checkbox" name="scanType" value="ssrf" checked>
          <span class="type-dot" style="background:#a855f7"></span>
          <span>SSRF</span>
        </label>
        <label class="scan-type-option">
          <input type="checkbox" name="scanType" value="xxe" checked>
          <span class="type-dot" style="background:#14b8a6"></span>
          <span>XXE</span>
        </label>
        <label class="scan-type-option">
          <input type="checkbox" name="scanType" value="headers" checked>
          <span class="type-dot" style="background:#64748b"></span>
          <span>Headers</span>
        </label>
      </div>
    </div>
  </div>

  <!-- ─── UNIFIED FUZZER (all-in-one) ─── -->
  <div class="mt-4 scanner-card p-5">
    <div class="flex items-center justify-between cursor-pointer" onclick="this.parentElement.classList.toggle('fuzzer-collapsed')">
      <span class="text-xs font-bold text-[#f59e0b] tracking-wider uppercase flex items-center gap-2">
        <span>&#128270;</span> Unified Fuzzer
        <span class="text-[.5rem] text-slate-600 font-normal">(collapse/expand)</span>
      </span>
      <span class="text-[.6rem] text-slate-600 fuzzer-chevron">&#9650;</span>
    </div>

    <div class="fuzzer-body mt-4">
      <!-- ── Unified target bar ── -->
      <div class="bg-[#090909] border border-[#1a1a1a] rounded-lg p-4">
        <div class="flex items-center gap-3">
          <div class="flex-1">
            <input id="unifiedUrl" type="url" class="w-full bg-[#050505] border border-[#1a1a1a] rounded-lg px-4 py-3 text-sm text-[#22c55e] font-mono outline-none focus:border-[#22c55e] placeholder:text-slate-700" placeholder="https://example.com/page.php?id=1">
          </div>
          <button id="unifiedRunBtn" class="bg-[#22c55e]/20 border border-[#22c55e]/40 text-[#22c55e] font-bold px-6 py-3 rounded-lg text-sm hover:bg-[#22c55e]/30 transition-all whitespace-nowrap">&#9654; Run All</button>
        </div>
        <p class="text-[.55rem] text-slate-600 mt-2">One URL to run credential fuzz, payload fuzz, wordlist preview, and database extraction. Press <kbd class="text-[#22c55e] border border-[#1a1a1a] rounded px-1 py-[1px]">Enter</kbd> to start.</p>
      </div>

      <!-- ── Advanced settings (collapsible) ── -->
      <div class="mt-3">
        <div class="flex items-center gap-2 cursor-pointer" onclick="this.nextElementSibling.classList.toggle('hidden')">
          <span class="text-[.55rem] text-slate-600 uppercase tracking-wider font-bold">&#9881; Advanced Options</span>
          <span class="text-[.5rem] text-slate-700">(show/hide)</span>
        </div>
        <div class="hidden mt-2 grid grid-cols-1 md:grid-cols-3 gap-3">
          <!-- Credential settings -->
          <div class="bg-[#090909] border border-[#1a1a1a] rounded-lg p-3">
            <span class="text-[.5rem] text-amber-400 uppercase tracking-wider font-bold">&#128273; Credential</span>
            <div class="mt-2 space-y-1.5">
              <input id="fuzzUserField" type="text" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white font-mono outline-none focus:border-amber-500/50" value="username" placeholder="User field">
              <input id="fuzzPassField" type="text" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white font-mono outline-none focus:border-amber-500/50" value="password" placeholder="Pass field">
              <textarea id="fuzzUsernames" rows="2" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white font-mono outline-none focus:border-amber-500/50 resize-none" placeholder="Usernames">admin
user
test
root
guest</textarea>
              <textarea id="fuzzPasswords" rows="2" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white font-mono outline-none focus:border-amber-500/50 resize-none" placeholder="Passwords">password
admin
123456
test
letmein</textarea>
              <select id="fuzzMaxCombos" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white outline-none">
                <option value="100">100 combos</option>
                <option value="500" selected>500 combos</option>
                <option value="2000">2,000 combos</option>
                <option value="5000">5,000 combos</option>
              </select>
            </div>
          </div>
          <!-- Payload settings -->
          <div class="bg-[#090909] border border-[#1a1a1a] rounded-lg p-3">
            <span class="text-[.5rem] text-cyan-400 uppercase tracking-wider font-bold">&#9881; Payload</span>
            <div class="mt-2 space-y-1.5">
              <input id="fuzzParamName" type="text" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white font-mono outline-none focus:border-cyan-500/50" value="id" placeholder="Param name">
              <select id="fuzzDepth" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white outline-none">
                <option value="light">Light</option>
                <option value="normal" selected>Normal</option>
                <option value="deep">Deep</option>
              </select>
            </div>
          </div>
          <!-- Database + Wordlist settings -->
          <div class="bg-[#090909] border border-[#1a1a1a] rounded-lg p-3">
            <span class="text-[.5rem] text-rose-400 uppercase tracking-wider font-bold">&#128220; Database</span>
            <div class="mt-2 space-y-1.5">
              <input id="dbExtractParam" type="text" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white font-mono outline-none focus:border-rose-500/50" value="id" placeholder="Param name">
              <select id="dbExtractType" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white outline-none">
                <option value="mysql">MySQL</option>
                <option value="postgres">PostgreSQL</option>
                <option value="mssql">MSSQL</option>
                <option value="oracle">Oracle</option>
              </select>
            </div>
            <div class="mt-2 pt-2 border-t border-[#1a1a1a]">
              <span class="text-[.5rem] text-violet-400 uppercase tracking-wider font-bold">&#128196; Wordlist</span>
              <div class="mt-1.5 flex gap-1.5">
                <select id="wlCount" class="flex-1 bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white outline-none">
                  <option value="1000">1k</option>
                  <option value="5000">5k</option>
                  <option value="10000">10k</option>
                  <option value="50000">50k</option>
                  <option value="100000">100k</option>
                  <option value="500000">500k</option>
                  <option value="1000000" selected>1M</option>
                  <option value="2000000">2M</option>
                </select>
                <select id="wlMode" class="flex-1 bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.6rem] text-white outline-none">
                  <option value="creds">user:pass</option>
                  <option value="usernames">Users</option>
                  <option value="passwords">Pass</option>
                </select>
                <button id="wlDownloadBtn" class="bg-violet-500/20 border border-violet-500/40 text-violet-400 px-2 py-1.5 rounded text-[.6rem] hover:bg-violet-500/30 whitespace-nowrap">&#11015;</button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- ── Unified results ── -->
      <div class="mt-4">
        <div id="unifiedProgress" class="hidden mb-3 space-y-1">
          <div class="flex items-center gap-2 text-[.6rem] text-slate-500">
            <span id="unifiedPhaseIcon" class="inline-block w-3 h-3 rounded-full bg-slate-700"></span>
            <span id="unifiedPhaseText">Preparing\u2026</span>
          </div>
          <div class="w-full h-1 bg-[#1e293b] rounded-full overflow-hidden">
            <div id="unifiedProgressBar" class="h-full bg-[#22c55e] rounded-full transition-all duration-300" style="width:0%"></div>
          </div>
        </div>

        <!-- Tab bar -->
        <div class="flex border-b border-[#1a1a1a] mb-3">
          <button class="unified-tab active text-amber-400 border-amber-500/50" data-tab="creds">&#128273; <span class="hidden md:inline">Credentials</span></button>
          <button class="unified-tab text-cyan-400" data-tab="payload">&#9881; <span class="hidden md:inline">Payload</span></button>
          <button class="unified-tab text-rose-400" data-tab="database">&#128220; <span class="hidden md:inline">Database</span></button>
          <button class="unified-tab text-violet-400" data-tab="wordlist">&#128196; <span class="hidden md:inline">Wordlist</span></button>
        </div>

        <div id="unifiedTabs">
          <!-- Credentials tab -->
          <div class="unified-panel" data-panel="creds">
            <div id="uCredStatus" class="text-[.65rem] text-slate-500 mb-2"></div>
            <div id="uCredResults" class="max-h-60 overflow-y-auto space-y-1"></div>
            <div id="uCredEmpty" class="text-[.6rem] text-slate-700 text-center py-6">Run a scan to test credentials</div>
          </div>
          <!-- Payload tab -->
          <div class="unified-panel hidden" data-panel="payload">
            <div id="uPayloadStatus" class="text-[.65rem] text-slate-500 mb-2"></div>
            <div id="uPayloadResults" class="max-h-60 overflow-y-auto space-y-1"></div>
            <div id="uPayloadEmpty" class="text-[.6rem] text-slate-700 text-center py-6">Run a scan to test payloads</div>
          </div>
          <!-- Database tab -->
          <div class="unified-panel hidden" data-panel="database">
            <div id="uDbResults" class="space-y-1"></div>
            <div id="uDbEmpty" class="text-[.6rem] text-slate-700 text-center py-6">Run a scan to extract database info</div>
          </div>
          <!-- Wordlist tab -->
          <div class="unified-panel hidden" data-panel="wordlist">
            <div id="uWlStatus" class="text-[.65rem] text-slate-500 mb-2"></div>
            <pre id="uWlOutput" class="max-h-60 overflow-y-auto text-[.6rem] text-[#22c55e] font-mono bg-[#050505] border border-[#1a1a1a] rounded-lg p-3 leading-relaxed"></pre>
            <div id="uWlEmpty" class="text-[.6rem] text-slate-700 text-center py-6">Generate a wordlist preview</div>
          </div>
        </div>
      </div>
    </div>
  </div>
</section>

<!-- ─── PROGRESS ─── -->
<section class="max-w-6xl mx-auto px-4 pb-4">
  <div id="progressWrap" class="hidden w-full h-1.5 bg-[#1e293b] rounded-full overflow-hidden">
    <div id="scanProgress" class="h-full bg-[#22c55e] rounded-full" style="width:0%"></div>
  </div>
</section>

<!-- ─── MAIN OUTPUT ─── -->
<section class="max-w-6xl mx-auto px-4 pb-20">
  <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
    <div class="lg:col-span-2">
      <div class="scanner-card">
        <div class="flex items-center justify-between px-5 py-3 border-b border-[#1e293b]">
          <div class="flex items-center gap-3">
            <div id="statusDot" class="pulse-dot bg-slate-600"></div>
            <span id="statusText" class="text-xs font-bold text-slate-500 tracking-wider uppercase">Ready</span>
            <span id="scanTimer" class="hidden text-[.6rem] font-mono text-[#22c55e] bg-[#22c55e]/10 border border-[#22c55e]/20 rounded px-2 py-0.5">0s</span>
            <span id="scanSpeed" class="hidden text-[.55rem] font-mono text-slate-600"></span>
          </div>
          <div class="flex items-center gap-2">
            <button id="cancelScanBtn" class="hidden bg-red-500/20 border border-red-500/40 text-red-400 text-[.6rem] font-bold px-3 py-1 rounded hover:bg-red-500/30 transition-all">Stop</button>
            <button id="copyLogBtn" class="copy-btn">Copy Log</button>
          </div>
        </div>
        <div id="logOutput" class="log-container p-2 font-mono">
          <div class="text-slate-700 text-[.7rem] p-3 text-center">&#9632; Enter a URL above and click <strong class="text-slate-500">Start Scan</strong></div>
        </div>
      </div>
    </div>
    <div class="lg:col-span-1">
      <div class="scanner-card">
        <div class="px-5 py-3 border-b border-[#1e293b]">
          <span class="text-xs font-bold text-slate-500 tracking-wider uppercase">Scan Summary</span>
        </div>
        <div id="summaryBody" class="p-5 text-[.7rem] text-slate-500">
          <div class="text-center py-8 text-xs">Results will appear here after a scan.</div>
        </div>
      </div>
    </div>
  </div>

  <div id="findingsWrapper" class="hidden mt-6">
    <div class="scanner-card">
      <div class="px-5 py-3 border-b border-[#1e293b] flex items-center justify-between">
        <span class="text-xs font-bold text-slate-500 tracking-wider uppercase">Detailed Findings</span>
        <span id="findingCount" class="badge bg-[#1e293b] text-slate-400">0 issues</span>
      </div>
      <div id="findingsBody" class="p-5"></div>
    </div>
  </div>

  <div id="remediationWrapper" class="hidden mt-6">
    <div class="scanner-card">
      <div class="px-5 py-3 border-b border-[#1e293b]">
        <span class="text-xs font-bold text-[#06b6d4] tracking-wider uppercase">Remediation Recommendations</span>
      </div>
      <div id="remediationBody" class="p-5 text-[.78rem] text-slate-400 leading-relaxed"></div>
    </div>
  </div>

  <!-- ─── ALARM BANNER ─── -->
  <div id="alarmBanner" class="hidden mt-6">
    <div class="bg-red-500/10 border-2 border-red-500/50 rounded-xl p-5 text-center animate-pulse-glow">
      <div class="text-4xl mb-2">&#9888;</div>
      <div class="text-red-400 text-lg font-bold mb-1">CRITICAL VULNERABILITY DETECTED</div>
      <div id="alarmText" class="text-red-300/80 text-sm">High-risk SQL injection found. Database extraction may be possible.</div>
    </div>
  </div>

  <!-- ─── DATABASE EXTRACTION REPORT ─── -->
  <div id="extractionWrapper" class="hidden mt-6">
    <div class="scanner-card">
      <div class="px-5 py-3 border-b border-[#1e293b] flex items-center justify-between">
        <span class="text-xs font-bold text-[#ef4444] tracking-wider uppercase">&#128270; Database Extraction Engine</span>
        <div class="flex items-center gap-2">
          <span id="extractStatus" class="text-[.6rem] text-slate-500">Ready</span>
          <button id="startExtractBtn" class="bg-[#ef4444]/20 border border-[#ef4444]/40 text-[#ef4444] font-bold px-3 py-1.5 rounded text-[.6rem] hover:bg-[#ef4444]/30 transition-all whitespace-nowrap">&#9654; Extract Database</button>
          <button id="downloadSqlBtn" class="hidden bg-[#22c55e]/20 border border-[#22c55e]/40 text-[#22c55e] font-bold px-3 py-1.5 rounded text-[.6rem] hover:bg-[#22c55e]/30 transition-all whitespace-nowrap">&#11015; SQL Dump</button>
          <button id="downloadCsvBtn" class="hidden bg-[#06b6d4]/20 border border-[#06b6d4]/40 text-[#06b6d4] font-bold px-3 py-1.5 rounded text-[.6rem] hover:bg-[#06b6d4]/30 transition-all whitespace-nowrap">&#11015; CSV</button>
        </div>
      </div>
      <div id="extractionBody" class="p-5 font-mono text-[.72rem] leading-relaxed">
        <!-- Extraction config -->
        <div id="extractConfig" class="mb-4 grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label class="text-[.55rem] text-slate-600 uppercase tracking-wider font-bold block mb-1">Parameter</label>
            <input id="extractParam" type="text" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.65rem] text-[#22c55e] font-mono outline-none focus:border-[#22c55e]" placeholder="e.g. id" value="">
          </div>
          <div>
            <label class="text-[.55rem] text-slate-600 uppercase tracking-wider font-bold block mb-1">Database Type</label>
            <select id="extractDbType" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.65rem] text-white outline-none">
              <option value="auto">Auto-detect</option>
              <option value="mysql">MySQL</option>
              <option value="postgresql">PostgreSQL</option>
              <option value="mssql">MSSQL</option>
            </select>
          </div>
          <div>
            <label class="text-[.55rem] text-slate-600 uppercase tracking-wider font-bold block mb-1">Max Rows/Table</label>
            <select id="extractMaxRows" class="w-full bg-[#050505] border border-[#1a1a1a] rounded px-2 py-1.5 text-[.65rem] text-white outline-none">
              <option value="50">50</option>
              <option value="100">100</option>
              <option value="500" selected>500</option>
              <option value="1000">1,000</option>
              <option value="5000">5,000</option>
            </select>
          </div>
        </div>

        <div id="extractLog" class="space-y-1"></div>

        <!-- Schema output -->
        <div id="extractSchema" class="hidden mt-4">
          <div class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold mb-2">Discovered Tables</div>
          <div id="extractTables" class="space-y-2"></div>
        </div>

        <!-- Dumped data -->
        <div id="extractData" class="hidden mt-4">
          <div class="flex items-center justify-between mb-2">
            <div class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold">Dumped Row Data</div>
            <span id="extractRowCount" class="text-[.55rem] text-slate-700"></span>
          </div>
          <div id="extractRows" class="space-y-1 max-h-96 overflow-y-auto"></div>
        </div>

        <!-- Credentials alert -->
        <div id="extractCreds" class="hidden mt-4 bg-amber-500/10 border border-amber-500/40 rounded-lg p-4">
          <div class="text-amber-400 text-xs font-bold mb-2">&#128680; Credentials Exposed</div>
          <div id="extractCredsBody" class="text-[.7rem] text-amber-300 font-mono"></div>
        </div>
      </div>
    </div>
  </div>

  <!-- ─── REPORT DOWNLOAD ─── -->
  <div id="reportWrapper" class="hidden mt-6 text-center">
    <button id="downloadReportBtn" class="bg-[#06b6d4] text-[#0f172a] font-bold px-6 py-3 rounded-xl text-sm hover:bg-[#0891b2] transition-all inline-flex items-center gap-2">
      &#128196; Download Full Security Report
    </button>
  </div>
</section>

<!-- ─── Interactive Test Modal ─── -->
<div id="testModal" class="fixed inset-0 z-[100] hidden items-center justify-center bg-black/70 backdrop-blur-sm p-4">
  <div class="scanner-card max-w-2xl w-full max-h-[85vh] overflow-y-auto">
    <div class="flex items-center justify-between px-5 py-3 border-b border-[#1e293b] sticky top-0 bg-[#0b1120] z-10">
      <span id="testModalTitle" class="text-xs font-bold text-white tracking-wider uppercase">Test Vulnerability</span>
      <button id="testModalClose" class="text-slate-500 hover:text-white text-lg leading-none bg-transparent border-none cursor-pointer">&times;</button>
    </div>
    <div class="p-5 space-y-4">
      <div id="testModalBody"></div>
      <div>
        <label class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold block mb-1">Payload Input</label>
        <input id="testPayloadInput" type="text" class="w-full bg-[#090909] border border-[#1a1a1a] rounded-lg px-4 py-2.5 text-sm text-[#22c55e] font-mono outline-none focus:border-[#22c55e] transition-colors">
      </div>
      <div class="flex gap-2">
        <button id="testRunBtn" class="bg-[#22c55e] text-[#0f172a] font-bold px-5 py-2.5 rounded-lg text-sm hover:bg-[#16a34a] transition-colors">Run Test</button>
        <button id="testModalCloseBtn" class="border border-[#1e293b] text-slate-500 px-5 py-2.5 rounded-lg text-sm hover:border-[#334155] transition-colors">Close</button>
      </div>
      <div id="testResult" class="hidden bg-[#050505] border border-[#121212] rounded-lg p-4 font-mono text-[.7rem] leading-relaxed">
        <div class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold mb-2">Simulated Output</div>
        <div id="testResultBody"></div>
      </div>
    </div>
  </div>
</div>

<script>window.BASE_URL = '<?= htmlspecialchars(BASE_URL, ENT_QUOTES) ?>';</script>
<script src="<?= BASE_URL . '/assets/js/scanner.js' ?>"></script>
<?php include 'includes/footer.php'; ?>
