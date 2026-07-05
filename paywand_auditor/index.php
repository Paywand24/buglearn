<!DOCTYPE html>
<html lang="ckb" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SQLi Scanner — پشکنەری لێدانی SQL</title>
<script src="https://cdn.tailwindcss.com"></script>
<script>
tailwind.config = {
  theme: {
    extend: {
      fontFamily: { sans: ['"Vazirmatn"', 'Tahoma', 'sans-serif'] },
    },
  },
};
</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300..700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="assets/css/app.css">
</head>
<body class="bg-slate-900 text-slate-200 font-sans antialiased">

<!-- ─── Mobile Header ─── -->
<header class="lg:hidden flex items-center justify-between px-4 py-3 bg-slate-800 border-b border-slate-700">
  <button id="menuToggle" class="text-slate-300 hover:text-white text-2xl leading-none px-2" aria-label="Menu">☰</button>
  <span class="text-sm font-bold tracking-tight">SQLi Scanner</span>
  <span class="w-8"></span>
</header>

<div class="flex min-h-screen">

  <!-- ─── Sidebar ─── -->
  <aside id="sidebar" class="fixed lg:relative top-0 right-0 z-50 w-64 h-full bg-slate-800 border-l border-slate-700 transform transition-transform duration-300 lg:translate-x-0 translate-x-full lg:flex lg:flex-col flex-shrink-0">
    <div class="p-5 border-b border-slate-700">
      <h1 class="text-lg font-bold text-white tracking-tight">🛡 SQLi Scanner</h1>
      <p class="text-xs text-slate-500 mt-0.5">پشکنەری لێدانی SQL</p>
    </div>
    <nav class="flex-1 px-3 py-4 space-y-1">
      <a href="#" class="flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm bg-indigo-600/20 text-indigo-300 font-medium">
        <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6"/></svg>
        پشکنینی تر
      </a>
      <a href="#" class="flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm text-slate-400 hover:text-white hover:bg-slate-700/60 transition">
        <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-2.5L13.732 4c-.77-.833-1.964-.833-2.732 0L4.082 16.5c-.77.833.192 2.5 1.732 2.5z"/></svg>
        ڕاپۆرتەکان
      </a>
    </nav>
    <div class="p-4 border-t border-slate-700 text-xs text-slate-600">
      <span class="block">v2.0 — Dynamic SQLi Scanner</span>
    </div>
  </aside>

  <div id="sidebarBackdrop" class="fixed inset-0 bg-black/50 z-40 hidden lg:hidden"></div>

  <!-- ─── Main Panel ─── -->
  <main class="flex-1 min-w-0 p-4 md:p-6 lg:p-8">

    <!-- ════════════════ HERO / URL INPUT ════════════════ -->
    <div class="bg-gradient-to-br from-slate-800 to-slate-900 border border-slate-700/60 rounded-2xl p-6 md:p-8 mb-8 shadow-xl">
      <div class="text-center mb-6">
        <h2 class="text-2xl md:text-3xl font-bold text-white">پشکنەری لێدانی SQL</h2>
        <p class="text-sm text-slate-400 mt-1">URLی ماڵپەڕەکەت بنووسە و پشکنینی بکە بۆ دۆزینەوەی زیانپێکهێنانەکانی SQL Injection</p>
      </div>

      <form id="scanForm" class="flex flex-col sm:flex-row gap-3 max-w-3xl mx-auto">
        <div class="relative flex-1">
          <svg class="absolute right-4 top-1/2 -translate-y-1/2 w-5 h-5 text-slate-500" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>
          <input id="urlInput" type="url" dir="ltr" placeholder="https://example.com/page.php"
                 class="w-full bg-slate-700/60 border border-slate-600 rounded-xl py-3 pr-12 pl-4 text-white placeholder-slate-500 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-transparent transition">
        </div>
        <button id="scanBtn" type="submit" class="flex items-center justify-center gap-2 bg-indigo-600 hover:bg-indigo-500 text-white px-8 py-3 rounded-xl text-sm font-bold transition shadow-lg shadow-indigo-900/30 disabled:opacity-50 whitespace-nowrap">
          <span id="scanBtnText">پشکنین</span>
          <svg id="scanSpinner" class="hidden animate-spin w-4 h-4" fill="none" viewBox="0 0 24 24">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/>
          </svg>
        </button>
      </form>

      <!-- example hints -->
      <div class="flex flex-wrap justify-center gap-2 mt-4 text-xs text-slate-500">
        <span>نموونە:</span>
        <button class="example-url hover:text-indigo-400 transition underline underline-offset-2" data-url="http://localhost/paywand/admin/index.php">localhost/paywand</button>
        <button class="example-url hover:text-indigo-400 transition underline underline-offset-2" data-url="http://testphp.vulnweb.com/listproducts.php?cat=1">testphp.vulnweb.com</button>
      </div>
    </div>

    <!-- ════════════════ METRICS ════════════════ -->
    <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">

      <!-- Metric 1 — Tests performed -->
      <div class="bg-slate-800/60 border border-slate-700/60 rounded-2xl p-4">
        <div class="flex items-center justify-between mb-2">
          <span class="text-[10px] font-semibold text-slate-400 uppercase tracking-wider">تاقیکردنەوەکان</span>
          <div class="w-8 h-8 rounded-xl bg-indigo-500/20 flex items-center justify-center">
            <svg class="w-4 h-4 text-indigo-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
          </div>
        </div>
        <div class="text-2xl font-bold text-white" id="metricTests">0</div>
        <div class="text-[11px] text-slate-500 mt-0.5">کۆی تاقیکردنەوەکان</div>
      </div>

      <!-- Metric 2 — Vulnerabilities Found -->
      <div id="metricVulnCard" class="bg-green-900/40 border border-green-700 rounded-2xl p-4 transition-colors">
        <div class="flex items-center justify-between mb-2">
          <span class="text-[10px] font-semibold text-slate-400 uppercase tracking-wider">زیانپێکهێنان</span>
          <div class="w-8 h-8 rounded-xl bg-red-500/20 flex items-center justify-center">
            <svg class="w-4 h-4 text-red-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-2.5L13.732 4c-.77-.833-1.964-.833-2.732 0L4.082 16.5c-.77.833.192 2.5 1.732 2.5z"/></svg>
          </div>
        </div>
        <div class="text-2xl font-bold text-red-400" id="metricVulns">0</div>
        <div class="text-[11px] text-slate-500 mt-0.5">لە کۆی تاقیکردنەوەکان</div>
      </div>

      <!-- Metric 3 — Forms Found -->
      <div class="bg-slate-800/60 border border-slate-700/60 rounded-2xl p-4">
        <div class="flex items-center justify-between mb-2">
          <span class="text-[10px] font-semibold text-slate-400 uppercase tracking-wider">فۆرمەکان</span>
          <div class="w-8 h-8 rounded-xl bg-amber-500/20 flex items-center justify-center">
            <svg class="w-4 h-4 text-amber-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M4 6h16M4 10h16M4 14h16M4 18h16"/></svg>
          </div>
        </div>
        <div class="text-2xl font-bold text-white" id="metricForms">0</div>
        <div class="text-[11px] text-slate-500 mt-0.5">فۆرم و هاوپارامەتر</div>
      </div>

      <!-- Metric 4 — Security Score -->
      <div class="bg-slate-800/60 border border-slate-700/60 rounded-2xl p-4">
        <div class="flex items-center justify-between mb-2">
          <span class="text-[10px] font-semibold text-slate-400 uppercase tracking-wider">نمرەی ئاسایش</span>
          <div class="w-8 h-8 rounded-xl bg-emerald-500/20 flex items-center justify-center">
            <svg class="w-4 h-4 text-emerald-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
          </div>
        </div>
        <div class="text-2xl font-bold text-white" id="metricScore">—</div>
        <div class="mt-2 bg-slate-700/50 rounded-full h-1.5 overflow-hidden">
          <div id="scoreBar" class="h-full rounded-full bg-slate-600 transition-all duration-700" style="width:0%"></div>
        </div>
        <div class="text-[11px] text-slate-500 mt-1" id="scoreBarLabel">چاوەڕێی پشکنین…</div>
      </div>
    </div>

    <!-- ════════════════ RESULTS TABLE ════════════════ -->
    <div class="bg-slate-800/40 border border-slate-700/50 rounded-2xl overflow-hidden">
      <div class="flex items-center justify-between px-5 py-4 border-b border-slate-700/50">
        <h3 class="text-sm font-bold text-white">ئەنجامەکانی پشکنین</h3>
        <span class="text-xs text-slate-500">
          <span id="resultCount">0</span> تاقیکردنەوە
        </span>
      </div>

      <div id="emptyState" class="p-10 text-center">
        <svg class="w-12 h-12 mx-auto text-slate-600 mb-3" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><path d="M21 21l-5.197-5.197m0 0A7.5 7.5 0 105.196 5.196a7.5 7.5 0 0010.607 10.607z"/></svg>
        <p class="text-slate-500 text-sm">URLێک بنووسە و پشکنین بکە بۆ دۆزینەوەی زیانپێکهێنانەکانی SQLi</p>
      </div>

      <div class="overflow-x-auto" id="resultsTableWrap">
        <table class="w-full text-right">
          <thead>
            <tr class="text-xs text-slate-500 uppercase border-b border-slate-700/50">
              <th class="px-4 py-3 font-semibold w-8">#</th>
              <th class="px-4 py-3 font-semibold">هاوپارامەتر / Input</th>
              <th class="px-4 py-3 font-semibold">شێواز</th>
              <th class="px-4 py-3 font-semibold">پەی load</th>
              <th class="px-4 py-3 font-semibold">دۆخ</th>
              <th class="px-4 py-3 font-semibold">ووردبینی</th>
            </tr>
          </thead>
          <tbody id="resultsBody"></tbody>
        </table>
      </div>

      <div id="progressBar" class="hidden h-1 bg-slate-700">
        <div class="h-full bg-indigo-500 rounded transition-all duration-300" id="progressFill" style="width:0%"></div>
      </div>
    </div>

    <p class="mt-6 text-xs text-slate-600 text-center">SQLi Dynamic Scanner &mdash; ئامرازی پشکنینی ناوخۆیی &bull; 2026</p>
  </main>
</div>

<!-- ════════════════════ DETAIL MODAL ════════════════════ -->
<div id="detailModal" class="modal-overlay">
  <div class="modal-box">
    <div class="flex items-center justify-between px-5 py-4 border-b border-slate-700">
      <div class="min-w-0">
        <h3 id="modalTitle" class="text-sm font-bold text-white truncate dir-ltr text-left">—</h3>
        <p id="modalSubtitle" class="text-xs text-slate-500 truncate dir-ltr text-left mt-0.5">—</p>
      </div>
      <button id="modalClose" class="text-slate-400 hover:text-white text-xl leading-none p-1">&times;</button>
    </div>
    <div id="modalBody" class="code-viewport">
      <div class="p-8 text-center text-slate-500">هیچ</div>
    </div>
    <div class="px-5 py-3 border-t border-slate-700 text-xs text-slate-500">
      ئەم بەشە وەڵامی ڕاژەکارە کە هەڵەی داتابەیس تێدایە — پێویستە کۆدەکە بە PDO Prepared Statement بەرز بکرێتەوە.
    </div>
  </div>
</div>

<script src="assets/js/app.js"></script>
<script>
// Mobile sidebar toggle
const sidebar = document.getElementById('sidebar');
const backdrop = document.getElementById('sidebarBackdrop');
const toggle = document.getElementById('menuToggle');

toggle.addEventListener('click', () => {
  sidebar.classList.toggle('translate-x-full');
  sidebar.classList.toggle('translate-x-0');
  backdrop.classList.toggle('hidden');
});
backdrop.addEventListener('click', () => {
  sidebar.classList.add('translate-x-full');
  sidebar.classList.remove('translate-x-0');
  backdrop.classList.add('hidden');
});

// Example URL buttons
document.querySelectorAll('.example-url').forEach(btn => {
  btn.addEventListener('click', () => {
    document.getElementById('urlInput').value = btn.dataset.url;
    document.getElementById('scanForm').dispatchEvent(new Event('submit'));
  });
});
</script>
</body>
</html>
