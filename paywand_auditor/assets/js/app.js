/* ── SQLi Dynamic Scanner — Frontend Logic ── */

(function () {
  'use strict';

  // ── DOM refs ──
  const scanForm      = document.getElementById('scanForm');
  const urlInput      = document.getElementById('urlInput');
  const scanBtn       = document.getElementById('scanBtn');
  const scanBtnText   = document.getElementById('scanBtnText');
  const scanSpinner   = document.getElementById('scanSpinner');

  const resultsBody   = document.getElementById('resultsBody');
  const resultCount   = document.getElementById('resultCount');
  const emptyState    = document.getElementById('emptyState');
  const progressBar   = document.getElementById('progressBar');
  const progressFill  = document.getElementById('progressFill');

  const metricTests   = document.getElementById('metricTests');
  const metricVulns   = document.getElementById('metricVulns');
  const metricVulnCard= document.getElementById('metricVulnCard');
  const metricForms   = document.getElementById('metricForms');
  const metricScore   = document.getElementById('metricScore');
  const scoreBar      = document.getElementById('scoreBar');
  const scoreBarLabel = document.getElementById('scoreBarLabel');

  const modalOverlay  = document.getElementById('detailModal');
  const modalCloseBtn = document.getElementById('modalClose');
  const modalBody     = document.getElementById('modalBody');
  const modalTitle    = document.getElementById('modalTitle');
  const modalSubtitle = document.getElementById('modalSubtitle');

  // ── Helpers ──
  function escHtml(str) {
    const d = document.createElement('div');
    d.textContent = str;
    return d.innerHTML;
  }

  // ── Submit scan ──
  scanForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const url = urlInput.value.trim();
    if (!url) { urlInput.focus(); return; }

    scanBtn.disabled = true;
    scanBtnText.textContent = 'پشکنین…';
    scanSpinner.classList.remove('hidden');
    resultsBody.innerHTML = '';
    emptyState.classList.add('hidden');
    progressBar.classList.remove('hidden');
    progressFill.style.width = '0%';

    // Reset metrics
    metricTests.textContent = '0';
    metricVulns.textContent = '0';
    metricScore.textContent = '…';
    scoreBar.style.width = '0%';
    scoreBarLabel.textContent = 'پشکنین…';

    try {
      const resp = await fetch('api/scan.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });

      progressFill.style.width = '90%';

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.error || `HTTP ${resp.status}`);
      }

      const data = await resp.json();
      renderResults(data);
      progressFill.style.width = '100%';
      setTimeout(() => { progressBar.classList.add('hidden'); }, 600);
    } catch (err) {
      emptyState.classList.remove('hidden');
      emptyState.innerHTML = `<p class="text-red-400">هەڵە: ${escHtml(err.message)}</p>`;
      progressBar.classList.add('hidden');
    } finally {
      scanBtn.disabled = false;
      scanBtnText.textContent = 'پشکنین';
      scanSpinner.classList.add('hidden');
    }
  });

  // ── Render ──
  function renderResults(data) {
    // Metrics
    metricTests.textContent    = data.total_tests ?? 0;
    metricVulns.textContent    = data.vuln_count ?? 0;
    metricForms.textContent    = data.inputs_found ?? 0;

    const score = data.score ?? 100;
    metricScore.textContent    = score + '%';
    scoreBar.style.width       = score + '%';
    scoreBar.className = 'h-full rounded-full transition-all duration-700 ' +
      (score >= 80 ? 'bg-emerald-500' : score >= 50 ? 'bg-amber-500' : 'bg-red-500');
    scoreBarLabel.textContent  = score + '% - ' +
      (score >= 80 ? 'ئاسایی' : score >= 50 ? 'مامناوەند' : 'هەستیار');

    // Vuln card colour
    if (data.vuln_count > 0) {
      metricVulnCard.className = 'bg-red-900/40 border border-red-700 rounded-2xl p-4 transition-colors';
    } else {
      metricVulnCard.className = 'bg-green-900/40 border border-green-700 rounded-2xl p-4 transition-colors';
    }

    // Table
    const vulns = data.vulnerabilities ?? [];
    resultCount.textContent = data.total_tests ?? 0;

    if (vulns.length === 0) {
      emptyState.classList.remove('hidden');
      emptyState.innerHTML = '<p class="text-emerald-400 text-lg">✓ هیچ زیانپێکهێنانێک نەدۆزرایەوە — ئاساییە.</p>';
      return;
    }
    emptyState.classList.add('hidden');

    resultsBody.innerHTML = vulns.map(v => {
      const cls = 'border-r-4 border-red-500 bg-red-900/10';
      return `<tr class="border-b border-slate-700/50 hover:bg-slate-700/40 transition ${cls}">
        <td class="px-4 py-2.5 text-xs text-slate-500">${v.id}</td>
        <td class="px-4 py-2.5">
          <span class="text-sm font-medium text-slate-200">${escHtml(v.input)}</span>
          <span class="block text-[10px] text-slate-500 dir-ltr">${v.type === 'url_param' ? 'URL param' : 'form field'}</span>
        </td>
        <td class="px-4 py-2.5 text-xs">
          <span class="px-2 py-0.5 rounded text-xs font-bold ${v.method === 'POST' ? 'bg-amber-900 text-amber-300' : 'bg-indigo-900 text-indigo-300'}">${v.method}</span>
        </td>
        <td class="px-4 py-2.5 text-xs text-slate-300 dir-ltr">
          <span title="${escHtml(v.payload_value)}">${escHtml(v.payload_name)}</span>
          <span class="block text-[10px] text-slate-600">${escHtml(v.matched_signature)}</span>
        </td>
        <td class="px-4 py-2.5">
          <span class="inline-block px-2 py-0.5 rounded text-xs font-bold bg-red-900 text-red-300">VULNERABLE</span>
        </td>
        <td class="px-4 py-2.5">
          <button class="view-detail-btn text-xs bg-slate-700 hover:bg-slate-600 text-slate-200 px-3 py-1.5 rounded-lg transition"
                  data-url="${escHtml(v.url)}"
                  data-input="${escHtml(v.input)}"
                  data-payload="${escHtml(v.payload_name)}"
                  data-sig="${escHtml(v.matched_signature)}"
                  data-preview="${escHtml(v.response_preview || '')}">
            ووردبینی
          </button>
        </td>
      </tr>`;
    }).join('');

    // Wire detail buttons
    document.querySelectorAll('.view-detail-btn').forEach(btn => {
      btn.addEventListener('click', () => openDetail(btn.dataset));
    });
  }

  // ── Detail modal ──
  function openDetail(ds) {
    modalTitle.textContent    = `${ds.input} ← ${ds.payload}`;
    modalSubtitle.textContent = `${ds.url}  |  ${ds.sig}`;

    const preview = ds.preview || 'No response preview available.';
    modalBody.innerHTML =
      `<div class="px-5 py-3 border-b border-slate-700 text-xs text-slate-400 bg-slate-800/50 dir-ltr text-left">
        <span class="text-red-400 font-bold">⚠ ${escHtml(ds.sig)}</span> detected in response
      </div>
      <pre class="p-4 text-xs text-red-300 whitespace-pre-wrap break-all dir-ltr text-left leading-relaxed">${escHtml(preview)}</pre>`;

    modalOverlay.classList.add('open');
  }

  // ── Close modal ──
  function closeModal() { modalOverlay.classList.remove('open'); }
  modalCloseBtn.addEventListener('click', closeModal);
  modalOverlay.addEventListener('click', (e) => { if (e.target === modalOverlay) closeModal(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

})();
