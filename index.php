<?php
$pageTitle = 'Learn Web Security Vulnerabilities';
$activePage = 'home';
require_once 'includes/config.php';
$vulns = require 'includes/vulnerabilities-data.php';
include 'includes/header.php';
?>

<!-- ─── HERO ─── -->
<section class="hero-grid min-h-[70vh] flex items-center">
  <div class="max-w-5xl mx-auto px-4 py-20 text-center relative z-10">
    <span class="text-xs font-bold tracking-[.2em] uppercase text-[#06b6d4]">Educational Security Platform</span>
    <h1 class="text-5xl md:text-6xl font-bold text-white mt-4 leading-tight">
      Master Web<br>
      <span class="text-[#22c55e] text-neon">Vulnerabilities</span>
    </h1>
    <p class="text-slate-400 mt-4 text-base max-w-2xl mx-auto">
      Understand how attackers exploit SQL Injection, XSS, LFI, and more —
      then test any URL with our simulated scanner engine.
    </p>
    <div class="flex flex-wrap items-center justify-center gap-4 mt-8">
      <a href="<?= BASE_URL . '/learn.php' ?>"
        class="bg-[#22c55e] text-[#0f172a] font-bold px-7 py-3.5 rounded-xl text-sm hover:bg-[#16a34a] transition-all glow-green">
        Start Learning
      </a>
      <a href="<?= BASE_URL . '/scanner.php' ?>"
        class="border border-[#1e293b] text-slate-300 font-semibold px-7 py-3.5 rounded-xl text-sm hover:border-[#22c55e] hover:text-[#22c55e] transition-all">
        Open Scanner
      </a>
    </div>
  </div>
</section>

<!-- ─── FEATURES ─── -->
<section class="max-w-5xl mx-auto px-4 py-20">
  <div class="text-center mb-12">
    <h2 class="text-3xl md:text-4xl font-bold text-white">What You Get</h2>
    <div class="divider mt-4"></div>
  </div>
  <div class="grid md:grid-cols-3 gap-5">
    <div class="card-base p-6 text-center">
      <div class="text-3xl mb-3">&#128214;</div>
      <h3 class="text-white font-bold text-sm mb-2">Structured Learning</h3>
      <p class="text-slate-500 text-xs leading-relaxed">Deep dives into each vulnerability class — from SQLi to SSTI — with real payload examples.</p>
    </div>
    <div class="card-base p-6 text-center">
      <div class="text-3xl mb-3">&#128269;</div>
      <h3 class="text-white font-bold text-sm mb-2">URL Scanner</h3>
      <p class="text-slate-500 text-xs leading-relaxed">Paste any URL and scan for SQLi, XSS, LFI, Command Injection, SSTI, and more.</p>
    </div>
    <div class="card-base p-6 text-center">
      <div class="text-3xl mb-3">&#128200;</div>
      <h3 class="text-white font-bold text-sm mb-2">Detailed Reports</h3>
      <p class="text-slate-500 text-xs leading-relaxed">Get structured findings with severity ratings, evidence logs, and remediation steps.</p>
    </div>
  </div>
</section>

<!-- ─── VULN CATEGORIES (from centralized data) ─── -->
<section class="max-w-5xl mx-auto px-4 py-16">
  <div class="text-center mb-10">
    <h2 class="text-3xl font-bold text-white">Vulnerability Categories</h2>
    <p class="text-slate-500 text-sm mt-2">6 bug classes covered in depth</p>
  </div>
  <div class="grid sm:grid-cols-2 md:grid-cols-3 gap-4">

    <?php foreach ($vulns as $id => $v): ?>
    <a href="<?= BASE_URL . '/learn.php#' . $v['slug'] ?>" class="card-base p-5 flex items-start gap-3 no-underline">
      <div class="cat-icon" style="background:<?= $v['color'] ?>15;color:<?= $v['color'] ?>"><?= $v['icon'] ?></div>
      <div>
        <div class="text-white text-sm font-bold"><?= $v['titleShort'] ?></div>
        <div class="text-slate-500 text-[.65rem] mt-0.5"><?= $v['symptoms'] ?></div>
      </div>
    </a>
    <?php endforeach; ?>

  </div>
</section>

<?php include 'includes/footer.php'; ?>
