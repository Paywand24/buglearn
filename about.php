<?php
$pageTitle = 'About BugFond';
$activePage = 'about';
require_once 'includes/config.php';
include 'includes/header.php';
?>

<section class="max-w-3xl mx-auto px-4 py-16">
  <div class="text-center mb-10">
    <span class="text-xs font-bold tracking-[.2em] uppercase text-[#06b6d4]">About</span>
    <h1 class="text-3xl md:text-4xl font-bold text-white mt-2">About BugFond</h1>
  </div>

  <div class="card-base p-6 md:p-8 space-y-5 text-slate-400 text-sm leading-relaxed">
    <p><strong class="text-white">BugFond</strong> is an educational platform designed to help developers, security researchers, and students understand common web application vulnerabilities through structured content and simulated scanning tools.</p>

    <h2 class="text-white font-bold text-base">What We Cover</h2>
    <ul class="space-y-1.5 text-[.82rem]">
      <?php
      $vulns = require 'includes/vulnerabilities-data.php';
      foreach ($vulns as $v):
      ?>
      <li><span class="text-[#22c55e]">&#9656;</span> <strong class="text-white"><?= $v['title'] ?></strong> — <?= $v['symptoms'] ?></li>
      <?php endforeach; ?>
    </ul>

    <h2 class="text-white font-bold text-base">How The Scanner Works</h2>
    <p>The scanner engine parses every query parameter from the URL you provide, runs regex pattern signatures against each value to detect SQLi, XSS, LFI, SSTI, CMDi, and Open Redirect patterns, then renders a structured diagnostic report with severity ratings and remediation pulled from the platform's knowledge base.</p>

    <h2 class="text-white font-bold text-base">Disclaimer</h2>
    <div class="bg-amber-500/10 border border-amber-500/30 rounded-lg p-4">
      <p class="text-[.75rem] text-amber-300">This platform is for <strong>educational purposes only</strong>. The simulated scanner does not perform real attacks against any system. Always ensure you have explicit written permission before testing any security tool against a target you do not own.</p>
    </div>

    <h2 class="text-white font-bold text-base">Technology</h2>
    <p>Built with PHP, vanilla JavaScript, and Tailwind CSS. The scanner runs on XAMPP. Source code is available for educational reference.</p>
  </div>
</section>

<?php include 'includes/footer.php'; ?>
