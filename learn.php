<?php
$pageTitle = 'Learn Web Vulnerabilities';
$activePage = 'learn';
require_once 'includes/config.php';
$bugs = require 'includes/vulnerabilities-data.php';
include 'includes/header.php';
?>

<section class="max-w-5xl mx-auto px-4 py-16">
  <div class="text-center mb-12">
    <span class="text-xs font-bold tracking-[.2em] uppercase text-[#06b6d4]">Knowledge Base</span>
    <h1 class="text-3xl md:text-4xl font-bold text-white mt-2">Vulnerability Deep Dives</h1>
    <p class="text-slate-400 text-sm mt-2 max-w-xl mx-auto">Each section covers the mechanism, attack patterns, payload examples, and remediation.</p>
  </div>

  <?php foreach ($bugs as $id => $b): ?>

  <section id="<?= $b['slug'] ?>" class="mb-16 fade-in">
    <div class="card-base p-6 md:p-8">
      <div class="flex items-start gap-4">
        <div class="cat-icon" style="background:<?= $b['color'] ?>15;color:<?= $b['color'] ?>;width:3.25rem;height:3.25rem;font-size:1.6rem;"><?= $b['icon'] ?></div>
        <div class="flex-1 min-w-0">
          <h2 class="text-xl md:text-2xl font-bold text-white"><?= $b['title'] ?></h2>
          <p class="text-slate-400 text-sm mt-2 leading-relaxed"><?= $b['desc'] ?></p>

          <div class="mt-4 grid md:grid-cols-2 gap-4">
            <div>
              <span class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold">Symptoms</span>
              <p class="text-[.75rem] text-slate-400 mt-0.5"><?= $b['symptoms'] ?></p>
            </div>
            <div>
              <span class="text-[.6rem] text-slate-600 uppercase tracking-wider font-bold">Example Payloads</span>
              <div class="mt-1 space-y-1">
                <?php foreach ($b['payloads'] as $pl): ?>
                <code class="block bg-[#050505] text-[#22c55e] text-[.65rem] px-3 py-1.5 rounded-md border border-[#121212] overflow-x-auto"><?= htmlspecialchars($pl) ?></code>
                <?php endforeach; ?>
              </div>
            </div>
          </div>

          <div class="mt-4 bg-[#22c55e]/8 border border-[#22c55e]/25 rounded-lg p-4">
            <span class="text-[.6rem] text-[#22c55e] uppercase tracking-wider font-bold">&#10003; Remediation</span>
            <p class="text-[.7rem] text-slate-400 mt-1"><?= $b['remediation'] ?></p>
          </div>

          <?php if ($b['link']): ?>
          <div class="mt-4">
            <a href="<?= $b['link'] ?>" class="inline-block bg-[#22c55e] text-[#0f172a] font-bold text-xs px-5 py-2.5 rounded-lg hover:bg-[#16a34a] transition-all"><?= $b['linkLabel'] ?></a>
          </div>
          <?php endif; ?>

        </div>
      </div>
    </div>
  </section>

  <?php endforeach; ?>

</section>

<script>
  const observer = new IntersectionObserver((entries) => {
    entries.forEach(e => { if (e.isIntersecting) e.target.classList.add('visible'); });
  }, { threshold: 0.15 });
  document.querySelectorAll('.fade-in').forEach(el => observer.observe(el));
</script>

<?php include 'includes/footer.php'; ?>
