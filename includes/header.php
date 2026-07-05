<?php require_once __DIR__ . '/config.php'; ?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title><?= $pageTitle ?? 'BugFond' ?> — BugFond</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300..800&family=JetBrains+Mono:wght@400..700&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="<?= BASE_URL . '/assets/css/style.css' ?>">
  <script>
    tailwind.config = {
      theme: {
        extend: {
          fontFamily: {
            sans: ['Inter', 'system-ui', 'sans-serif'],
            mono: ['JetBrains Mono', 'monospace'],
          }
        }
      }
    }
  </script>
</head>
<body class="bg-[#0f172a] text-slate-200 antialiased">

  <nav class="border-b border-[#1e293b] bg-[#0f172a]/90 backdrop-blur-sm sticky top-0 z-50">
    <div class="max-w-6xl mx-auto px-4 h-14 flex items-center justify-between">
      <a href="<?= BASE_URL . '/index.php' ?>" class="text-white font-bold text-lg tracking-tight">Bug<span class="text-[#22c55e]">Fond</span></a>
      <div class="flex items-center gap-5 text-sm">
        <a href="<?= BASE_URL . '/index.php' ?>" class="nav-link <?= $activePage === 'home' ? 'active' : '' ?>">Home</a>
        <a href="<?= BASE_URL . '/learn.php' ?>" class="nav-link <?= $activePage === 'learn' ? 'active' : '' ?>">Learn</a>
        <a href="<?= BASE_URL . '/scanner.php' ?>" class="nav-link <?= $activePage === 'scanner' ? 'active' : '' ?>">Scanner</a>
        <a href="<?= BASE_URL . '/about.php' ?>" class="nav-link <?= $activePage === 'about' ? 'active' : '' ?>">About</a>
      </div>
    </div>
  </nav>
