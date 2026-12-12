/**
 * Shared UI utilities, navigation, escaping, upload dropzone, and pipeline trace rendering.
 */
(function initReclaimUI() {
  const VIEW_META = {
    overview: { title: 'Overview', subtitle: "Lost doesn't mean gone." },
    report: { title: 'Report Item', subtitle: 'Submit a lost or found case' },
    items: { title: 'Directory', subtitle: 'Public privacy-redacted listings' },
    matches: { title: 'Matches & Recovery', subtitle: 'Verify ownership and issue pickup PINs' },
    desk: { title: 'Security Desk', subtitle: 'Staff PIN redemption and manual review' },
    activity: { title: 'Pipeline & Logs', subtitle: 'Execution trace and audit history' },
  };

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"']/g, (m) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[m]));
  }

  function formatDate(isoStr) {
    if (!isoStr) return '—';
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return escapeHtml(isoStr);
    return (
      d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) +
      ' · ' +
      d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    );
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1048576).toFixed(2)} MB`;
  }

  function getCategoryIconSvg(category) {
    const cat = (category || '').toLowerCase();
    if (cat.includes('electron') || cat.includes('audio') || cat.includes('phone') || cat.includes('laptop') || cat.includes('tech')) {
      return '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="12" rx="2"/><path d="M2 20h20"/></svg>';
    }
    if (cat.includes('bag') || cat.includes('backpack') || cat.includes('luggage')) {
      return '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 20V8a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v12"/><path d="M4 10h16v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8z"/><path d="M9 10v4h6v-4"/></svg>';
    }
    if (cat.includes('wallet') || cat.includes('card') || cat.includes('id') || cat.includes('document')) {
      return '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20"/></svg>';
    }
    if (cat.includes('key')) {
      return '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>';
    }
    if (cat.includes('bottle') || cat.includes('drink') || cat.includes('flask')) {
      return '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 2h4v3l2 3v12a2 2 0 0 1-2 2h-4a2 2 0 0 1-2-2V8l2-3V2z"/></svg>';
    }
    if (cat.includes('cloth') || cat.includes('apparel') || cat.includes('watch') || cat.includes('access')) {
      return '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.38 3.46 16 2a4 4 0 0 1-8 0L3.62 3.46a2 2 0 0 0-1.34 2.23l.58 3.47a1 1 0 0 0 .99.84H6v10c0 1.1.9 2 2 2h8a2 2 0 0 0 2-2V10h2.15a1 1 0 0 0 .99-.84l.58-3.47a2 2 0 0 0-1.34-2.23z"/></svg>';
    }
    return '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5M12 22V12"/></svg>';
  }

  function resolveItemImageSrc(item) {
    if (item && item.image_url) return String(item.image_url);
    if (item && item.image_b64) {
      const raw = String(item.image_b64);
      return raw.startsWith('data:') ? raw : `data:image/jpeg;base64,${raw}`;
    }
    return '';
  }

  function renderItemThumbnail(item, sizeClass = 'w-11 h-11') {
    const src = resolveItemImageSrc(item);
    const category = item?.category || '';
    if (src) {
      return `<img src="${escapeHtml(src)}" alt="${escapeHtml(item.item_name || 'Item photo')}" loading="lazy" decoding="async" data-image-fallback="thumbnail" data-category="${escapeHtml(category)}" data-size-class="${escapeHtml(sizeClass)}" class="${sizeClass} rounded-md object-cover border border-[#27272A] bg-[#09090B] shrink-0" />`;
    }
    return `<div class="${sizeClass} rounded-md border border-[#27272A] bg-[#09090B] flex items-center justify-center text-[#A1A1AA] shrink-0" aria-hidden="true">${getCategoryIconSvg(category)}</div>`;
  }

  function handleImageError(img) {
    if (!img || img.tagName !== 'IMG' || !img.dataset.imageFallback) return;
    if (img.dataset.fallbackHandled === 'true') return;
    img.dataset.fallbackHandled = 'true';
    img.removeAttribute('src');

    const mode = img.dataset.imageFallback;
    const category = img.dataset.category || '';
    const wrapper = document.createElement('div');
    wrapper.setAttribute('aria-hidden', 'true');
    if (mode === 'thumbnail') {
      const sizeClass = img.dataset.sizeClass || 'w-11 h-11';
      wrapper.className = `${sizeClass} rounded-md border border-[#27272A] bg-[#09090B] flex items-center justify-center text-[#A1A1AA] shrink-0`;
    } else {
      wrapper.className = 'w-full h-full min-h-[5rem] flex items-center justify-center text-[#A1A1AA]';
    }
    wrapper.innerHTML = getCategoryIconSvg(category);
    img.replaceWith(wrapper);
  }

  function renderComparisonCard(label, accentClass, item, fallbackName) {
    const name = item?.item_name || fallbackName;
    const zone = item?.location_zone || 'Unknown zone';
    const category = item?.category || 'General';
    const color = item?.primary_color || '';
    const brand = item?.brand || '';
    const metaParts = [zone, category, brand && brand !== 'Unknown' ? brand : '', color && color !== 'Unknown' ? color : ''].filter(Boolean);

    return `
      <div class="p-3.5 rounded-md bg-[#09090B] border border-[#27272A] space-y-2.5">
        <div class="flex items-center justify-between gap-2">
          <span class="text-[11px] font-medium uppercase tracking-wider ${accentClass}">${escapeHtml(label)}</span>
          ${item?.reported_at ? `<span class="text-[11px] font-mono text-[#94949E]">${formatDate(item.reported_at)}</span>` : ''}
        </div>
        <div class="flex items-start gap-3">
          ${renderItemThumbnail(item, 'w-12 h-12')}
          <div class="min-w-0 space-y-1">
            <p class="text-[13px] font-semibold text-[#FAFAFA] leading-snug break-words">${escapeHtml(name)}</p>
            <p class="text-[12px] text-[#A1A1AA] leading-snug break-words">${escapeHtml(metaParts.join(' · '))}</p>
          </div>
        </div>
        ${item?.public_summary ? `<p class="text-[12px] text-[#A1A1AA] leading-relaxed pt-2 border-t border-[#27272A]/70 break-words">${escapeHtml(item.public_summary)}</p>` : ''}
      </div>`;
  }

  function showBanner(message, variant = 'neutral') {
    const banner = document.getElementById('globalBanner');
    const dot = document.getElementById('globalBannerDot');
    const text = document.getElementById('globalBannerText');
    if (!banner || !dot || !text) return;

    banner.className = 'mx-4 sm:mx-6 lg:mx-8 mt-4 px-4 py-3 rounded-lg border text-[13px] flex items-center justify-between gap-3';
    if (variant === 'error') {
      banner.classList.add('bg-red-950/30', 'border-red-900/60', 'text-red-200');
      dot.className = 'w-1.5 h-1.5 rounded-full bg-red-400 shrink-0';
      window.ReclaimA11y?.announceStatus(message, 'assertive');
    } else if (variant === 'success') {
      banner.classList.add('bg-emerald-950/30', 'border-emerald-900/60', 'text-emerald-200');
      dot.className = 'w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0';
      window.ReclaimA11y?.announceStatus(message, 'polite');
    } else {
      banner.classList.add('bg-[#141416]', 'border-[#27272A]', 'text-[#FAFAFA]');
      dot.className = 'w-1.5 h-1.5 rounded-full bg-[#A1A1AA] shrink-0';
      window.ReclaimA11y?.announceStatus(message, 'polite');
    }
    text.textContent = message;
  }

  function hideBanner() {
    document.getElementById('globalBanner')?.classList.add('hidden');
  }

  function toggleMobileSidebar(open) {
    const sidebar = document.getElementById('sidebar');
    const backdrop = document.getElementById('sidebarBackdrop');
    if (!sidebar || !backdrop) return;

    if (open) {
      sidebar.classList.remove('-translate-x-full');
      backdrop.classList.remove('hidden');
      window.ReclaimA11y?.syncSidebarAccessibility(true);
      const closeBtn = document.getElementById('mobileCloseBtn');
      if (window.innerWidth < 1024 && closeBtn) {
        requestAnimationFrame(() => closeBtn.focus());
      }
    } else {
      sidebar.classList.add('-translate-x-full');
      backdrop.classList.add('hidden');
      window.ReclaimA11y?.syncSidebarAccessibility(false);
      if (window.innerWidth < 1024 && sidebar.contains(document.activeElement)) {
        document.getElementById('mobileMenuBtn')?.focus();
      }
    }
  }

  function closeNotificationsPopover() {
    const pop = document.getElementById('notifPopover');
    const btn = document.getElementById('notifBtn');
    if (pop && !pop.classList.contains('hidden')) {
      pop.classList.add('hidden');
      if (btn) btn.setAttribute('aria-expanded', 'false');
    }
  }

  function closeAllOverlays() {
    window.ReclaimA11y?.closeDialog('verifyModal');
    window.ReclaimA11y?.closeDialog('itemModal');
    toggleMobileSidebar(false);
    closeNotificationsPopover();
  }

  function switchView(viewName) {
    if (!VIEW_META[viewName]) viewName = 'overview';
    window.ReclaimAPI.state.currentView = viewName;

    Object.keys(VIEW_META).forEach((v) => {
      const el = document.getElementById(`view-${v}`);
      if (!el) return;
      const active = v === viewName;
      el.classList.toggle('hidden', !active);
      el.setAttribute('aria-hidden', String(!active));
    });

    document.querySelectorAll('.nav-item').forEach((btn) => {
      const isActive = btn.dataset.nav === viewName;
      btn.classList.toggle('bg-[#18181B]', isActive);
      btn.classList.toggle('text-[#FAFAFA]', isActive);
      btn.classList.toggle('text-[#A1A1AA]', !isActive);
      btn.setAttribute('aria-current', isActive ? 'page' : 'false');
      const icon = btn.querySelector('svg');
      if (icon) {
        icon.classList.toggle('text-[#FAFAFA]', isActive);
        icon.classList.toggle('text-[#A1A1AA]', !isActive);
      }
    });

    document.getElementById('topbarTitle').textContent = VIEW_META[viewName].title;
    document.getElementById('topbarSubtitle').textContent = VIEW_META[viewName].subtitle;

    if (viewName === 'desk' && window.ReclaimAPI.getStaffToken()) {
      window.ReclaimDesk?.loadStaffDesk();
    }
    toggleMobileSidebar(false);
  }

  function openReportShortcut(type) {
    const select = document.getElementById('report_type');
    if (select && (type === 'LOST' || type === 'FOUND')) {
      select.value = type;
    }
    switchView('report');
    requestAnimationFrame(() => document.getElementById('report_type')?.focus());
  }

  function previewFile(input) {
    const file = input?.files && input.files[0];
    const label = document.getElementById('fileLabel');
    const wrap = document.getElementById('imagePreviewWrap');
    const thumb = document.getElementById('imagePreviewThumb');
    const nameEl = document.getElementById('imagePreviewName');
    const sizeEl = document.getElementById('imagePreviewSize');

    if (!file) {
      clearSelectedImage(false);
      return;
    }
    if (file.size > 4 * 1024 * 1024) {
      showBanner('Image exceeds the 4 MB limit. Please choose a smaller file.', 'error');
      clearSelectedImage(true);
      return;
    }

    label.textContent = 'Replace attached photo';
    nameEl.textContent = file.name;
    sizeEl.textContent = formatBytes(file.size);
    wrap.classList.remove('hidden');

    const reader = new FileReader();
    reader.onload = (ev) => {
      thumb.src = ev.target.result;
    };
    reader.readAsDataURL(file);
  }

  function clearSelectedImage(resetInput = true) {
    const input = document.getElementById('image');
    if (resetInput && input) input.value = '';
    document.getElementById('fileLabel').textContent = 'Click to upload or drag a photo';
    document.getElementById('imagePreviewWrap').classList.add('hidden');
    document.getElementById('imagePreviewThumb').src = '';
  }

  function resetReportForm() {
    document.getElementById('reportForm')?.reset();
    clearSelectedImage(false);
    document.getElementById('submissionResultCard')?.classList.add('hidden');
  }

  function setupDropzone() {
    const dz = document.getElementById('dropzone');
    const input = document.getElementById('image');
    if (!dz || !input) return;

    input.addEventListener('change', () => previewFile(input));
    ['dragenter', 'dragover'].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.add('border-[#FAFAFA]');
      });
    });
    ['dragleave', 'drop'].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.remove('border-[#FAFAFA]');
      });
    });
    dz.addEventListener('drop', (e) => {
      const files = e.dataTransfer?.files;
      if (files && files.length) {
        input.files = files;
        previewFile(input);
      }
    });
  }

  function highlightAgent(agentName) {
    document.querySelectorAll('.agent-pill').forEach((el) => {
      el.classList.remove('border-[#FAFAFA]', 'text-[#FAFAFA]', 'bg-[#18181B]');
      el.classList.add('border-[#27272A]', 'text-[#A1A1AA]', 'bg-[#09090B]');
    });
    const pill = document.getElementById(`pill-${agentName}`);
    if (pill) {
      pill.classList.remove('border-[#27272A]', 'text-[#A1A1AA]', 'bg-[#09090B]');
      pill.classList.add('border-[#FAFAFA]', 'text-[#FAFAFA]', 'bg-[#18181B]');
    }
  }

  function renderTrace(traces) {
    const panel = document.getElementById('tracePanel');
    if (!panel || !traces || !traces.length) return;
    panel.innerHTML = traces.map((t) => {
      highlightAgent(t.agent);
      const ok = !['error', 'failed', 'rate_limited'].includes((t.status || '').toLowerCase());
      return `
        <div class="px-5 py-3.5 flex items-start justify-between gap-4 hover:bg-[#18181B]/50 ui-transition">
          <div class="min-w-0 space-y-1">
            <div class="flex flex-wrap items-center gap-2">
              <span class="px-2 py-0.5 rounded bg-[#09090B] border border-[#27272A] text-[#FAFAFA] text-[11px]">${escapeHtml(t.agent)}</span>
              <span class="text-[#FAFAFA]">${escapeHtml(t.action)}</span>
            </div>
            <p class="text-[#A1A1AA] text-[11px] leading-relaxed">${escapeHtml(t.detail || '')}</p>
          </div>
          <div class="text-right shrink-0 space-y-1">
            <span class="inline-block px-2 py-0.5 rounded text-[11px] border ${ok ? 'border-emerald-900/70 bg-emerald-950/30 text-emerald-400' : 'border-red-900/70 bg-red-950/30 text-red-400'}">${escapeHtml(t.status || 'OK')}</span>
            <div class="text-[#94949E] text-[11px] tabular-nums">${t.latency_ms ?? 0} ms</div>
          </div>
        </div>`;
    }).join('');
    const latestComplete = traces.find((t) => t.action === 'complete_report_pipeline');
    const lastMs = latestComplete ? (latestComplete.latency_ms ?? 0) : (traces[0]?.latency_ms ?? 0);
    document.getElementById('statLatency').textContent = `Last run: ${lastMs} ms`;
  }

  function updateDashboardMetrics() {
    const { allItems, allMatches } = window.ReclaimAPI.state;
    const lostCount = allItems.filter((i) => i.report_type === 'LOST').length;
    const foundCount = allItems.filter((i) => i.report_type === 'FOUND').length;
    const pendingCount = allMatches.filter((m) => m.status !== 'VERIFIED' && m.status !== 'RECOVERED').length;
    const verifiedCount = allMatches.filter((m) => m.status === 'VERIFIED' || m.status === 'RECOVERED').length;

    document.getElementById('statItems').textContent = allItems.length;
    document.getElementById('statItemsBreakdown').textContent = `${lostCount} lost · ${foundCount} found`;
    document.getElementById('navCountItems').textContent = allItems.length;

    document.getElementById('statMatches').textContent = allMatches.length;
    document.getElementById('statPendingMatches').textContent = `${pendingCount} pending verification`;
    document.getElementById('navCountMatches').textContent = allMatches.length;
    document.getElementById('statVerified').textContent = verifiedCount;

    if (allMatches.length > 0) {
      const avg = Math.round(allMatches.reduce((acc, m) => acc + (m.confidence_score || 0), 0) / allMatches.length);
      document.getElementById('statAvgConfidence').textContent = `${avg}%`;
    } else {
      document.getElementById('statAvgConfidence').textContent = '—';
    }
  }

  async function copyPin(pin, btn) {
    try {
      await navigator.clipboard.writeText(pin);
      const orig = btn.textContent;
      btn.textContent = 'Copied';
      window.ReclaimA11y?.announceStatus('Copied to clipboard.', 'polite');
      setTimeout(() => { btn.textContent = orig; }, 1500);
    } catch (_) {
      showBanner(`Handoff PIN: ${pin}`, 'success');
    }
  }

  window.ReclaimUI = {
    escapeHtml,
    formatDate,
    resolveItemImageSrc,
    renderItemThumbnail,
    handleImageError,
    renderComparisonCard,
    showBanner,
    hideBanner,
    toggleMobileSidebar,
    closeNotificationsPopover,
    closeAllOverlays,
    switchView,
    openReportShortcut,
    previewFile,
    clearSelectedImage,
    resetReportForm,
    setupDropzone,
    renderTrace,
    updateDashboardMetrics,
    copyPin,
  };
})();
