/**
 * Directory items, comparison match cards, explainable AI evidence, item modal,
 * and activity log renderers for reclaim.
 */
window.ReclaimCases = (() => {
  const api = window.ReclaimAPI;
  const ui = window.ReclaimUI;
  const a11y = window.ReclaimA11y;

  function renderItemsGrid(itemsOverride = null) {
    const { allItems, currentItemFilter } = api.state;
    const source = itemsOverride || (currentItemFilter ? allItems.filter((i) => i.report_type === currentItemFilter) : allItems);
    const query = (document.getElementById('itemSearchInput')?.value || '').trim().toLowerCase();
    const filtered = query
      ? source.filter((i) =>
          (i.item_name || '').toLowerCase().includes(query) ||
          (i.public_summary || '').toLowerCase().includes(query) ||
          (i.location_zone || '').toLowerCase().includes(query) ||
          (i.brand || '').toLowerCase().includes(query) ||
          (i.category || '').toLowerCase().includes(query)
        )
      : source;

    const grid = document.getElementById('itemsGrid');
    if (!grid) return;

    if (!filtered.length) {
      grid.innerHTML = `
        <div class="col-span-full bg-[#141416] border border-[#27272A] rounded-lg p-10 text-center space-y-2">
          <p class="text-[14px] font-medium text-[#FAFAFA]">No matching items found</p>
          <p class="text-[13px] text-[#A1A1AA]">${query ? 'Try clearing your search query or switching filters.' : 'Submit a lost or found report to populate the directory.'}</p>
        </div>`;
      return;
    }

    grid.innerHTML = filtered.map((item) => {
      const isLost = item.report_type === 'LOST';
      const imgSrc = ui.resolveItemImageSrc(item);
      const mediaHeader = imgSrc
        ? `<div class="mb-3.5 rounded-md overflow-hidden border border-[#27272A] bg-[#09090B] h-36">
             <img src="${ui.escapeHtml(imgSrc)}" alt="${ui.escapeHtml(item.item_name)}" loading="lazy" decoding="async" data-image-fallback="card" data-category="${ui.escapeHtml(item.category || '')}" class="w-full h-full object-cover" />
           </div>`
        : '';
      return `
        <article class="bg-[#141416] border border-[#27272A] hover:border-[#3F3F46] rounded-lg p-4 sm:p-5 flex flex-col justify-between ui-transition">
          <div class="space-y-3">
            ${mediaHeader}
            <div class="flex items-start justify-between gap-2">
              <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[11px] font-medium ${isLost ? 'border-amber-900/60 bg-amber-950/30 text-amber-300' : 'border-emerald-900/60 bg-emerald-950/30 text-emerald-300'}">
                <span class="w-1.5 h-1.5 rounded-full ${isLost ? 'bg-amber-400' : 'bg-emerald-400'}"></span>
                ${ui.escapeHtml(item.report_type)}
              </span>
              <span class="text-[11px] font-mono text-[#94949E] text-right">${ui.escapeHtml(item.location_zone)}</span>
            </div>
            <div class="flex items-start gap-3">
              ${imgSrc ? '' : ui.renderItemThumbnail(item, 'w-9 h-9 mt-0.5')}
              <div class="min-w-0 space-y-1.5">
                <h2 class="text-[14px] font-semibold text-[#FAFAFA] leading-snug break-words">${ui.escapeHtml(item.item_name)}</h2>
                <p class="text-[12px] text-[#A1A1AA] leading-relaxed break-words">${ui.escapeHtml(item.public_summary || item.distinguishing_marks)}</p>
              </div>
            </div>
          </div>
          <div class="mt-4 pt-3 border-t border-[#27272A] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#94949E]">
            <span>${ui.escapeHtml(item.category || 'General')} · ${ui.escapeHtml(item.primary_color || 'Unspecified')}</span>
            <button type="button" data-action="open-item" data-item-id="${ui.escapeHtml(item.id)}"
              class="text-[12px] font-medium text-[#FAFAFA] hover:underline focus-ring rounded px-1.5 py-0.5">
              Details · <span class="font-mono text-[#A1A1AA]">${ui.formatDate(item.reported_at)}</span>
            </button>
          </div>
        </article>`;
    }).join('');
  }

  function renderOverviewItems() {
    const container = document.getElementById('overviewItemsList');
    if (!container) return;
    const { allItems } = api.state;
    if (!allItems.length) {
      container.innerHTML = '<div class="p-6 text-center text-[13px] text-[#A1A1AA]">No open reports yet.</div>';
      return;
    }
    container.innerHTML = allItems.slice(0, 5).map((item) => {
      const isLost = item.report_type === 'LOST';
      return `
        <button type="button" data-action="open-item" data-item-id="${ui.escapeHtml(item.id)}"
          class="w-full text-left px-5 py-3.5 hover:bg-[#18181B]/60 ui-transition flex items-start justify-between gap-3 focus-ring">
          <span class="flex items-start gap-3 min-w-0">
            ${ui.renderItemThumbnail(item, 'w-10 h-10 mt-0.5')}
            <span class="min-w-0 space-y-0.5 block">
              <span class="flex items-center gap-2">
                <span class="w-1.5 h-1.5 rounded-full shrink-0 ${isLost ? 'bg-amber-400' : 'bg-emerald-400'}"></span>
                <span class="text-[13px] font-medium text-[#FAFAFA] leading-snug break-words">${ui.escapeHtml(item.item_name)}</span>
              </span>
              <span class="text-[12px] text-[#94949E] leading-snug block">${ui.escapeHtml(item.location_zone)} · ${ui.escapeHtml(item.category)}</span>
            </span>
          </span>
          <span class="text-[11px] font-mono text-[#A1A1AA] shrink-0 pt-0.5">${ui.escapeHtml(item.report_type)}</span>
        </button>`;
    }).join('');
  }

  async function loadItems(reportType = api.state.currentItemFilter) {
    const url = reportType
      ? `/api/items?report_type=${encodeURIComponent(reportType)}&include_images=false`
      : '/api/items?include_images=false';
    const items = await api.requestJson(url, {}, 'Failed to load directory items');
    if (!reportType) {
      api.state.allItems = items;
      ui.updateDashboardMetrics();
      renderOverviewItems();
      renderItemsGrid();
    } else if (reportType === api.state.currentItemFilter) {
      renderItemsGrid(items);
    }
  }

  function setItemFilter(type) {
    api.state.currentItemFilter = type;
    document.querySelectorAll('.filter-btn').forEach((btn) => {
      const active = btn.dataset.itemFilter === type;
      btn.classList.toggle('bg-[#FAFAFA]', active);
      btn.classList.toggle('text-[#09090B]', active);
      btn.classList.toggle('text-[#A1A1AA]', !active);
      btn.setAttribute('aria-pressed', String(active));
    });
    if (api.state.allItems.length) {
      renderItemsGrid();
    } else {
      loadItems(type).catch((err) => ui.showBanner(err.message, 'error'));
    }
  }

  function openItemModal(itemId) {
    const item = api.state.allItems.find((i) => i.id === itemId);
    if (!item) return;
    document.getElementById('itemModalTitle').textContent = item.item_name || 'Item Details';
    document.getElementById('itemModalSubtitle').textContent = `${item.report_type} · ${item.id.slice(0, 8)}`;

    const imgSrc = ui.resolveItemImageSrc(item);
    const imgHtml = imgSrc
      ? `<div class="rounded-md overflow-hidden border border-[#27272A] bg-[#09090B] max-h-56">
           <img src="${ui.escapeHtml(imgSrc)}" alt="${ui.escapeHtml(item.item_name)}" decoding="async" data-image-fallback="modal" data-category="${ui.escapeHtml(item.category || '')}" class="w-full h-full object-contain" />
         </div>`
      : '';

    document.getElementById('itemModalBody').innerHTML = `
      ${imgHtml}
      <div class="grid grid-cols-2 gap-3 text-[12px]">
        <div class="p-3 rounded-md bg-[#09090B] border border-[#27272A]">
          <span class="text-[#94949E] block">Location Zone</span>
          <span class="text-[#FAFAFA] font-medium mt-0.5 block">${ui.escapeHtml(item.location_zone)}</span>
        </div>
        <div class="p-3 rounded-md bg-[#09090B] border border-[#27272A]">
          <span class="text-[#94949E] block">Category &amp; Brand</span>
          <span class="text-[#FAFAFA] font-medium mt-0.5 block">${ui.escapeHtml(item.category)} · ${ui.escapeHtml(item.brand || 'N/A')}</span>
        </div>
        <div class="p-3 rounded-md bg-[#09090B] border border-[#27272A]">
          <span class="text-[#94949E] block">Primary Color</span>
          <span class="text-[#FAFAFA] font-medium mt-0.5 block">${ui.escapeHtml(item.primary_color || 'N/A')}</span>
        </div>
        <div class="p-3 rounded-md bg-[#09090B] border border-[#27272A]">
          <span class="text-[#94949E] block">Reported</span>
          <span class="text-[#FAFAFA] font-medium mt-0.5 block">${ui.formatDate(item.reported_at)}</span>
        </div>
      </div>
      <div class="p-3.5 rounded-md bg-[#09090B] border border-[#27272A] space-y-1.5">
        <span class="text-[11px] uppercase tracking-wider text-[#94949E] block">Public Summary</span>
        <p class="text-[13px] text-[#FAFAFA] leading-relaxed">${ui.escapeHtml(item.public_summary || item.distinguishing_marks)}</p>
      </div>
      <p class="text-[11px] text-[#94949E]">Private verification facts and contact details are excluded from public listings.</p>
    `;
    a11y.openDialog('itemModal', closeItemModal, document.getElementById('itemModalCloseBtn'));
  }

  function closeItemModal() {
    a11y.closeDialog('itemModal');
  }

  function _resolveStatusMeta(status) {
    const resolved = status || 'PENDING_VERIFICATION';
    const verified = resolved === 'VERIFIED';
    const recovered = resolved === 'RECOVERED';
    const rejected = resolved === 'REJECTED';
    const manualReview = resolved === 'MANUAL_REVIEW_REQUIRED';
    return { verified, recovered, rejected, manualReview };
  }

  function renderOverviewMatches() {
    const container = document.getElementById('overviewMatchesList');
    if (!container) return;
    const { allMatches } = api.state;
    if (!allMatches.length) {
      container.innerHTML = `
        <div class="p-8 text-center space-y-2">
          <p class="text-[13px] font-medium text-[#FAFAFA]">No active matches yet</p>
          <p class="text-[12px] text-[#A1A1AA]">New reports are automatically compared against existing open cases.</p>
        </div>`;
      return;
    }

    container.innerHTML = allMatches.slice(0, 4).map((m) => {
      const score = m.confidence_score || 0;
      const { verified, recovered, rejected, manualReview } = _resolveStatusMeta(m.status);
      const badgeColor = (verified || recovered) ? 'text-emerald-400' : ((manualReview || rejected) ? 'text-red-400' : 'text-amber-400');
      const dotColor = (verified || recovered) ? 'bg-emerald-400' : ((manualReview || rejected) ? 'bg-red-400' : 'bg-amber-400');
      const statusText = recovered ? 'Recovered' : (verified ? 'Verified' : (manualReview ? 'Manual Review Required' : (rejected ? 'Rejected' : 'Pending Verification')));

      return `
        <div class="p-5 space-y-3.5 hover:bg-[#18181B]/30 ui-transition">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2.5">
              <span class="px-2 py-0.5 rounded bg-[#09090B] border border-[#27272A] text-[11px] font-mono tabular-nums text-[#FAFAFA]">${score}% match</span>
              <span class="inline-flex items-center gap-1.5 text-[11px] font-medium ${badgeColor}">
                <span class="w-1.5 h-1.5 rounded-full ${dotColor}"></span>
                ${statusText}
              </span>
            </div>
            <span class="text-[11px] font-mono text-[#94949E]">#${ui.escapeHtml(m.id.slice(0, 8))}</span>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div class="p-3 rounded-md bg-[#09090B] border border-[#27272A] flex items-start gap-2.5">
              ${ui.renderItemThumbnail(m.lost_item, 'w-10 h-10 mt-0.5')}
              <div class="min-w-0 space-y-0.5">
                <span class="text-[10px] font-medium uppercase tracking-wider text-amber-400 block">Lost</span>
                <p class="text-[12px] font-medium text-[#FAFAFA] leading-snug break-words">${ui.escapeHtml(m.lost_item?.item_name || 'Lost Item')}</p>
                <p class="text-[11px] text-[#94949E]">${ui.escapeHtml(m.lost_item?.location_zone || '')}</p>
              </div>
            </div>
            <div class="p-3 rounded-md bg-[#09090B] border border-[#27272A] flex items-start gap-2.5">
              ${ui.renderItemThumbnail(m.found_item, 'w-10 h-10 mt-0.5')}
              <div class="min-w-0 space-y-0.5">
                <span class="text-[10px] font-medium uppercase tracking-wider text-emerald-400 block">Found</span>
                <p class="text-[12px] font-medium text-[#FAFAFA] leading-snug break-words">${ui.escapeHtml(m.found_item?.item_name || 'Found Item')}</p>
                <p class="text-[11px] text-[#94949E]">${ui.escapeHtml(m.found_item?.location_zone || '')}</p>
              </div>
            </div>
          </div>

          <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
            <p class="text-[12px] text-[#A1A1AA] leading-relaxed break-words">${ui.escapeHtml(m.visual_match_notes || m.match_reasoning)}</p>
            ${(verified || recovered)
              ? '<button type="button" data-action="switch-view" data-view="matches" class="text-[12px] font-medium text-emerald-400 hover:underline shrink-0 self-start sm:self-center focus-ring rounded px-1">View status</button>'
              : ((manualReview || rejected)
                  ? `<span class="text-[12px] font-medium text-red-400 shrink-0 self-start sm:self-center">${rejected ? 'Closed' : 'Desk review required'}</span>`
                  : `<button type="button" data-action="open-verify" data-match-id="${ui.escapeHtml(m.id)}"
                       class="px-3.5 py-1.5 rounded-md bg-[#FAFAFA] hover:bg-[#E4E4E7] text-[#09090B] text-[12px] font-medium ui-transition shrink-0 self-start sm:self-center focus-ring">
                       Verify
                     </button>`)}
          </div>
        </div>`;
    }).join('');
  }

  function renderMatchesList() {
    const list = document.getElementById('matchesList');
    if (!list) return;
    const { allMatches, currentMatchFilter, verifiedReceipts } = api.state;
    const filtered = currentMatchFilter ? allMatches.filter((m) => m.status === currentMatchFilter) : allMatches;

    if (!filtered.length) {
      list.innerHTML = `
        <div class="bg-[#141416] border border-[#27272A] rounded-lg p-10 text-center space-y-2">
          <p class="text-[14px] font-medium text-[#FAFAFA]">No matches in this view</p>
          <p class="text-[13px] text-[#A1A1AA]">Submit a new lost or found report to trigger automated matching.</p>
        </div>`;
      return;
    }

    list.innerHTML = filtered.map((m) => {
      const score = m.confidence_score || 0;
      const { verified, recovered, rejected, manualReview } = _resolveStatusMeta(m.status);
      const receipt = verifiedReceipts[m.id];

      const statusBadgeClass = (verified || recovered)
        ? 'border-emerald-900/60 bg-emerald-950/30 text-emerald-300'
        : ((manualReview || rejected)
            ? 'border-red-900/60 bg-red-950/30 text-red-300'
            : 'border-amber-900/60 bg-amber-950/30 text-amber-300');
      const statusDotClass = (verified || recovered) ? 'bg-emerald-400' : ((manualReview || rejected) ? 'bg-red-400' : 'bg-amber-400');
      const statusText = recovered
        ? 'Recovered'
        : (verified ? 'Ownership Verified' : (manualReview ? 'Manual Review Required' : (rejected ? 'Rejected' : 'Pending Verification')));

      return `
        <article class="bg-[#141416] border ${(verified || recovered) ? 'border-emerald-900/60' : 'border-[#27272A]'} rounded-lg p-5 sm:p-6 space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex flex-wrap items-center gap-2.5">
              <span class="px-2.5 py-1 rounded bg-[#09090B] border border-[#27272A] text-[12px] font-mono font-medium tabular-nums text-[#FAFAFA]">
                ${score}% Confidence
              </span>
              <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border text-[11px] font-medium ${statusBadgeClass}">
                <span class="w-1.5 h-1.5 rounded-full ${statusDotClass}"></span>
                ${statusText}
              </span>
            </div>
            <span class="text-[11px] font-mono text-[#94949E]">Match #${ui.escapeHtml(m.id.slice(0, 8))}</span>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            ${ui.renderComparisonCard('Lost Report', 'text-amber-400', m.lost_item, 'Lost Item')}
            ${ui.renderComparisonCard('Found Report', 'text-emerald-400', m.found_item, 'Found Item')}
          </div>

          <div class="p-4 rounded-md bg-[#09090B] border border-[#27272A] space-y-3 text-[12px]">
            <p class="text-[11px] font-medium uppercase tracking-wider text-[#94949E]">Explainable Matching Evidence</p>
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-0.5">
              <div class="space-y-1">
                <span class="text-[#94949E] font-medium block">Visual &amp; Image Evidence</span>
                <p class="text-[#A1A1AA] leading-relaxed break-words">${ui.escapeHtml(m.visual_match_notes)}</p>
              </div>
              <div class="space-y-1">
                <span class="text-[#94949E] font-medium block">Description Compatibility</span>
                <p class="text-[#A1A1AA] leading-relaxed break-words">${ui.escapeHtml(m.match_reasoning)}</p>
              </div>
              <div class="space-y-1">
                <span class="text-[#94949E] font-medium block">Location &amp; Timestamp</span>
                <p class="text-[#A1A1AA] leading-relaxed break-words">${ui.escapeHtml(m.spatial_temporal_notes)}</p>
              </div>
            </div>
          </div>

          ${(receipt && verified) ? `
            <div class="p-4 rounded-md bg-[#09090B] border border-emerald-900/60 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <span class="text-[11px] font-medium uppercase tracking-wider text-emerald-400">Recovery Handoff PIN</span>
                <p class="text-[12px] text-[#A1A1AA] mt-0.5">${ui.escapeHtml(receipt.pickup_desk)}</p>
              </div>
              <div class="flex items-center gap-2.5">
                <span class="font-mono text-xl font-semibold tracking-widest text-[#FAFAFA] tabular-nums bg-[#141416] border border-[#27272A] px-3.5 py-1.5 rounded">${ui.escapeHtml(receipt.handoff_pin)}</span>
                <button type="button" data-action="copy-pin" data-pin="${ui.escapeHtml(receipt.handoff_pin)}"
                  class="px-2.5 py-1.5 rounded border border-[#27272A] bg-[#141416] text-[12px] text-[#A1A1AA] hover:text-[#FAFAFA] ui-transition focus-ring">
                  Copy
                </button>
              </div>
            </div>
          ` : ''}

          <div class="flex items-center justify-end pt-1">
            ${recovered
              ? '<span class="text-[12px] font-medium text-emerald-400">Handover completed · Item marked RECOVERED</span>'
              : (verified
                  ? '<span class="text-[12px] font-medium text-emerald-400">Verification complete · Present PIN at Security Desk</span>'
                  : (manualReview
                      ? '<span class="text-[12px] text-red-300">Insufficient private evidence — Security Desk review required</span>'
                      : (rejected
                          ? '<span class="text-[12px] text-[#94949E]">Claim closed</span>'
                          : `<button type="button" data-action="open-verify" data-match-id="${ui.escapeHtml(m.id)}"
                              class="px-4 py-2 rounded-md bg-[#FAFAFA] hover:bg-[#E4E4E7] text-[#09090B] text-[13px] font-medium ui-transition focus-ring">
                              Verify Ownership
                            </button>`)))}
          </div>
        </article>`;
    }).join('');
  }

  async function loadMatches() {
    api.state.allMatches = await api.requestJson('/api/matches?include_images=false', {}, 'Failed to load matches');
    ui.updateDashboardMetrics();
    renderOverviewMatches();
    renderMatchesList();
  }

  function setMatchFilter(status) {
    api.state.currentMatchFilter = status;
    document.querySelectorAll('.match-filter-btn').forEach((btn) => {
      const active = btn.dataset.matchFilter === status;
      btn.classList.toggle('bg-[#FAFAFA]', active);
      btn.classList.toggle('text-[#09090B]', active);
      btn.classList.toggle('text-[#A1A1AA]', !active);
      btn.setAttribute('aria-pressed', String(active));
    });
    renderMatchesList();
  }

  function renderOverviewActivity(logs) {
    const container = document.getElementById('overviewActivityList');
    if (!container) return;
    if (!logs || !logs.length) {
      container.innerHTML = '<div class="p-6 text-center text-[13px] text-[#A1A1AA]">No activity recorded yet.</div>';
      return;
    }
    container.innerHTML = logs.slice(-5).reverse().map((l) => `
      <div class="px-5 py-3 flex items-start justify-between gap-3">
        <div class="min-w-0 space-y-0.5">
          <p class="text-[12px] font-medium text-[#FAFAFA] break-words">${ui.escapeHtml(l.action)}</p>
          <p class="text-[11px] font-mono text-[#94949E]">${ui.escapeHtml(l.agent_name)} · Item #${ui.escapeHtml(String(l.item_id || '').slice(0, 8))}</p>
        </div>
        <div class="text-right shrink-0 space-y-0.5">
          <span class="text-[11px] font-mono text-[#A1A1AA] tabular-nums block">${l.latency_ms ?? 0} ms</span>
          <span class="text-[11px] text-[#94949E] block">${ui.formatDate(l.timestamp)}</span>
        </div>
      </div>
    `).join('');
  }

  async function loadAuditLogs() {
    try {
      const logs = await api.requestJson('/api/audit-logs', {}, 'Failed to load logs');
      renderOverviewActivity(logs);
      if (logs && logs.length) {
        ui.renderTrace(logs.slice(-12).reverse().map((l) => ({
          agent: l.agent_name,
          action: l.action,
          latency_ms: l.latency_ms,
          status: l.status || 'SUCCESS',
          detail: l.detail || `Item ${String(l.item_id || '').slice(0, 8)} · ${ui.formatDate(l.timestamp)}`,
        })));
      }
    } catch (err) {
      console.warn('[reclaim] Audit logs unavailable', err);
    }
  }

  return {
    closeItemModal,
    loadAuditLogs,
    loadItems,
    loadMatches,
    openItemModal,
    renderItemsGrid,
    setItemFilter,
    setMatchFilter,
  };
})();
