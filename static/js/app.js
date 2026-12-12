/**
 * Main application bootstrap, report submission, global refresh, and delegated event routing.
 */
(function initReclaimApp() {
  const api = window.ReclaimAPI;
  const ui = window.ReclaimUI;
  const a11y = window.ReclaimA11y;
  const cases = window.ReclaimCases;
  const verify = window.ReclaimVerify;
  const desk = window.ReclaimDesk;

  async function refreshAll() {
    const icon = document.getElementById('refreshIcon');
    if (icon) icon.classList.add('animate-spin');
    try {
      await Promise.all([
        cases.loadItems(''),
        cases.loadMatches(),
        cases.loadAuditLogs(),
        verify.loadNotifications(),
      ]);
    } catch (err) {
      ui.showBanner(err.message || 'Failed to refresh data.', 'error');
    } finally {
      if (icon) icon.classList.remove('animate-spin');
    }
  }

  function _renderSubmissionReceipt(data) {
    const item = data.item;
    const matchCount = Array.isArray(data.matches) ? data.matches.length : 0;
    const resultBody = document.getElementById('submissionResultBody');
    resultBody.innerHTML = `
      <div>
        <p class="text-[14px] font-semibold text-[#FAFAFA]">${ui.escapeHtml(item.item_name)}</p>
        <p class="text-[12px] text-[#A1A1AA] mt-1">${ui.escapeHtml(item.public_summary)}</p>
      </div>
      <div class="flex flex-wrap gap-2 text-[11px] font-mono text-[#A1A1AA]">
        <span class="px-2 py-0.5 rounded bg-[#09090B] border border-[#27272A]">${ui.escapeHtml(item.report_type)}</span>
        <span class="px-2 py-0.5 rounded bg-[#09090B] border border-[#27272A]">${ui.escapeHtml(item.category)}</span>
        <span class="px-2 py-0.5 rounded bg-[#09090B] border border-[#27272A]">${ui.escapeHtml(item.location_zone)}</span>
      </div>
      ${data.claim_token ? `
        <div class="p-3 rounded-md bg-[#09090B] border border-[#27272A] space-y-1.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[11px] text-[#94949E]">Private Claim Token (save for verification)</span>
            <button type="button" data-action="copy-pin" data-pin="${ui.escapeHtml(data.claim_token)}" class="text-[11px] text-[#FAFAFA] hover:underline focus-ring rounded px-1">Copy</button>
          </div>
          <p class="font-mono text-[11px] text-[#FAFAFA] break-all">${ui.escapeHtml(data.claim_token)}</p>
        </div>
      ` : ''}
      <div class="pt-2 border-t border-[#27272A] flex items-center justify-between">
        <span class="text-[12px] text-[#A1A1AA]">${matchCount ? `${matchCount} potential match${matchCount > 1 ? 'es' : ''} found` : 'No immediate matches yet'}</span>
        ${matchCount ? '<button type="button" data-action="switch-view" data-view="matches" class="text-[12px] font-medium text-[#FAFAFA] hover:underline focus-ring rounded px-1">Review matches</button>' : ''}
      </div>
    `;
    document.getElementById('submissionResultCard')?.classList.remove('hidden');
  }

  function setupReportSubmission() {
    document.getElementById('reportForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('submitBtn');
      const origHtml = btn.innerHTML;
      btn.disabled = true;
      btn.textContent = 'Submitting & Analyzing...';
      a11y.announceStatus('Submitting report and analyzing item details.', 'polite');

      try {
        const formData = new FormData(e.target);
        const rawReportedAt = formData.get('reported_at');
        if (rawReportedAt && typeof rawReportedAt === 'string' && rawReportedAt.trim()) {
          const parsedLocal = new Date(rawReportedAt);
          if (!Number.isNaN(parsedLocal.getTime())) {
            formData.set('reported_at', parsedLocal.toISOString());
          }
        }

        const data = await api.requestJson('/api/reports', { method: 'POST', body: formData }, 'Report submission failed');
        if (data.claim_token && data.item?.id) api.saveClaimToken(data.item.id, data.claim_token);
        if (data.trace) ui.renderTrace(data.trace);
        _renderSubmissionReceipt(data);

        e.target.reset();
        ui.clearSelectedImage(false);
        ui.showBanner('Report recorded and scanned for matches.', 'success');
        await Promise.all([cases.loadItems(''), cases.loadMatches(), verify.loadNotifications()]);
      } catch (err) {
        ui.showBanner(err.message || 'Unable to submit report.', 'error');
      } finally {
        btn.disabled = false;
        btn.innerHTML = origHtml;
      }
    });
  }

  function _handleActionClick(el, e) {
    switch (el.dataset.action) {
      case 'switch-view':
        if (el.getAttribute('href')) e.preventDefault();
        ui.switchView(el.dataset.view);
        break;
      case 'toggle-sidebar':
        ui.toggleMobileSidebar(el.dataset.open === 'true');
        break;
      case 'open-report':
        ui.openReportShortcut(el.dataset.reportType);
        break;
      case 'toggle-notifs':
        verify.toggleNotificationsPopover();
        break;
      case 'notif-view-matches':
        ui.closeNotificationsPopover();
        ui.switchView('matches');
        break;
      case 'mark-notif-read':
        verify.markNotificationRead(el.dataset.notifId);
        break;
      case 'refresh-all':
        refreshAll();
        break;
      case 'hide-banner':
        ui.hideBanner();
        break;
      case 'clear-image':
        ui.clearSelectedImage(true);
        break;
      case 'reset-report-form':
        ui.resetReportForm();
        break;
      case 'open-item':
        cases.openItemModal(el.dataset.itemId);
        break;
      case 'close-item':
        cases.closeItemModal();
        break;
      case 'open-verify':
        verify.openVerifyModal(el.dataset.matchId);
        break;
      case 'close-verify':
        verify.closeModal();
        break;
      case 'complete-verify':
        verify.closeModal();
        refreshAll();
        break;
      case 'copy-pin':
        ui.copyPin(el.dataset.pin, el);
        break;
      case 'clear-staff':
        desk.clearStaffSession();
        break;
      case 'load-desk':
        desk.loadStaffDesk();
        break;
      case 'desk-review':
        desk.submitManualReview(el.dataset.matchId, el.dataset.decision);
        break;
      case 'reset-demo':
        verify.resetDemoData(refreshAll);
        break;
      case 'run-demo':
        verify.runLiveDemo(refreshAll);
        break;
      default:
        break;
    }
  }

  function setupDelegatedEvents() {
    document.addEventListener('error', (e) => {
      if (e.target && e.target.tagName === 'IMG' && e.target.dataset.imageFallback) {
        ui.handleImageError(e.target);
      }
    }, true);
    document.getElementById('itemSearchInput')?.addEventListener('input', () => cases.renderItemsGrid());
    document.getElementById('verifyModal')?.addEventListener('click', (e) => {
      if (e.target.id === 'verifyModal') verify.closeModal();
    });
    document.getElementById('itemModal')?.addEventListener('click', (e) => {
      if (e.target.id === 'itemModal') cases.closeItemModal();
    });

    document.addEventListener('click', (e) => {
      const el = e.target.closest('[data-action], [data-nav], [data-item-filter], [data-match-filter], [data-desk-filter]');
      if (!el) return;
      if (el.dataset.nav) {
        ui.switchView(el.dataset.nav);
      } else if ('itemFilter' in el.dataset) {
        cases.setItemFilter(el.dataset.itemFilter);
      } else if ('matchFilter' in el.dataset) {
        cases.setMatchFilter(el.dataset.matchFilter);
      } else if ('deskFilter' in el.dataset) {
        desk.setDeskFilter(el.dataset.deskFilter);
      } else {
        _handleActionClick(el, e);
      }
    });
  }

  function bootstrap() {
    ui.setupDropzone();
    setupReportSubmission();
    desk.setupDeskEvents();
    setupDelegatedEvents();
    ui.switchView('overview');
    a11y.syncSidebarAccessibility(false);

    Promise.all([cases.loadItems(''), cases.loadMatches(), cases.loadAuditLogs(), verify.loadNotifications()]).catch((err) => {
      ui.showBanner(err.message || 'Unable to connect to backend.', 'error');
    });
  }

  window.ReclaimApp = { refreshAll, bootstrap };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap);
  } else {
    bootstrap();
  }
})();
