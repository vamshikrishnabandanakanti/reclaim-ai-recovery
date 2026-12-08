/**
 * Notifications popover, interactive ownership verification modal, PIN receipt view,
 * and demo pipeline controls for reclaim.
 */
window.ReclaimVerify = (() => {
  const api = window.ReclaimAPI;
  const ui = window.ReclaimUI;
  const a11y = window.ReclaimA11y;

  function toggleNotificationsPopover() {
    const pop = document.getElementById('notifPopover');
    const btn = document.getElementById('notifBtn');
    if (!pop) return;
    pop.classList.toggle('hidden');
    const expanded = !pop.classList.contains('hidden');
    if (btn) btn.setAttribute('aria-expanded', String(expanded));
    if (expanded) loadNotifications();
  }

  async function loadNotifications() {
    const tokens = api.getStoredClaimTokens();
    const badge = document.getElementById('notifBadge');
    const list = document.getElementById('notifList');
    if (!tokens.length) {
      if (badge) badge.classList.add('hidden');
      if (list) list.innerHTML = '<div class="p-4 text-[12px] text-[#A1A1AA]">Submit a report to receive scoped match and recovery updates.</div>';
      return;
    }
    try {
      const items = await api.requestJson('/api/notifications', { headers: { 'X-Claim-Tokens': tokens.join(',') } }, 'Notifications failed');
      const unread = items.filter((n) => !n.is_read).length;
      if (badge) {
        badge.textContent = String(unread);
        badge.classList.toggle('hidden', unread === 0);
      }
      if (list) {
        if (!items.length) {
          list.innerHTML = '<div class="p-4 text-[12px] text-[#A1A1AA]">No match or recovery notifications for your submitted reports yet.</div>';
          return;
        }
        list.innerHTML = items.map((n) => `
          <div class="p-3.5 ${n.is_read ? 'opacity-70' : 'bg-[#18181B]/40'} space-y-1.5">
            <div class="flex items-start justify-between gap-2">
              <p class="text-[12px] font-semibold text-[#FAFAFA]">${ui.escapeHtml(n.title)}</p>
              <span class="text-[10px] font-mono text-[#94949E] shrink-0">${ui.formatDate(n.created_at)}</span>
            </div>
            <p class="text-[12px] text-[#A1A1AA] leading-relaxed">${ui.escapeHtml(n.message)}</p>
            <div class="flex items-center justify-between pt-1">
              <button type="button" data-action="notif-view-matches" class="text-[11px] font-medium text-[#FAFAFA] hover:underline focus-ring rounded px-1">View match</button>
              ${n.is_read ? '' : `<button type="button" data-action="mark-notif-read" data-notif-id="${ui.escapeHtml(n.id)}" class="text-[11px] text-[#A1A1AA] hover:text-[#FAFAFA] focus-ring rounded px-1">Mark read</button>`}
            </div>
          </div>
        `).join('');
      }
    } catch (err) {
      console.warn('[reclaim] Notifications unavailable', err);
    }
  }

  async function markNotificationRead(notifId) {
    const tokens = api.getStoredClaimTokens();
    if (!tokens.length) return;
    try {
      await api.requestJson(`/api/notifications/${encodeURIComponent(notifId)}/read`, {
        method: 'POST',
        headers: { 'X-Claim-Tokens': tokens.join(',') },
      });
      await loadNotifications();
    } catch (err) {
      console.warn('[reclaim] Failed to mark notification read', err);
    }
  }

  function closeModal() {
    a11y.closeDialog('verifyModal');
  }

  function _renderClaimTokenPrompt(matchId, body) {
    body.innerHTML = `
      <form id="claimTokenPromptForm" class="space-y-4">
        <p class="text-[12px] text-[#A1A1AA] leading-relaxed">
          Ownership verification requires the private claim token issued when the lost report was submitted.
        </p>
        <div>
          <label for="manualClaimToken" class="block text-[12px] font-medium text-[#FAFAFA] mb-1.5">Lost Report Claim Token</label>
          <input id="manualClaimToken" type="password" required placeholder="Paste your private claim token"
            class="w-full h-9 rounded-md border border-[#27272A] bg-[#09090B] px-3 text-[13px] font-mono text-[#FAFAFA] placeholder:text-[#94949E] focus:border-[#FAFAFA] focus:outline-none ui-transition" />
        </div>
        <div class="pt-1 flex items-center justify-end gap-2.5">
          <button type="button" data-action="close-verify" class="px-3.5 h-9 rounded-md border border-[#27272A] text-[13px] font-medium text-[#A1A1AA] hover:text-[#FAFAFA] focus-ring">Cancel</button>
          <button type="submit" class="px-4 h-9 rounded-md bg-[#FAFAFA] hover:bg-[#E4E4E7] text-[#09090B] text-[13px] font-medium focus-ring">Continue</button>
        </div>
      </form>`;
    a11y.focusDialogInitial(document.getElementById('manualClaimToken'));
    document.getElementById('claimTokenPromptForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const entered = document.getElementById('manualClaimToken').value.trim();
      const matchObj = api.state.allMatches.find((m) => m.id === matchId);
      if (entered && matchObj?.lost_item_id) api.saveClaimToken(matchObj.lost_item_id, entered);
      openVerifyModal(matchId);
    });
  }

  async function openVerifyModal(matchId) {
    api.state.activeMatchId = matchId;
    const body = document.getElementById('modalBody');
    a11y.openDialog('verifyModal', closeModal, document.getElementById('verifyModalCloseBtn'));

    const matchToken = api.getClaimTokenForMatch(matchId);
    if (!matchToken) {
      _renderClaimTokenPrompt(matchId, body);
      return;
    }

    body.innerHTML = '<p class="text-[13px] text-[#A1A1AA]">Generating private ownership challenge questions...</p>';
    a11y.announceStatus('Generating private ownership challenge questions.', 'polite');

    try {
      const data = await api.requestJson(
        `/api/matches/${encodeURIComponent(matchId)}/questions`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Claim-Token': matchToken },
          body: JSON.stringify({}),
        },
        'Unable to load verification questions'
      );

      api.state.activeQuestions = data.questions || [];
      api.state.activeChallengeToken = data.challenge_token || null;
      body.innerHTML = `
        <form id="verifyForm" class="space-y-4">
          ${api.state.activeQuestions.map((q, i) => `
            <div>
              <label for="ans_${i}" class="block text-[12px] font-medium text-[#FAFAFA] mb-1.5">Question ${i + 1}: ${ui.escapeHtml(q)}</label>
              <input id="ans_${i}" type="text" required placeholder="Enter exact detail known to the owner"
                class="w-full h-9 rounded-md border border-[#27272A] bg-[#09090B] px-3 text-[13px] text-[#FAFAFA] placeholder:text-[#94949E] focus:border-[#FAFAFA] focus:outline-none ui-transition" />
            </div>
          `).join('')}
          <div class="pt-2 flex items-center justify-end gap-2.5">
            <button type="button" data-action="close-verify" class="px-3.5 h-9 rounded-md border border-[#27272A] text-[13px] font-medium text-[#A1A1AA] hover:text-[#FAFAFA] ui-transition focus-ring">Cancel</button>
            <button type="submit" class="px-4 h-9 rounded-md bg-[#FAFAFA] hover:bg-[#E4E4E7] text-[#09090B] text-[13px] font-medium ui-transition focus-ring">
              Verify &amp; Issue PIN
            </button>
          </div>
        </form>`;

      a11y.focusDialogInitial(document.getElementById('ans_0'));
      document.getElementById('verifyForm').addEventListener('submit', submitVerification);
    } catch (err) {
      a11y.announceStatus(err.message || 'Unable to load verification questions', 'assertive');
      body.innerHTML = `
        <div class="space-y-4">
          <div class="p-3.5 rounded-md bg-red-950/30 border border-red-900/60 text-red-200 text-[13px]">${ui.escapeHtml(err.message)}</div>
          <div class="flex justify-end">
            <button type="button" data-action="close-verify" class="px-3.5 h-9 rounded-md border border-[#27272A] text-[13px] font-medium text-[#FAFAFA] focus-ring">Close</button>
          </div>
        </div>`;
      a11y.focusDialogInitial();
    }
  }

  async function submitVerification(e) {
    e.preventDefault();
    const matchId = api.state.activeMatchId;
    const answers = api.state.activeQuestions.map((_, i) => document.getElementById(`ans_${i}`).value);
    const body = document.getElementById('modalBody');
    body.innerHTML = '<p class="text-[13px] text-[#A1A1AA]">Evaluating responses against protected item details...</p>';
    a11y.announceStatus('Evaluating verification responses.', 'polite');

    try {
      const matchToken = api.getClaimTokenForMatch(matchId);
      const headers = { 'Content-Type': 'application/json' };
      if (matchToken) headers['X-Claim-Token'] = matchToken;
      const res = await fetch(`/api/matches/${encodeURIComponent(matchId)}/verify`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          claimant_answers: answers,
          client_id: 'reclaim-web-user',
          challenge_token: api.state.activeChallengeToken,
        }),
      });
      const data = await api.parseJsonSafe(res);
      if (data.trace) ui.renderTrace(data.trace);
      if (!res.ok) throw new Error(data.detail || 'Verification request failed');

      if (data.verified && data.handoff) {
        api.state.verifiedReceipts[matchId] = data.handoff;
        a11y.announceStatus(`Ownership verified with score ${data.score} out of 100. Recovery PIN issued.`, 'polite');
        body.innerHTML = `
          <div class="space-y-4">
            <div class="flex items-center justify-between">
              <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-emerald-900/60 bg-emerald-950/30 text-emerald-300 text-[12px] font-medium">
                <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
                Ownership Verified (${data.score}/100)
              </span>
              <span class="text-[11px] font-mono text-[#94949E]">Ready for Pickup</span>
            </div>
            <div class="p-5 rounded-md bg-[#09090B] border border-[#27272A] text-center space-y-2">
              <p class="text-[11px] uppercase tracking-wider text-[#94949E]">6-Digit Handoff PIN</p>
              <div class="flex items-center justify-center gap-3">
                <p class="font-mono text-3xl font-semibold tracking-[0.2em] text-[#FAFAFA] tabular-nums">${ui.escapeHtml(data.handoff.handoff_pin)}</p>
                <button type="button" data-action="copy-pin" data-pin="${ui.escapeHtml(data.handoff.handoff_pin)}"
                  class="px-2.5 py-1 rounded border border-[#27272A] bg-[#141416] text-[11px] text-[#A1A1AA] hover:text-[#FAFAFA] ui-transition focus-ring">
                  Copy
                </button>
              </div>
              <p class="text-[12px] text-[#A1A1AA] pt-1">${ui.escapeHtml(data.handoff.pickup_desk)}</p>
            </div>
            <p class="text-[12px] text-[#A1A1AA] leading-relaxed">${ui.escapeHtml(data.handoff.message || data.audit_reason)}</p>
            <div class="flex justify-end pt-1">
              <button type="button" data-action="complete-verify"
                class="px-4 h-9 rounded-md bg-[#FAFAFA] hover:bg-[#E4E4E7] text-[#09090B] text-[13px] font-medium ui-transition focus-ring">
                Done
              </button>
            </div>
          </div>`;
      } else {
        a11y.announceStatus(`Verification not confirmed (${data.score} out of 100).`, 'assertive');
        body.innerHTML = `
          <div class="space-y-4">
            <div class="p-4 rounded-md bg-amber-950/30 border border-amber-900/60 text-amber-200 space-y-1">
              <p class="text-[13px] font-semibold">Verification Not Confirmed (${data.score}/100)</p>
              <p class="text-[12px] text-amber-200/80 leading-relaxed">${ui.escapeHtml(data.audit_reason)}</p>
            </div>
            <div class="flex items-center justify-end gap-2.5">
              <button type="button" data-action="close-verify" class="px-3.5 h-9 rounded-md border border-[#27272A] text-[13px] font-medium text-[#A1A1AA] hover:text-[#FAFAFA] focus-ring">Close</button>
              <button type="button" data-action="open-verify" data-match-id="${ui.escapeHtml(matchId)}" class="px-4 h-9 rounded-md bg-[#FAFAFA] hover:bg-[#E4E4E7] text-[#09090B] text-[13px] font-medium focus-ring">Try Again</button>
            </div>
          </div>`;
      }
      a11y.focusDialogInitial();
    } catch (err) {
      a11y.announceStatus(err.message || 'Verification failed', 'assertive');
      body.innerHTML = `
        <div class="space-y-4">
          <div class="p-3.5 rounded-md bg-red-950/30 border border-red-900/60 text-red-200 text-[13px]">${ui.escapeHtml(err.message)}</div>
          <div class="flex justify-end">
            <button type="button" data-action="close-verify" class="px-3.5 h-9 rounded-md border border-[#27272A] text-[13px] font-medium text-[#FAFAFA] focus-ring">Close</button>
          </div>
        </div>`;
      a11y.focusDialogInitial();
    }
  }

  async function runLiveDemo(onRefresh) {
    const btn = document.getElementById('demoBtn');
    const txt = document.getElementById('demoBtnText');
    const statusEl = document.getElementById('statStatus');
    btn.disabled = true;
    txt.textContent = 'Running Pipeline...';
    statusEl.textContent = 'Executing';
    a11y.announceStatus('Running sample pipeline.', 'polite');

    try {
      const adminToken = (document.getElementById('adminTokenInput')?.value || '').trim();
      const headers = adminToken ? { 'X-Admin-Token': adminToken } : {};
      const data = await api.requestJson('/api/demo/run', { method: 'POST', headers }, 'Sample pipeline returned an error');
      if (data.claim_token && data.item?.id) api.saveClaimToken(data.item.id, data.claim_token);
      if (data.trace) ui.renderTrace(data.trace);
      statusEl.textContent = 'Completed';
      ui.showBanner('Sample pipeline completed.', 'success');
    } catch (err) {
      statusEl.textContent = 'Error';
      ui.showBanner(err.message || 'Unable to execute sample pipeline.', 'error');
    } finally {
      btn.disabled = false;
      txt.textContent = 'Run Sample Pipeline';
      await onRefresh();
    }
  }

  async function resetDemoData(onRefresh) {
    const btn = document.getElementById('resetBtn');
    btn.disabled = true;
    try {
      const adminToken = (document.getElementById('adminTokenInput')?.value || '').trim();
      const headers = adminToken ? { 'X-Admin-Token': adminToken } : {};
      await api.requestJson('/api/demo/reset', { method: 'POST', headers }, 'Failed to reset baseline data');
      Object.keys(api.state.verifiedReceipts).forEach((k) => delete api.state.verifiedReceipts[k]);
      document.getElementById('tracePanel').innerHTML = '<div class="p-5 text-[#94949E]">Baseline data restored.</div>';
      document.getElementById('statLatency').textContent = 'Idle';
      document.getElementById('statStatus').textContent = 'Ready';
      ui.showBanner('Baseline records restored.', 'neutral');
      await onRefresh();
    } catch (err) {
      ui.showBanner(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  }

  return {
    closeModal,
    loadNotifications,
    markNotificationRead,
    openVerifyModal,
    resetDemoData,
    runLiveDemo,
    toggleNotificationsPopover,
  };
})();
