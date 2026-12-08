/**
 * Shared API, storage, and application state module for reclaim.
 */
(function initReclaimApi() {
  const CLAIM_TOKENS_KEY = 'reclaim_claim_tokens_map';
  const STAFF_TOKEN_KEY = 'reclaim_staff_token';
  const STAFF_ID_KEY = 'reclaim_staff_id';

  const state = {
    currentView: 'overview',
    allItems: [],
    allMatches: [],
    deskMatches: [],
    currentItemFilter: '',
    currentMatchFilter: '',
    currentDeskFilter: '',
    activeMatchId: null,
    activeQuestions: [],
    activeChallengeToken: null,
    verifiedReceipts: {},
  };

  async function parseJsonSafe(res) {
    const text = await res.text();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch (_) {
      return { detail: text };
    }
  }

  async function requestJson(url, options = {}, defaultErr = 'Request failed') {
    const res = await fetch(url, options);
    const data = await parseJsonSafe(res);
    if (!res.ok) {
      const err = new Error(data.detail || defaultErr);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function getClaimTokenMap() {
    try {
      const raw = localStorage.getItem(CLAIM_TOKENS_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch (_) {
      return {};
    }
  }

  function getStoredClaimTokens() {
    return Object.values(getClaimTokenMap()).filter(Boolean);
  }

  function getClaimTokenForMatch(matchId) {
    const match = state.allMatches.find((m) => m.id === matchId);
    if (!match || !match.lost_item_id) return null;
    return getClaimTokenMap()[match.lost_item_id] || null;
  }

  function saveClaimToken(itemId, token) {
    if (!itemId || !token) return;
    const map = getClaimTokenMap();
    map[itemId] = token;
    try {
      localStorage.setItem(CLAIM_TOKENS_KEY, JSON.stringify(map));
    } catch (err) {
      console.warn('[reclaim] Failed to persist claim token', err);
    }
  }

  function getStaffToken() {
    try {
      return sessionStorage.getItem(STAFF_TOKEN_KEY) || '';
    } catch (_) {
      return '';
    }
  }

  function getStaffId() {
    try {
      return sessionStorage.getItem(STAFF_ID_KEY) || 'desk-officer-1';
    } catch (_) {
      return 'desk-officer-1';
    }
  }

  function setStaffSession(token, staffId) {
    try {
      sessionStorage.setItem(STAFF_TOKEN_KEY, token);
      sessionStorage.setItem(STAFF_ID_KEY, staffId);
    } catch (err) {
      console.warn('[reclaim] Failed to store staff session', err);
    }
  }

  function clearStaffToken() {
    try {
      sessionStorage.removeItem(STAFF_TOKEN_KEY);
    } catch (err) {
      console.warn('[reclaim] Failed to clear staff session', err);
    }
  }

  window.ReclaimAPI = {
    state,
    parseJsonSafe,
    requestJson,
    getClaimTokenMap,
    getStoredClaimTokens,
    getClaimTokenForMatch,
    saveClaimToken,
    getStaffToken,
    getStaffId,
    setStaffSession,
    clearStaffToken,
  };
})();
