'use strict';

/**
 * NEXUS-BOUNTY :: Optional Enrichers Health & Interactsh OOB Poller UI (A4)
 * Vanilla JS, CSP 'self' compliant, zero inline handlers.
 */
(function initOobAndOptionalToolsUi() {
  const $ = (id) => document.getElementById(id);
  const optHost = $('optional-tools-list');
  const oobStatusEl = $('oob-poller-status-text');
  const oobDomainEl = $('oob-poller-domain');
  const oobCountsEl = $('oob-poller-counts');
  const btnStart = $('btn-oob-poller-start');
  const btnStop = $('btn-oob-poller-stop');
  const btnCopy = $('btn-oob-domain-copy');
  const btnRefresh = $('btn-oob-poller-refresh');

  if (!optHost && !btnStart) return;

  function headers(json = false) {
    const h = {};
    if (json) h['Content-Type'] = 'application/json';
    const tok = window.localStorage && window.localStorage.getItem('nexus_api_token');
    if (tok) h['X-Nexus-Token'] = tok;
    return h;
  }

  async function refreshOptionalTools() {
    if (!optHost) return;
    try {
      const res = await fetch('/api/health', { headers: headers() });
      const data = await res.json();
      const list = Array.isArray(data && data.optionalTools) ? data.optionalTools : [];
      optHost.textContent = '';
      if (!list.length) {
        const row = document.createElement('div');
        row.className = 'guard-row';
        row.textContent = 'No optional enrichers configured.';
        optHost.appendChild(row);
        return;
      }
      for (const item of list) {
        const row = document.createElement('div');
        row.className = 'guard-row';
        const left = document.createElement('span');
        left.textContent = `${item.tool} — ${item.role || ''}`;
        const right = document.createElement('code');
        right.textContent = item.available ? `ok (${item.version || 'ready'})` : 'not installed';
        row.append(left, right);
        optHost.appendChild(row);
      }
    } catch (_) { /* ignore */ }
  }

  async function refreshPoller() {
    if (!oobStatusEl) return;
    try {
      const res = await fetch('/api/oob/events?limit=10', { headers: headers() });
      const data = await res.json();
      const p = (data && data.poller) || {};
      const sum = (data && data.summary) || {};
      if (!p.binaryAvailable) {
        oobStatusEl.textContent = 'interactsh-client not installed (run tools/install-optional-tools.ps1)';
      } else if (p.running) {
        oobStatusEl.textContent = `RUNNING (pid ${p.pid || '?'}) · polling ${p.server || 'oast'}`;
      } else {
        oobStatusEl.textContent = p.lastError ? `STOPPED (${p.lastError})` : 'STOPPED (ready to start)';
      }
      if (oobDomainEl) oobDomainEl.textContent = p.domain || sum.oobDomain || '—';
      if (oobCountsEl) {
        oobCountsEl.textContent = `${sum.correlatedEvents || 0} correlated / ${sum.totalEvents || 0} total callbacks · ${sum.tokensIssued || 0} tokens issued`;
      }
      if (btnStart) btnStart.disabled = Boolean(!p.binaryAvailable || p.running);
      if (btnStop) btnStop.disabled = !p.running;
      if (btnCopy) btnCopy.disabled = !(p.domain || sum.oobDomain);
    } catch (err) {
      oobStatusEl.textContent = `OOB status error: ${err.message}`;
    }
  }

  async function startPoller() {
    if (!btnStart) return;
    btnStart.disabled = true;
    oobStatusEl.textContent = 'Starting interactsh-client…';
    try {
      const res = await fetch('/api/oob/poller/start', {
        method: 'POST',
        headers: headers(true),
        body: JSON.stringify({ pollIntervalSec: 5 }),
      });
      const data = await res.json();
      if (!data.ok) throw new Error(data.detail || data.error || 'start failed');
      setTimeout(refreshPoller, 1500);
      setTimeout(refreshPoller, 4000);
    } catch (err) {
      oobStatusEl.textContent = `Start failed: ${err.message}`;
    } finally {
      await refreshPoller();
    }
  }

  async function stopPoller() {
    if (!btnStop) return;
    btnStop.disabled = true;
    try {
      await fetch('/api/oob/poller/stop', { method: 'POST', headers: headers(true), body: '{}' });
    } finally {
      await refreshPoller();
    }
  }

  if (btnStart) btnStart.addEventListener('click', startPoller);
  if (btnStop) btnStop.addEventListener('click', stopPoller);
  if (btnRefresh) btnRefresh.addEventListener('click', () => { refreshOptionalTools(); refreshPoller(); });
  if (btnCopy) {
    btnCopy.addEventListener('click', async () => {
      const dom = oobDomainEl ? oobDomainEl.textContent.trim() : '';
      if (!dom || dom === '—') return;
      try {
        await navigator.clipboard.writeText(dom);
        const orig = btnCopy.textContent;
        btnCopy.textContent = 'Copied ✓';
        setTimeout(() => { btnCopy.textContent = orig; }, 1400);
      } catch (_) {}
    });
  }

  refreshOptionalTools();
  refreshPoller();
})();
