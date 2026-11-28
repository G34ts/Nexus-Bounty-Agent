'use strict';

/**
 * NEXUS-BOUNTY :: Target Radar UI (Phase 3 - arkadiyt/bounty-targets-data)
 * Vanilla JS, CSP 'self' compliant, zero inline handlers.
 */
(function initBountyRadar() {
  const $ = (id) => document.getElementById(id);
  const rowsEl = $('radar-rows');
  const statusEl = $('radar-status');
  const platEl = $('radar-platform');
  const searchEl = $('radar-search');
  const wildEl = $('radar-wildcard');
  const paidEl = $('radar-paid');
  const newEl = $('radar-new');
  const btnSync = $('btn-radar-sync');
  const btnRefresh = $('btn-radar-refresh');

  if (!rowsEl || !btnSync) return;

  function headers(json = false) {
    const h = {};
    if (json) h['Content-Type'] = 'application/json';
    const tok = window.localStorage && window.localStorage.getItem('nexus_api_token');
    if (tok) h['X-Nexus-Token'] = tok;
    return h;
  }

  function renderRows(items) {
    rowsEl.textContent = '';
    if (!items || !items.length) {
      const empty = document.createElement('div');
      empty.className = 'empty';
      empty.textContent = 'No matching programs. Click Sync Feed or widen your filters.';
      rowsEl.appendChild(empty);
      return;
    }
    for (const item of items) {
      const row = document.createElement('div');
      row.className = 'scope-row';

      const cPlat = document.createElement('span');
      cPlat.textContent = item.platform + (item.isNew ? ' ★NEW' : (item.newWildcards && item.newWildcards.length ? ' +Δ' : ''));

      const cName = document.createElement('span');
      if (item.url) {
        const a = document.createElement('a');
        a.href = item.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = item.name;
        cName.appendChild(a);
      } else {
        cName.textContent = item.name;
      }

      const cWild = document.createElement('span');
      cWild.textContent = item.wildcardCount
        ? `${item.wildcardCount} (${(item.wildcards || []).slice(0, 2).join(', ')})`
        : '0';

      const cAssets = document.createElement('span');
      cAssets.textContent = String(item.assetCount || 0);

      const cBounty = document.createElement('span');
      cBounty.textContent = item.paysBounty
        ? (item.minBounty || item.maxBounty ? `${item.minBounty || '?'}–${item.maxBounty || '?'}` : 'Paid')
        : 'VDP';

      const cAct = document.createElement('span');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn ghost sm';
      btn.textContent = 'Draft Intake';
      btn.addEventListener('click', () => loadDraftIntoIntake(item.key, btn));
      cAct.appendChild(btn);

      row.append(cPlat, cName, cWild, cAssets, cBounty, cAct);
      rowsEl.appendChild(row);
    }
  }

  async function loadDraftIntoIntake(key, btn) {
    const prevText = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Loading…';
    try {
      const res = await fetch(`/api/radar/draft?key=${encodeURIComponent(key)}`, { headers: headers() });
      const data = await res.json();
      if (!data.ok || !data.draft) throw new Error(data.detail || 'Draft unavailable');
      const intakeText = document.getElementById('program-intake-text') || document.getElementById('program-brief-input');
      if (intakeText) {
        intakeText.value = data.draft.briefText;
        intakeText.dispatchEvent(new Event('input', { bubbles: true }));
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        try { await navigator.clipboard.writeText(data.draft.briefText); } catch (_) {}
      }
      statusEl.textContent = `Loaded "${data.draft.name}" draft into Program Intake (and copied to clipboard).`;
      btn.textContent = 'Loaded ✓';
    } catch (err) {
      statusEl.textContent = `Draft failed: ${err.message}`;
      btn.textContent = prevText;
    } finally {
      setTimeout(() => { btn.disabled = false; btn.textContent = prevText; }, 1800);
    }
  }

  async function loadOpportunities() {
    const qs = new URLSearchParams();
    if (platEl && platEl.value) qs.set('platform', platEl.value);
    if (searchEl && searchEl.value.trim()) qs.set('q', searchEl.value.trim());
    if (wildEl && wildEl.checked) qs.set('wildcardOnly', '1');
    qs.set('paysBounty', paidEl && !paidEl.checked ? '0' : '1');
    if (newEl && newEl.checked) qs.set('onlyNew', '1');
    qs.set('limit', '60');
    try {
      const res = await fetch(`/api/radar/opportunities?${qs.toString()}`, { headers: headers() });
      const data = await res.json();
      if (!data.ok) throw new Error(data.detail || 'Failed to load radar');
      if (!data.syncedAt) {
        statusEl.textContent = 'Not synced yet — click Sync Feed to pull hourly public scopes.';
      } else {
        const diffNote = data.diff && data.diff.hadPrevious
          ? ` · +${data.diff.newProgramsCount} new prog, +${data.diff.newWildcardsCount} new wildcards`
          : '';
        statusEl.textContent = `Synced ${new Date(data.syncedAt).toLocaleString()} · showing ${data.items.length}/${data.matched} matched (${data.totalPrograms} total)${diffNote}`;
      }
      renderRows(data.items || []);
    } catch (err) {
      statusEl.textContent = `Radar error: ${err.message}`;
    }
  }

  async function syncFeed() {
    btnSync.disabled = true;
    statusEl.textContent = 'Syncing hourly public feeds from arkadiyt/bounty-targets-data…';
    try {
      const res = await fetch('/api/radar/sync', {
        method: 'POST',
        headers: headers(true),
        body: JSON.stringify({ platforms: ['yeswehack', 'intigriti', 'hackerone', 'bugcrowd'] }),
      });
      const data = await res.json();
      if (!data.ok) throw new Error(data.detail || 'Sync failed');
      await loadOpportunities();
    } catch (err) {
      statusEl.textContent = `Sync failed: ${err.message}`;
    } finally {
      btnSync.disabled = false;
    }
  }

  btnSync.addEventListener('click', syncFeed);
  if (btnRefresh) btnRefresh.addEventListener('click', loadOpportunities);
  for (const el of [platEl, wildEl, paidEl, newEl]) {
    if (el) el.addEventListener('change', loadOpportunities);
  }
  if (searchEl) {
    let t = null;
    searchEl.addEventListener('input', () => {
      clearTimeout(t);
      t = setTimeout(loadOpportunities, 250);
    });
  }
  loadOpportunities();
})();
