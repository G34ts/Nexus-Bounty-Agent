(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const STAGES = [
    { name: 'subfinder', role: 'enumeration', unit: 'subdomains' },
    { name: 'dnsx', role: 'resolution', unit: 'hosts' },
    { name: 'httpx', role: 'http probe', unit: 'live URLs' },
    { name: 'katana', role: 'crawl', unit: 'paths' },
    { name: 'nuclei', role: 'templates', unit: 'requests' },
  ];

  const state = {
    targets: [],
    findings: [],
    scans: [],
    activeScanId: null,
    ws: null,
    follow: true,
    filter: 'all',
    view: 'activity',
    page: 'console',
    assets: [],
    progress: { subdomains: 0, hosts: 0, urls: 0, endpoints: 0, findings: 0 },
    progressLine: {},
    logBuffer: [],
    counts: { Critical: 0, High: 0, Med: 0, Low: 0 },
    stages: {},
    drawerId: null,
    drawer: null,
    drawerTab: 'overview',
    drawerFocus: null,
    ended: new Set(),
    scanFilter: 'all',
    scanQuery: '',
    families: {},
    armedFamilies: [],
    familiesLoaded: false,
    familyHits: 0,
  };

  for (const stage of STAGES) state.stages[stage.name] = { state: 'pending', count: 0 };

  /* ---------------------------------------------------------------- DOM helper */
  function h(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key === 'dataset') Object.assign(node.dataset, value);
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else if (value !== null && value !== undefined && value !== false) node.setAttribute(key, value);
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  /** replaceChildren(null) would render the text "null"; filter instead. */
  function setChildren(host, ...nodes) {
    host.replaceChildren();
    for (const child of nodes.flat()) {
      if (child === null || child === undefined || child === false) continue;
      host.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
  }

  const clock = () => new Date().toLocaleTimeString('en-GB', { hour12: false });
  const fmt = (n) => Number(n || 0).toLocaleString('en-US');
  const shortNum = (n) => {
    const value = Number(n || 0);
    if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
    if (value >= 10_000) return `${Math.round(value / 1000)}k`;
    if (value >= 1000) return `${(value / 1000).toFixed(1)}k`;
    return String(value);
  };
  const when = (iso) => {
    if (!iso) return '';
    const date = new Date(String(iso).replace(' ', 'T') + (String(iso).includes('Z') ? '' : 'Z'));
    if (Number.isNaN(date.getTime())) return String(iso).slice(11, 19);
    return date.toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
  };

  /* ---------------------------------------------------------------- toast */
  let toastTimer;
  function toast(message, bad = false) {
    const el = $('toast');
    el.textContent = message;
    el.className = 'toast show' + (bad ? ' bad' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = 'toast'; }, 4800);
  }

  /* ---------------------------------------------------------------- http */
  async function api(path, options = {}) {
    const res = await fetch(path, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
    let body = {};
    try { body = await res.json(); } catch (_) { /* empty body */ }
    if (!res.ok) {
      const error = new Error(body.detail || body.error || res.statusText);
      error.status = res.status;
      error.body = body;
      throw error;
    }
    return body;
  }

  /* ---------------------------------------------------------------- terminal */
  /** Trim old lines without ever eating a live progress row. */
  function trimLines(host, cap) {
    while (host.childElementCount > cap) {
      const victim = [...host.children].find((el) => !el.classList.contains('progress'));
      if (!victim) break;
      victim.remove();
    }
  }

  function appendLine(host, text, kind, stage) {
    const line = h('div', { class: 'ln ' + kind },
      h('span', { class: 'ts', text: clock() }),
      h('span', { class: 'stage', text: stage || '·' }),
      h('span', { class: 'txt', text: String(text ?? '') })
    );
    host.append(line);
    trimLines(host, 1200);
    return line;
  }

  function writeLine(text, kind = '', stage = '', raw = false) {
    if (!raw) {
      const activity = $('view-activity');
      appendLine(activity, text, kind, stage);
      /* The DOM is not the record: every line is also kept here, so switching
         page (which can re-render parts of the shell) never loses the console. */
      state.logBuffer.push({ text: String(text ?? ''), kind, stage });
      if (state.logBuffer.length > 1500) state.logBuffer.shift();
      if (state.view === 'activity' && state.follow) activity.scrollTop = activity.scrollHeight;
    }
    const rawView = $('view-raw');
    appendLine(rawView, text, kind, stage);
    trimLines(rawView, 900);
    if (state.view === 'raw' && state.follow) rawView.scrollTop = rawView.scrollHeight;
  }

  function replayLog() {
    const activity = $('view-activity');
    if (!activity || !state.logBuffer.length) return;
    const expected = Math.min(state.logBuffer.length, 1200);
    if (activity.childElementCount >= expected) return;
    activity.replaceChildren();
    for (const row of state.logBuffer) {
      activity.append(h('div', { class: 'ln ' + row.kind },
        h('span', { class: 'ts', text: '' }),
        h('span', { class: 'stage', text: row.stage || '·' }),
        h('span', { class: 'txt', text: row.text })
      ));
      state.progressLine = {};
    }
    trimLines(activity, 1200);
    activity.scrollTop = activity.scrollHeight;
  }

  function updateCounters(counts) {
    if (!counts) return;
    state.progress = { ...state.progress, ...counts };
    const c = state.progress;
    $('c-subs').textContent = String(c.subdomains ?? 0);
    $('c-live').textContent = String(c.urls ?? 0);
    $('c-paths').textContent = String(c.endpoints ?? 0);
    $('c-find').textContent = String(c.findings ?? 0);
    if ($('kpi-subs')) $('kpi-subs').textContent = String(c.subdomains ?? 0);
    if ($('kpi-live')) $('kpi-live').textContent = String(c.urls ?? 0);
    if ($('kpi-paths')) $('kpi-paths').textContent = String(c.endpoints ?? 0);
    if ($('kpi-findings')) $('kpi-findings').textContent = String(c.findings ?? 0);
  }

  /**
   * Stage progress lives in its own bar under the terminal. As a log line it
   * always drifted (new output pushed it up), and as a sticky child it pinned to
   * the top when the list was not scrolled. A dedicated element cannot drift.
   */
  function writeProgressLine(text, stage) {
    const bar = $('stage-bar');
    const label = $('stage-bar-text');
    if (!bar || !label) return;
    bar.hidden = false;
    bar.dataset.stage = stage || '';
    label.textContent = String(text);
  }

  function hideProgressBar() {
    const bar = $('stage-bar');
    if (bar) {
      bar.hidden = true;
      if ($('stage-bar-text')) $('stage-bar-text').textContent = '';
    }
  }

  /* ------------------------------------------------------------- stage state */
  function resetStages() {
    for (const stage of STAGES) state.stages[stage.name] = { state: 'pending', count: 0 };
    renderStages();
  }

  function setStage(name, patch) {
    if (!state.stages[name]) state.stages[name] = { state: 'pending', count: 0 };
    const previous = state.stages[name];
    state.stages[name] = { ...previous, ...patch };
    if (state.stages[name].count === undefined) state.stages[name].count = previous.count || 0;
    renderStages();
    updateOverallProgress();
  }

  function stagePercent(stage) {
    if (stage.state === 'done' || stage.state === 'failed' || stage.state === 'skipped') return 100;
    if (stage.state === 'running') return stage.percent != null ? stage.percent : null;
    return 0;
  }

  function updateOverallProgress() {
    const values = STAGES.map((meta) => {
      const stage = state.stages[meta.name];
      const pct = stagePercent(stage);
      if (pct == null) return 30; // running, unknown progress
      return pct;
    });
    const total = Math.round(values.reduce((sum, value) => sum + value, 0) / STAGES.length);
    const bar = $('scan-progress');
    const fill = $('scan-progress-fill');
    if (!bar || !fill) return;
    if (total <= 0) {
      bar.hidden = true;
      fill.style.width = '';
      return;
    }
    bar.hidden = false;
    bar.classList.add('determinate');
    fill.style.width = `${Math.max(2, total)}%`;
  }

  function stageLabel(stage) {
    if (stage.state === 'pending') return '—';
    if (stage.state === 'skipped') return 'skip';
    if (stage.state === 'failed') return 'err';
    if (stage.state === 'running') {
      if (stage.percent != null) return `${Math.round(stage.percent)}%`;
      return stage.count ? shortNum(stage.count) : 'run';
    }
    return stage.count ? shortNum(stage.count) : 'done';
  }

  function ensureStageStrip() {
    const host = $('stage-strip');
    if (!host) return null;
    if (host.dataset.built === '1') return host;
    host.replaceChildren();
    for (const meta of STAGES) {
      host.append(h('div', { class: 'stage-chip', dataset: { stage: meta.name }, title: `${meta.name} — ${meta.role}` },
        h('div', { class: 'sc-top' },
          h('span', { text: meta.name }),
          h('b', { text: '—' })
        ),
        h('div', { class: 'sc-bar' }, h('i'))
      ));
    }
    host.dataset.built = '1';
    return host;
  }

  function ensurePipeline() {
    const host = $('pipeline');
    if (!host) return null;
    if (host.dataset.built === '1') return host;
    host.replaceChildren();
    for (const meta of STAGES) {
      host.append(h('div', { class: 'stage-row', dataset: { stage: meta.name, state: 'pending' } },
        h('span', { class: 'sr-name', text: meta.name }),
        h('div', { class: 'sr-bar' }, h('i')),
        h('div', { class: 'sr-meta' },
          h('span', { class: 'sr-detail', text: meta.role }),
          h('span', { class: 'sr-pill', text: 'pending' })
        )
      ));
    }
    host.dataset.built = '1';
    return host;
  }

  function renderStages() {
    const strip = ensureStageStrip();
    if (strip) {
      for (const meta of STAGES) {
        const chip = strip.querySelector(`[data-stage="${meta.name}"]`);
        const stage = state.stages[meta.name];
        if (!chip) continue;
        chip.dataset.state = stage.state;
        chip.classList.toggle('running', stage.state === 'running');
        chip.classList.toggle('done', stage.state === 'done');
        chip.classList.toggle('failed', stage.state === 'failed');
        chip.classList.toggle('skipped', stage.state === 'skipped');
        if (stage.state === 'running' && stage.percent != null) {
          chip.classList.add('determinate');
          chip.querySelector('.sc-bar i').style.width = `${Math.max(2, stage.percent)}%`;
        } else if (stage.state === 'running') {
          chip.classList.remove('determinate');
          chip.querySelector('.sc-bar i').style.width = '';
        } else {
          chip.querySelector('.sc-bar i').style.width = '';
        }
        chip.querySelector('.sc-top b').textContent = stageLabel(stage);
      }
    }

    const pipeline = ensurePipeline();
    if (pipeline) {
      for (const meta of STAGES) {
        const row = pipeline.querySelector(`[data-stage="${meta.name}"]`);
        const stage = state.stages[meta.name];
        if (!row) continue;
        row.dataset.state = stage.state;
        if (stage.percent != null) row.dataset.percent = String(Math.round(stage.percent));
        else delete row.dataset.percent;
        if (stage.state === 'running' && stage.percent != null) {
          row.querySelector('.sr-bar i').style.width = `${Math.max(2, stage.percent)}%`;
        } else {
          row.querySelector('.sr-bar i').style.width = '';
        }
        row.querySelector('.sr-pill').textContent = stage.state;
        const detail = stage.state === 'running' && stage.percent != null
          ? `${Math.round(stage.percent)}% · ${fmt(stage.count)} ${meta.unit}`
          : stage.count
            ? `${fmt(stage.count)} ${meta.unit}`
            : meta.role;
        row.querySelector('.sr-detail').textContent = detail;
      }
    }

    const running = STAGES.some((meta) => state.stages[meta.name].state === 'running');
    if ($('agent-live')) $('agent-live').hidden = !running;
    if ($('pipeline-state')) {
      $('pipeline-state').textContent = running ? 'running' : (state.activeScanId ? 'starting' : 'idle');
      $('pipeline-state').className = 'badge' + (running ? ' running' : ' neutral');
    }
    if ($('pipeline-scan')) $('pipeline-scan').textContent = state.activeScanId || 'no active scan';
  }

  /* ------------------------------------------------------- attack families */
  /**
   * Mirrors lib/hunt.js: every payload family the library knows, how many
   * payloads it carries, and what this scan can actually reach. "armed" comes
   * from the template tags the server handed to nuclei; "hit" from a finding
   * whose tags map onto the family. Nothing is inferred from the target name.
   */
  async function loadFamilies() {
    try {
      const res = await fetch('/api/hunt');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      for (const family of body.families || []) {
        state.families[family.id] = {
          id: family.id,
          short: family.short || String(family.id).toUpperCase(),
          label: family.label || family.id,
          cwe: family.cwe || '',
          severity: family.severity || '',
          count: Number(family.count) || 0,
          state: 'idle',
          hits: 0,
        };
      }
      state.familiesLoaded = true;
      applyArmedFamilies();
      renderFamilies();
    } catch (_) {
      const host = $('attack-family-list');
      if (host) host.replaceChildren(h('div', { class: 'empty' }, h('span', { text: 'Payload library unavailable — /api/hunt did not answer.' })));
    }
  }

  function familyList() {
    return Object.values(state.families);
  }

  function resetFamilies() {
    for (const family of familyList()) {
      family.hits = 0;
      family.state = 'idle';
    }
    state.familyHits = 0;
    setProcessHit('');
    renderFamilies();
  }

  function applyArmedFamilies() {
    const armed = new Set(state.armedFamilies || []);
    for (const family of familyList()) {
      if (armed.has(family.id)) family.state = family.state === 'hit' ? 'hit' : 'armed';
      else if (family.state === 'armed') family.state = 'idle';
    }
  }

  /**
   * The server announces the armed set the moment the socket opens, which beats
   * the /api/hunt fetch that fills state.families. Keep the ids and re-apply them
   * once the library lands, otherwise a mid-scan console shows an idle strip.
   */
  function armFamilies(ids) {
    state.armedFamilies = Array.isArray(ids) ? ids.slice() : [];
    applyArmedFamilies();
    renderFamilies();
  }

  function noteFamilyHit(ids) {
    for (const id of ids || []) {
      const family = state.families[id];
      if (!family) continue;
      family.hits += 1;
      family.state = 'hit';
      state.familyHits += 1;
    }
    renderFamilies();
  }

  function renderFamilies() {
    const list = familyList();
    const strip = $('family-strip');
    if (strip) {
      if (!list.length) strip.hidden = true;
      else {
        strip.hidden = false;
        if (strip.dataset.built !== '1') {
          strip.replaceChildren();
          for (const family of list) {
            strip.append(h('div', {
              class: 'fam-chip',
              dataset: { family: family.id },
              title: `${family.label}${family.cwe ? ` — ${family.cwe}` : ''} · ${family.count} payload(s) in the library`,
            },
              h('span', { class: 'fc-name', text: family.short }),
              h('b', { class: 'fc-count', text: String(family.count) })
            ));
          }
          strip.dataset.built = '1';
        }
        for (const family of list) {
          const chip = strip.querySelector(`[data-family="${family.id}"]`);
          if (!chip) continue;
          chip.dataset.state = family.state;
          chip.querySelector('.fc-count').textContent = family.hits ? `${family.hits}×` : String(family.count);
        }
      }
    }

    const host = $('attack-family-list');
    if (host) {
      if (!list.length) {
        host.replaceChildren(h('div', { class: 'empty' }, h('span', { text: 'No family metadata from /api/hunt.' })));
      } else {
        if (host.dataset.built !== '1') {
          host.replaceChildren();
          for (const family of list) {
            host.append(h('div', { class: 'family-row', dataset: { family: family.id, state: 'idle' } },
              h('span', { class: 'fr-short', text: family.short }),
              h('div', { class: 'fr-main' },
                h('span', { class: 'fr-label', text: family.label }),
                h('span', { class: 'fr-meta', text: `${family.cwe} · ${family.count} payload(s)` })
              ),
              h('div', { class: 'fr-bar' }, h('i')),
              h('span', { class: 'fr-hits', text: '—' })
            ));
          }
          host.dataset.built = '1';
        }
        for (const family of list) {
          const row = host.querySelector(`[data-family="${family.id}"]`);
          if (!row) continue;
          row.dataset.state = family.state;
          row.querySelector('.fr-hits').textContent = family.hits
            ? `${family.hits} hit${family.hits > 1 ? 's' : ''}`
            : (family.state === 'armed' ? 'armed' : '—');
          row.querySelector('.fr-bar i').style.width = family.hits ? '100%' : (family.state === 'armed' ? '38%' : '0%');
        }
      }
    }

    if ($('attack-family-count')) {
      const live = list.filter((family) => family.state !== 'idle').length;
      $('attack-family-count').textContent = `${live}/${list.length}`;
    }
    if ($('attack-family-state')) {
      const running = STAGES.some((meta) => state.stages[meta.name]?.state === 'running');
      $('attack-family-state').textContent = state.activeScanId ? (running ? 'live' : 'armed') : 'no active scan';
    }
  }

  /** One line of "what is happening right now": stage, tool and the last frame. */
  function setProcess(phase, text) {
    const bar = $('process-bar');
    if (!bar) return;
    if (!text) {
      bar.hidden = true;
      return;
    }
    bar.hidden = false;
    bar.dataset.phase = phase || '';
    if ($('pb-phase')) $('pb-phase').textContent = phase || 'process';
    if ($('pb-text')) $('pb-text').textContent = String(text);
  }

  function setProcessHit(text) {
    const badge = $('pb-hit');
    if (!badge) return;
    if (!text) {
      badge.hidden = true;
      badge.textContent = '';
      return;
    }
    badge.hidden = false;
    badge.textContent = String(text);
  }

  function setScanState(label, tone) {
    const badge = $('scan-state');
    if (!badge) return;
    badge.textContent = label;
    badge.className = 'badge' + (tone === 'ok' ? '' : ' neutral') + (label === 'running' ? ' running' : '');
    if (label !== 'running') {
      const bar = $('scan-progress');
      if (bar) bar.hidden = true;
      const note = $('stage-note');
      if (note) { note.hidden = true; note.textContent = ''; }
    }
  }

  function setStageProgress(progress) {
    const note = $('stage-note');
    if (!note) return;
    if (!progress) { note.hidden = true; note.textContent = ''; return; }
    note.hidden = false;
    note.textContent = `${progress.stage} ${Math.round(progress.percent)}%`;
  }

  /* ---------------------------------------------------------------- assets */
  function addAsset(asset) {
    if (!asset || !asset.value) return;
    state.assets.push(asset);
    if (state.assets.length > 500) state.assets.shift();
    $('asset-count').textContent = String(state.assets.length);

    const host = $('view-assets');
    const empty = host.querySelector('.empty');
    if (empty) empty.remove();

    const meta = asset.ip ? String(asset.ip) : asset.status ? String(asset.status) : '';
    const row = h('div', { class: 'asset', title: 'Click to copy' },
      h('span', { class: 'asset-kind', text: asset.kind || 'asset' }),
      h('span', { class: 'asset-value', text: asset.value }),
      meta ? h('span', { class: 'asset-meta', text: meta }) : null
    );
    row.addEventListener('click', () => {
      navigator.clipboard?.writeText(asset.value).then(
        () => toast('Copied to clipboard'),
        () => toast('Clipboard blocked', true)
      );
    });
    host.append(row);
    while (host.childElementCount > 500) host.firstElementChild.remove();
    if (state.view === 'assets') host.scrollTop = host.scrollHeight;
  }

  function setView(view) {
    state.view = view;
    document.querySelectorAll('.viewtab').forEach((tab) => {
      tab.setAttribute('aria-selected', String(tab.dataset.view === view));
    });
    for (const name of ['activity', 'assets', 'raw']) {
      $(`view-${name}`).hidden = name !== view;
    }
  }

  /* ---------------------------------------------------------------- pages */
  const PAGES = {
    console: { crumb: 'Console', title: 'Scan console' },
    scans: { crumb: 'Scans', title: 'Scan history' },
    payloads: { crumb: 'Payloads', title: 'Payload forge' },
    agent: { crumb: 'Agent', title: 'Agent pipeline' },
    report: { crumb: 'Report', title: 'Report builder' },
    profile: { crumb: 'Profile', title: 'Operator profile' },
  };

  function setPage(page, { push = false } = {}) {
    if (!PAGES[page]) page = 'console';
    state.page = page;
    for (const name of Object.keys(PAGES)) {
      const view = $(`view-${name}`);
      if (view) view.hidden = name !== page;
    }
    document.querySelectorAll('.sidenav a[data-view], .profile-card[data-view]').forEach((link) => {
      if (link.dataset.view === page) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
    $('crumb-view').textContent = PAGES[page].crumb;
    $('page-title').textContent = PAGES[page].title;
    document.title = `NEXUS-BOUNTY — ${PAGES[page].title}`;
    if (push) history.replaceState(null, '', `#${page}`);
    if (page === 'agent') { renderStages(); loadAgentPage(); }
    if (page === 'report') renderReport();
    if (page === 'scans') renderScans(state.scans);
    if (page === 'payloads') ensurePayloads().catch(() => toast('Payload library unavailable.', true));
    if (page === 'profile') loadProfile().catch(() => toast('Profile unavailable.', true));
    if (page === 'console') {
      replayLog();
      const view = $(`view-${state.view}`);
      if (view) view.scrollTop = view.scrollHeight;
    }
  }

  /* ---------------------------------------------------------------- ws */
  function connect() {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${location.host}/ws/terminal`);
    state.ws = ws;

    ws.onopen = () => {
      $('ws-dot').className = 'dot ok';
      $('ws-label').textContent = 'live';
      ws.send(JSON.stringify({ type: 'subscribe', scanId: '*' }));
      if (state.activeScanId) {
        ws.send(JSON.stringify({ type: 'subscribe', scanId: state.activeScanId }));
      }
    };

    ws.onclose = () => {
      $('ws-dot').className = 'dot bad';
      $('ws-label').textContent = 'offline';
      setTimeout(connect, 2500);
    };

    ws.onmessage = (event) => {
      let frame;
      try { frame = JSON.parse(event.data); } catch (_) { return; }
      handleFrame(frame);
    };
  }

  function handleFrame(frame) {
    switch (frame.type) {
      case 'hello': {
        writeLine(frame.data, 'sys', 'nexus');
        /* A scan may already be running when the console opens: follow it so the
           stage strip, family strip and process bar are not dead on arrival. */
        const running = Array.isArray(frame.scans) ? frame.scans : [];
        if (running.length && !state.activeScanId) {
          state.activeScanId = running[running.length - 1];
          $('scan-ref').textContent = state.activeScanId;
          try { state.ws?.send(JSON.stringify({ type: 'subscribe', scanId: state.activeScanId })); } catch (_) {}
        }
        break;
      }
      case 'scan-start':
        resetScanView(frame.scanId, frame.data?.target);
        break;
      case 'stage':
        writeLine(frame.data, 'sys', frame.stage);
        setProcess(frame.stage, frame.data);
        break;
      case 'families': {
        const armed = frame.data?.armed || [];
        armFamilies(armed);
        writeLine(`[nexus] payload families armed · ${armed.length ? armed.join(', ') : 'none (no injection tags in this scan)'}`, 'sys', 'nexus');
        break;
      }
      case 'stage-state': {
        const payload = frame.data || {};
        setStage(frame.stage, {
          state: payload.state || 'running',
          count: payload.count ?? state.stages[frame.stage]?.count ?? 0,
          percent: payload.state === 'done' ? 100 : state.stages[frame.stage]?.percent,
          reason: payload.reason || null,
        });
        break;
      }
      case 'stage-count':
        setStage(frame.stage, { state: 'running', count: frame.data?.count ?? 0 });
        break;
      case 'stage-progress': {
        const data = frame.data || {};
        setStage(frame.stage, {
          state: 'running',
          percent: Number(data.percent) || 0,
          count: data.requests ?? state.stages[frame.stage]?.count ?? 0,
        });
        setStageProgress({ ...data, stage: frame.stage });
        if (data.text) {
          writeProgressLine(data.text, frame.stage);
          setProcess(frame.stage, data.text.replace(/^\[nexus\]\s*/, ''));
        }
        break;
      }
      case 'log':
        writeLine(frame.data, frame.stream === 'stderr' ? 'err' : '', frame.stage, frame.raw === true);
        break;
      case 'warn':
        writeLine(frame.data, 'warn', frame.stage);
        break;
      case 'diagnosis':
        writeLine(`[nexus] diagnosis · ${frame.data}`, 'diagnosis', frame.stage);
        break;
      case 'progress':
        updateCounters(frame.data);
        break;
      case 'asset':
        addAsset(frame.data);
        break;
      case 'finding': {
        const families = frame.data?.families || [];
        noteFamilyHit(families);
        const label = families.map((id) => state.families[id]?.short || id).join('/');
        writeLine(`[${frame.data?.severity}] ${frame.data?.title} — ${frame.data?.endpoint}`, 'finding', 'nuclei');
        if (label) setProcessHit(`${label} · ${frame.data?.templateId || 'matched'}`);
        loadFindings();
        break;
      }
      case 'killed':
        writeLine(frame.data, 'warn', 'kill');
        break;
      case 'scan-end': {
        const status = frame.data?.status || 'finished';
        writeLine(`scan ${frame.scanId} ${status} in ${frame.data?.durationMs ?? 0} ms`, status === 'completed' ? 'sys' : 'warn', 'nexus');
        for (const meta of STAGES) {
          const stage = state.stages[meta.name];
          if (stage.state === 'running') setStage(meta.name, { state: status === 'completed' ? 'done' : 'failed', percent: 100 });
          else if (stage.state === 'pending') setStage(meta.name, { state: 'skipped', reason: 'not reached' });
        }
        state.activeScanId = null;
        hideProgressBar();
        setProcess(null, '');
        setProcessHit('');
        state.ended.add(frame.scanId);
        $('scan-ref').textContent = 'no active scan';
        setScanState(status === 'completed' ? 'done' : status, 'neutral');
        $('btn-kill').disabled = true;
        renderStages();
        loadScans();
        loadFindings();
        break;
      }
      case 'error':
        writeLine(frame.data, 'err', 'nexus');
        break;
      default:
        break;
    }
  }

  function resetScanView(scanId, target) {
    state.activeScanId = scanId;
    hideProgressBar();
    state.progress = { subdomains: 0, hosts: 0, urls: 0, endpoints: 0, findings: 0 };
    state.progressLine = {};
    state.logBuffer = [];
    const activity = $('view-activity');
    if (activity) activity.replaceChildren();
    const rawView = $('view-raw');
    if (rawView) rawView.replaceChildren();
    resetStages();
    resetFamilies();
    setProcess('scan', `target ${target || '—'} · warming up`);
    state.assets = [];
    updateCounters(state.progress);
    $('asset-count').textContent = '0';
    $('view-assets').replaceChildren(
      h('div', { class: 'empty' },
        h('strong', { text: 'No assets yet' }),
        h('span', { text: 'Subdomains, live URLs and crawled endpoints land here.' })
      )
    );
    $('scan-ref').textContent = scanId;
    setScanState('running', 'ok');
    $('btn-kill').disabled = false;
    writeLine(`scan started · ${target || ''}`, 'sys', 'nexus');
    loadScans();
  }

  /* ---------------------------------------------------------------- renderers */
  function renderTargets() {
    const host = $('targets');
    if (!host) return;
    host.replaceChildren();
    $('target-count').textContent = `${state.targets.length} target${state.targets.length === 1 ? '' : 's'}`;

    if (!state.targets.length) {
      host.append(h('div', { class: 'empty' },
        h('strong', { text: 'No scope yet' }),
        h('span', { text: 'Add an authorised apex domain to begin.' })
      ));
      return;
    }

    for (const target of state.targets) {
      const ports = target.default_ports ? `:${target.default_ports}` : '';
      host.append(h('div', { class: 'row' },
        h('div', { class: 'grow' },
          h('span', { class: 'name', text: `${target.apex_domain}${ports}` }),
          h('span', { class: 'meta' },
            h('span', { text: target.wildcard_scope ? 'wildcard' : 'apex only' }),
            h('span', { text: '·' }),
            h('span', { text: `#${target.id}` })
          )
        ),
        h('button', {
          class: 'pick',
          type: 'button',
          onclick: () => startScanFor(target),
          'aria-label': `Scan ${target.apex_domain}`,
          text: 'Scan →',
        })
      ));
    }
  }

  /* ------------------------------------------------------------- scan log */
  function scanDuration(scan) {
    const parse = (v) => (v ? Date.parse(String(v).replace(' ', 'T') + (String(v).includes('Z') ? '' : 'Z')) : NaN);
    const start = parse(scan.started_at);
    if (Number.isNaN(start)) return '—';
    const end = parse(scan.finished_at);
    const secs = Math.max(0, Math.round(((Number.isNaN(end) ? Date.now() : end) - start) / 1000));
    if (secs < 60) return `${secs}s`;
    const mins = Math.floor(secs / 60);
    return `${mins}m ${String(secs % 60).padStart(2, '0')}s`;
  }

  function scanRow(scan) {
    const status = String(scan.status || 'queued').toLowerCase();
    const open = h('button', { class: 'scan-open', type: 'button', text: 'Report →' });
    open.addEventListener('click', () => openReport(scan.id));
    return h('div', { class: 'scan-row', role: 'row' },
      h('div', { class: 'scan-target' },
        h('span', { class: 'status-pill', dataset: { status } }, h('i'), status),
        h('b', { text: scan.apex_domain || scan.target || 'unknown' })
      ),
      h('div', { class: 'scan-cell scan-col-stage', text: scan.stage || 'init' }),
      h('div', { class: 'scan-cell scan-col-id scan-id', text: scan.id }),
      h('div', { class: 'scan-cell scan-col-start', text: when(scan.started_at) || '—' }),
      h('div', { class: 'scan-cell scan-col-dur', text: scanDuration(scan) }),
      open
    );
  }

  function renderScans(scans = []) {
    state.scans = scans;
    if ($('nav-scans')) $('nav-scans').textContent = String(scans.length);

    const counts = { all: scans.length, running: 0, completed: 0, failed: 0, killed: 0, queued: 0 };
    for (const scan of scans) {
      const key = String(scan.status || '').toLowerCase();
      if (key in counts) counts[key] += 1;
    }
    for (const key of ['all', 'running', 'completed', 'failed', 'killed']) {
      const el = $(`seg-${key}`);
      if (el) el.textContent = String(counts[key] ?? 0);
    }
    if ($('scans-chip-total')) $('scans-chip-total').textContent = String(counts.all);
    if ($('scans-chip-running')) $('scans-chip-running').textContent = String(counts.running);
    if ($('scans-chip-done')) $('scans-chip-done').textContent = String(counts.completed);

    const host = $('scan-list');
    if (!host) return;

    const filter = state.scanFilter || 'all';
    const query = String(state.scanQuery || '').trim().toLowerCase();
    let rows = scans;
    if (filter !== 'all') rows = rows.filter((scan) => String(scan.status).toLowerCase() === filter);
    if (query) {
      rows = rows.filter((scan) =>
        [scan.id, scan.apex_domain, scan.target, scan.stage].join(' ').toLowerCase().includes(query)
      );
    }

    if ($('scan-log-count')) $('scan-log-count').textContent = `${rows.length} of ${scans.length}`;

    if (!rows.length) {
      setChildren(host, h('div', { class: 'empty' },
        h('strong', { text: scans.length ? 'No scan matches this filter' : 'No scans recorded' }),
        h('span', { text: scans.length ? 'Clear the filter or search term.' : 'Start one from the console — it will appear here.' })
      ));
      return;
    }

    const head = h('div', { class: 'scan-row scan-row--head', role: 'row' },
      h('div', { text: 'Target' }),
      h('div', { class: 'scan-col-stage', text: 'Stage' }),
      h('div', { class: 'scan-col-id', text: 'Scan id' }),
      h('div', { class: 'scan-col-start', text: 'Started' }),
      h('div', { class: 'scan-col-dur', text: 'Duration' }),
      h('div', { text: '' })
    );
    setChildren(host, head, ...rows.map(scanRow));
  }

  /* ----------------------------------------------------------- payload forge */
  const FAMILY_STORE = 'nexus.payload-families';
  const forge = { loaded: false, families: [], rows: [], family: null, query: '', counts: null, enabled: new Set() };

  function loadEnabledFamilies(ids) {
    let saved = null;
    try {
      saved = JSON.parse(localStorage.getItem(FAMILY_STORE) || 'null');
    } catch (_) { saved = null; }
    /* Default: every family on, matching the rule packs. */
    forge.enabled = new Set(Array.isArray(saved) ? saved.filter((id) => ids.includes(id)) : ids);
    if (!forge.enabled.size) forge.enabled = new Set(ids);
  }

  function saveEnabledFamilies() {
    try {
      localStorage.setItem(FAMILY_STORE, JSON.stringify([...forge.enabled]));
    } catch (_) { /* private mode */ }
  }

  function updateFamFooter() {
    const total = forge.families.length;
    const on = forge.enabled.size;
    if ($('fam-enabled')) $('fam-enabled').textContent = `${on}/${total}`;
    if ($('btn-fam-all')) $('btn-fam-all').textContent = on === total ? 'Clear all' : 'Select all';
    if ($('fam-note')) $('fam-note').textContent = `${on} of ${total} families enabled · the list and the synthesiser follow this selection`;
  }

  function debounce(fn, ms) {
    let id;
    return (...args) => {
      clearTimeout(id);
      id = setTimeout(() => fn(...args), ms);
    };
  }

  function renderFamilyList() {
    const host = $('family-list');
    if (!host) return;
    const items = forge.families.map((fam) => {
      const box = h('input', { type: 'checkbox', class: 'pack-check', 'aria-label': `Enable ${fam.label}` });
      box.checked = forge.enabled.has(fam.id);
      box.addEventListener('change', () => {
        if (box.checked) forge.enabled.add(fam.id);
        else forge.enabled.delete(fam.id);
        updateFamFooter();
        row.dataset.enabled = String(box.checked);
      });

      const btn = h('button', {
        class: 'fam',
        type: 'button',
        role: 'tab',
        'aria-selected': String(fam.id === forge.family),
        title: fam.label,
      },
        h('span', { text: fam.short }),
        h('span', { class: 'fam-count', text: String(fam.count) })
      );
      btn.addEventListener('click', () => selectFamily(fam.id));

      const row = h('div', { class: 'fam-row', dataset: { enabled: String(box.checked) } }, box, btn);
      return row;
    });
    setChildren(host, ...items);
    updateFamFooter();
  }

  function renderFamilyMeta() {
    const host = $('family-meta');
    if (!host) return;
    const fam = forge.families.find((f) => f.id === forge.family);
    if (!fam) {
      host.textContent = 'Pick a family to see where it applies and how to confirm it.';
      return;
    }
    setChildren(host,
      h('b', { text: `${fam.label} · ${fam.cwe} · ${fam.severity}` }),
      h('div', { class: 'meta-row' },
        h('span', { text: `Where: ${fam.where}` }),
        h('span', { text: `Confirm: ${fam.confirm}` })
      )
    );
  }

  function renderPayloads() {
    const host = $('payload-list');
    if (!host) return;
    const q = forge.query.trim().toLowerCase();
    const pool = forge.rows.filter((row) => !forge.enabled.size || forge.enabled.has(row.family));
    const rows = q
      ? pool.filter((row) => [row.payload, row.note, row.context].join(' ').toLowerCase().includes(q))
      : pool;
    if ($('payload-count')) $('payload-count').textContent = String(rows.length);

    if (!rows.length) {
      setChildren(host, h('div', { class: 'empty' }, h('strong', { text: 'Nothing matches' }), h('span', { text: 'Try another family or clear the search.' })));
      return;
    }

    const nodes = rows.map((row) => {
      const copy = h('button', { class: 'copy-btn', type: 'button', text: 'copy' });
      copy.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(row.payload);
          toast('Payload copied');
        } catch (_) {
          toast('Clipboard blocked', true);
        }
      });
      return h('div', { class: 'payload' },
        h('code', { text: row.payload }),
        h('div', { class: 'pay-side' }, h('span', { class: 'ctx-chip', text: row.context }), copy),
        h('div', { class: 'pay-note', text: row.note })
      );
    });
    setChildren(host, ...nodes);
  }

  async function selectFamily(id) {
    forge.family = id;
    renderFamilyList();
    const { payloads } = await api(`/api/payloads?family=${encodeURIComponent(id)}&limit=500`);
    forge.rows = payloads;
    renderFamilyMeta();
    renderPayloads();
    if ($('synth-family')) $('synth-family').value = id;
  }

  function buildSynthFamilies() {
    const select = $('synth-family');
    if (!select) return;
    setChildren(select, ...forge.families.map((fam) =>
      h('option', { value: fam.id, text: `${fam.short} — ${fam.label}` })
    ));
    select.value = forge.family || forge.families[0]?.id || 'xss';
  }

  async function renderSynthetic() {
    const out = $('synth-out');
    if (!out) return;
    const family = $('synth-family').value;
    const seed = $('synth-seed').value.trim();
    const encodings = [...document.querySelectorAll('#synth-encodings input:checked')].map((input) => input.value);
    out.replaceChildren(h('div', { class: 'empty' }, h('span', { text: 'Encoding…' })));
    try {
      const result = await api('/api/payloads/synthesize', {
        method: 'POST',
        body: JSON.stringify({ family, payload: seed || undefined, encodings, limit: 60 }),
      });
      const rows = result.rows.map((row) => {
        const el = h('div', { class: 'synth-row', title: 'Click to copy' },
          h('span', { class: 'transform', text: row.transform }),
          h('code', { text: row.variant })
        );
        el.addEventListener('click', () => {
          navigator.clipboard?.writeText(row.variant).then(() => toast('Variant copied'), () => toast('Clipboard blocked', true));
        });
        return el;
      });
      setChildren(out, ...(rows.length ? rows : [h('div', { class: 'empty' }, h('span', { text: result.note }))]));
    } catch (err) {
      setChildren(out, h('div', { class: 'empty' }, h('strong', { text: 'Synthesis failed' }), h('span', { text: err.message })));
    }
  }

  async function ensurePayloads() {
    if (forge.loaded) return;
    const data = await api('/api/hunt');
    forge.loaded = true;
    forge.families = data.families || [];
    forge.counts = data.counts || null;
    loadEnabledFamilies(forge.families.map((fam) => fam.id));
    if ($('chip-payloads')) $('chip-payloads').textContent = String(data.counts?.payloads ?? 0);
    if ($('chip-families')) $('chip-families').textContent = String(data.counts?.families ?? 0);
    if ($('chip-rules')) $('chip-rules').textContent = String(data.counts?.rules ?? 0);
    if ($('nav-payloads')) $('nav-payloads').textContent = String(data.counts?.payloads ?? 0);
    renderFamilyList();
    buildSynthFamilies();
    await selectFamily(forge.families[0]?.id || 'xss');
  }

  /* ---------------------------------------------------------------- profile */
  const profileState = { loaded: null, dirty: false };

  function initials(text) {
    return String(text || 'OP')
      .split(/[\s._-]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((part) => part[0].toUpperCase())
      .join('') || 'OP';
  }

  function paintOperator(operator) {
    const name = operator.name || operator.handle || 'Operator';
    if ($('rail-name')) $('rail-name').textContent = name;
    if ($('rail-role')) $('rail-role').textContent = operator.role || 'Security engineer';
    if ($('rail-avatar')) $('rail-avatar').textContent = initials(name);
    if ($('profile-avatar')) $('profile-avatar').textContent = initials(name);
    if ($('profile-title')) $('profile-title').textContent = name;
    if ($('profile-sub')) $('profile-sub').textContent = `${operator.role || 'Security engineer'} · ${operator.engagement || 'Unassigned'}`;
  }

  function fillProfileForm(operator) {
    const map = {
      'p-name': 'name',
      'p-handle': 'handle',
      'p-role': 'role',
      'p-timezone': 'timezone',
      'p-engagement': 'engagement',
      'p-program': 'program',
      'p-notes': 'notes',
    };
    for (const [id, key] of Object.entries(map)) {
      const input = $(id);
      if (input) input.value = operator[key] ?? '';
    }
    profileState.dirty = false;
  }

  function guardRow(label, value, mono = false) {
    return h('div', { class: 'guard-row' },
      h('span', { text: label }),
      mono ? h('code', { text: String(value) }) : h('b', { text: String(value) })
    );
  }

  function renderProfile(data) {
    paintOperator(data.operator);
    if ($('profile-chip-bind')) $('profile-chip-bind').textContent = data.guardrails.bind;

    const tools = data.tools || [];
    const ready = tools.filter((tool) => tool.available).length;
    if ($('profile-chip-tools')) $('profile-chip-tools').textContent = `${ready}/${tools.length}`;
    if ($('tools-badge')) $('tools-badge').textContent = `${ready}/${tools.length}`;

    if ($('guard-list')) {
      const g = data.guardrails;
      setChildren($('guard-list'),
        guardRow('Bind address', g.bind, true),
        guardRow('Loopback only', g.loopbackOnly ? 'yes' : 'no — token required'),
        guardRow('Out-of-scope entries', g.outOfScope),
        guardRow('Blocked CIDRs', g.blockedCidrs),
        guardRow('Redaction rules', g.redactionRules),
        guardRow('shell:false', g.shellExecution ? 'OFF' : 'enforced'),
        guardRow('Concurrent scans', g.maxConcurrentScans),
        guardRow('Scan budget', `${Math.round(g.scanTimeoutMs / 60000)} min`),
        guardRow('API token', g.tokenRequired ? 'required' : 'not set (loopback)')
      );
    }

    if ($('tool-status')) {
      setChildren($('tool-status'), ...tools.map((tool) =>
        h('div', { class: 'tool-row' },
          h('i', { class: tool.available ? 'dot ok' : 'dot bad' }),
          h('span', { class: 'tname', text: tool.tool }),
          h('span', { class: 'tver', text: tool.available ? 'ready' : String(tool.detail || 'missing').slice(0, 48) })
        )
      ));
    }

    if ($('storage-list')) {
      setChildren($('storage-list'),
        guardRow('Database driver', data.storage.database.driver),
        guardRow('Database path', data.storage.database.path, true),
        guardRow('Log directory', data.storage.logs, true),
        guardRow('Reports', data.storage.reports, true),
        guardRow('Uptime', `${data.uptimeSec}s`)
      );
    }

    if (!profileState.dirty) fillProfileForm(data.operator);
  }

  async function loadAudit() {
    const host = $('audit-list');
    if (!host) return;
    const { entries } = await api('/api/audit?limit=20');
    if (!entries?.length) {
      setChildren(host, h('div', { class: 'empty' }, h('span', { text: 'No audit entries yet.' })));
      return;
    }
    setChildren(host, ...entries.map((entry) =>
      h('div', { class: 'audit-row' },
        h('span', { class: 'when', text: String(entry.created_at || '').slice(11, 19) }),
        h('span', { class: 'what', text: `${entry.event} · ${entry.detail || ''}` })
      )
    ));
  }

  async function loadProfile() {
    const data = await api('/api/profile');
    profileState.loaded = data;
    renderProfile(data);
    loadAudit().catch(() => {});
    return data;
  }

  async function saveProfile(event) {
    event.preventDefault();
    const body = {
      name: $('p-name').value.trim(),
      handle: $('p-handle').value.trim(),
      role: $('p-role').value.trim(),
      timezone: $('p-timezone').value.trim(),
      engagement: $('p-engagement').value.trim(),
      program: $('p-program').value.trim(),
      notes: $('p-notes').value.trim(),
    };
    try {
      const { operator } = await api('/api/profile', { method: 'PATCH', body: JSON.stringify(body) });
      profileState.dirty = false;
      paintOperator(operator);
      toast('Profile saved');
      loadAudit().catch(() => {});
    } catch (err) {
      toast(err.message || 'Save failed', true);
    }
  }

  /* ------------------------------------------------------------ rule packs */
  const packsState = { loaded: false, rows: [], selected: new Set(), autoApplied: false };

  async function loadRules(scanId = null) {
    if (packsState.loaded && packsState.scanId === scanId) return;
    const url = scanId ? `/api/rules?scan=${encodeURIComponent(scanId)}` : '/api/rules';
    const { packs } = await api(url);
    packsState.loaded = true;
    packsState.scanId = scanId;
    packsState.rows = packs || [];
    if (!packsState.selected.size) {
      packsState.selected = new Set(packsState.rows.map((pack) => pack.id));
    }
    renderRulePacks();
    updatePackFooter();
    /* Pre-apply the whole selection once, so the scan form is already
       configured the first time the page is opened. */
    if (!packsState.autoApplied && packsState.selected.size) {
      packsState.autoApplied = true;
      applySelectedPacks({ silent: true }).catch(() => {});
    }
  }

  function updatePackFooter() {
    const sel = packsState.selected.size;
    const total = packsState.rows.length;
    const button = $('btn-apply-packs');
    if (button) {
      button.disabled = sel === 0;
      button.textContent = sel ? `Apply ${sel} pack${sel === 1 ? '' : 's'} to scan form` : 'Nothing selected';
    }
    const note = $('pack-apply-note');
    if (note && !note.dataset.sticky) {
      note.textContent = `${sel} of ${total} packs selected · merged conservatively (tags union, budget max, rate min)`;
    }
    const all = $('btn-packs-all');
    if (all) all.textContent = sel === total && total > 0 ? 'Clear all' : 'Select all';
  }

  function renderRulePacks() {
    const host = $('pack-list');
    if (!host) return;
    if ($('pack-count')) $('pack-count').textContent = String(packsState.rows.length);
    if (!packsState.rows.length) {
      setChildren(host, h('div', { class: 'empty' }, h('span', { text: 'No rule packs available.' })));
      return;
    }

    setChildren(host, ...packsState.rows.map((pack) => {
      const box = h('input', { type: 'checkbox', class: 'pack-check' });
      box.checked = packsState.selected.has(pack.id);
      box.addEventListener('change', () => {
        if (box.checked) packsState.selected.add(pack.id);
        else packsState.selected.delete(pack.id);
        updatePackFooter();
      });

      const hits = pack.hits;
      const hitBadge = hits
        ? h('span', {
            class: `pack-hits${hits.total ? ' has' : ''}`,
            title: hits.total
              ? `${hits.Critical} critical · ${hits.High} high · ${hits.Med} med · ${hits.Low} low`
              : 'No finding matched this pack in the selected scan',
            text: hits.total ? `${hits.total} hit${hits.total === 1 ? '' : 's'}` : '0',
          })
        : null;

      const head = h('label', { class: 'pack-head' },
        box,
        h('span', { class: 'pack-title', text: pack.label }),
        hitBadge,
        h('span', { class: 'tagchip', text: pack.severity })
      );

      return h('article', { class: 'pack', dataset: { selected: String(box.checked) } },
        head,
        h('p', { class: 'intent', text: pack.intent }),
        h('div', { class: 'tags' },
          ...String(pack.tags).split(',').slice(0, 5).map((tag) => h('span', { class: 'tagchip', text: tag }))
        ),
        h('details', {},
          h('summary', { text: `${pack.manual.length} manual steps` }),
          h('ol', {}, ...pack.manual.map((rule) => h('li', { text: rule })))
        ),
        h('div', { class: 'pack-foot' },
          h('span', { class: 'budget', text: `${pack.scan.maxEndpoints} ep · ${pack.scan.timeoutMinutes} min · d${pack.scan.depth} · ${pack.scan.rateLimit} rps` })
        )
      );
    }));
  }

  /* Delegated once at boot: renderRulePacks() runs on every toggle, so binding
     inside it would stack listeners. */
  function bindPackDelegation() {
    const host = $('pack-list');
    if (!host || host.dataset.bound) return;
    host.dataset.bound = '1';
    host.addEventListener('change', (event) => {
      const box = event.target.closest('.pack-check');
      if (!box) return;
      const card = box.closest('.pack');
      if (card) card.dataset.selected = String(box.checked);
    });
  }

  async function applySelectedPacks({ silent = false } = {}) {
    const ids = [...packsState.selected];
    if (!ids.length) {
      if (!silent) toast('Select at least one pack first.', true);
      return;
    }
    try {
      const merged = await api('/api/rules/merge', {
        method: 'POST',
        body: JSON.stringify({ ids }),
      });
      const options = merged.options;
      $('severity').value = options.severity;
      $('include-tags').value = options.includeTags || '';
      $('exclude-tags').value = options.excludeTags || '';
      $('max-endpoints').value = options.maxEndpoints;
      $('timeout').value = options.timeoutMinutes;
      $('depth').value = options.katanaDepth;
      $('rate').value = options.rateLimit;
      document.querySelectorAll('[data-skip]').forEach((box) => {
        box.checked = options.skipStages.includes(box.dataset.skip);
      });
      const advanced = document.querySelector('.advanced');
      if (advanced) advanced.open = true;

      const note = $('pack-apply-note');
      if (note) {
        note.textContent = `Pre-applied ${ids.length} pack${ids.length === 1 ? '' : 's'} · ${merged.manual.length} manual steps in the checklist`;
        note.dataset.sticky = '1';
      }

      if (!silent) {
        setPage('console');
        history.replaceState(null, '', '#console');
        $('target').focus();
        toast(`Applied ${ids.length} pack${ids.length === 1 ? '' : 's'} — review the options, then start the scan.`);
      }
    } catch (err) {
      if (!silent) toast(err.message || 'Could not apply the selection', true);
    }
  }

  /* ------------------------------------------------------------ scan report */
  const reportState = { id: null };

  const SEV_TONE = { Critical: 'crit', High: 'high', Med: 'med', Low: 'low' };

  function sevPill(severity, count) {
    return h('span', { class: `sev-pill ${SEV_TONE[severity] || ''}` },
      h('i'),
      h('span', { text: severity }),
      h('b', { text: String(count ?? 0) })
    );
  }

  function closeReport() {
    const modal = $('report-modal');
    if (modal) modal.hidden = true;
    document.body.classList.remove('modal-open');
    reportState.id = null;
  }

  async function openReport(scanId) {
    const modal = $('report-modal');
    if (!modal) return;
    reportState.id = scanId;
    modal.hidden = false;
    document.body.classList.add('modal-open');
    $('rm-id').textContent = scanId;
    $('rm-title').textContent = 'Loading report…';
    $('rm-body').replaceChildren(h('div', { class: 'empty' }, h('span', { text: 'Assembling findings, stages and diagnostics…' })));

    try {
      const data = await api(`/api/scans/${scanId}/report`);
      renderReportModal(data);
    } catch (err) {
      $('rm-title').textContent = 'Report unavailable';
      $('rm-body').replaceChildren(h('div', { class: 'empty' }, h('strong', { text: err.message || 'Could not load the report' })));
    }
  }

  function renderReportModal(data) {
    const scan = data.scan || {};
    const counts = data.counts || { Critical: 0, High: 0, Med: 0, Low: 0 };
    $('rm-id').textContent = `${scan.id} · ${data.target?.apex_domain || 'unknown target'}`;
    $('rm-title').textContent = `${data.total} finding${data.total === 1 ? '' : 's'} · ${String(scan.status || '').toUpperCase()}`;

    const body = $('rm-body');
    const parts = [];

    parts.push(h('div', { class: 'rm-meta' },
      h('span', { class: 'rm-meta-item' }, h('b', { text: scan.status || '—' }), h('span', { text: 'status' })),
      h('span', { class: 'rm-meta-item' }, h('b', { text: fmtDuration(data.durationMs) }), h('span', { text: 'duration' })),
      h('span', { class: 'rm-meta-item' }, h('b', { text: scan.finished_at ? when(scan.finished_at) : 'running' }), h('span', { text: 'finished' })),
      h('span', { class: 'rm-meta-item' }, h('b', { text: String(data.findings.length) }), h('span', { text: 'findings' }))
    ));

    parts.push(h('div', { class: 'rm-sev' }, ...['Critical', 'High', 'Med', 'Low'].map((s) => sevPill(s, counts[s]))));

    /* Exports are server-rendered from the same report model, so the deck can
       never disagree with what is on screen. */
    parts.push(h('div', { class: 'rm-actions' },
      h('a', { class: 'btn primary sm', href: `/api/scans/${encodeURIComponent(scan.id)}/export.pdf`, text: 'Export PDF' }),
      h('a', { class: 'btn ghost sm', href: `/api/scans/${encodeURIComponent(scan.id)}/export.pptx`, text: 'Export PPTX' })
    ));

    /* Challenge banner: the single most useful line in the report when a CDN
       answered the scanner instead of the application. */
    if (data.challenge || (data.blockedHosts || []).length) {
      const ch = data.challenge || {};
      parts.push(h('div', { class: 'rm-challenge' },
        h('strong', { text: 'Bot challenge detected' }),
        h('p', {
          text: ch.blocked
            ? `${ch.blocked} of ${ch.total} live URL(s) answered with a challenge (${(ch.vendors || []).join(', ')}). Those hosts were excluded from katana/nuclei.`
            : `${(data.blockedHosts || []).length} host(s) answered with a challenge and were excluded from crawler/template stages.`,
        }),
        (data.blockedHosts || []).length
          ? h('code', { text: data.blockedHosts.map((line) => line.split('\t').slice(1).join(' ')).slice(0, 4).join('\n') })
          : null
      ));
    }

    if ((data.diagnoses || []).length) {
      parts.push(h('section', { class: 'rm-section' },
        h('h3', { text: 'Diagnostics' }),
        ...data.diagnoses.map((d) => h('div', { class: 'rm-diag' }, h('span', { class: 'rm-stage', text: d.stage }), h('p', { text: d.text })))
      ));
    }

    parts.push(h('section', { class: 'rm-section' },
      h('h3', { text: 'Findings' }),
      data.findings.length
        ? h('div', { class: 'rm-findings' }, ...data.findings.map((f) => h('div', { class: 'rm-finding' },
            h('span', { class: `sev-dot ${SEV_TONE[f.severity] || ''}` }),
            h('div', { class: 'rm-finding-main' },
              h('b', { text: f.title }),
              h('span', { class: 'rm-endpoint', text: f.endpoint })
            ),
            h('span', { class: 'rm-sev-label', text: f.severity }),
            h('code', { text: f.template_id || '—' })
          )))
        : h('div', { class: 'empty' }, h('span', { text: 'No findings persisted for this scan.' }))
    ));

    parts.push(h('section', { class: 'rm-section' },
      h('h3', { text: 'Stage timeline' }),
      h('div', { class: 'rm-stages' }, ...(data.stages || []).map((s) => h('div', { class: 'rm-stage-row' },
        h('span', { class: 'rm-stage', text: s.stage }),
        h('span', { class: 'rm-stage-lines', text: `${s.lines} line${s.lines === 1 ? '' : 's'}` }),
        h('span', { class: 'rm-stage-time', text: when(s.first) })
      )))
    ));

    body.replaceChildren(...parts.filter(Boolean));
  }

  function fmtDuration(ms) {
    const total = Math.round(Number(ms || 0) / 1000);
    if (total < 60) return `${total}s`;
    const m = Math.floor(total / 60);
    const s = total % 60;
    return `${m}m ${String(s).padStart(2, '0')}s`;
  }

  /* ------------------------------------------------------------- agent loop */
  const agentState = { run: null, timer: null };

  function decisionBadge(decision) {
    const tone = decision === 'stop-challenged' ? 'warn'
      : decision === 'escalate-verify' ? 'ok'
      : decision === 'scanning' ? 'run'
      : decision === 'broaden' ? 'run' : 'neutral';
    return h('span', { class: `decision decision--${tone}`, text: decision });
  }

  function renderAgentRun(run) {
    const host = $('agent-timeline');
    if (!host) return;
    if (!run) {
      host.replaceChildren(h('div', { class: 'empty' }, h('span', { text: 'No loop has run yet.' })));
      return;
    }
    const steps = run.steps || [];
    if (!steps.length) {
      host.replaceChildren(h('div', { class: 'empty' }, h('span', { text: 'Run accepted — waiting for the first iteration to finish.' })));
      return;
    }
    host.replaceChildren(
      h('div', { class: 'agent-run-head' },
        h('span', { class: `status-pill`, dataset: { status: String(run.status) } }, h('i'), run.status),
        h('b', { text: `${run.goal} · ${run.iterations || 0} iteration${(run.iterations || 0) === 1 ? '' : 's'}` }),
        h('span', { class: 'agent-run-id', text: run.id })
      ),
      ...steps.map((step) => h('div', { class: 'agent-step' },
        h('div', { class: 'agent-step-head' },
          h('span', { class: 'agent-iter', text: `#${step.iteration}` }),
          decisionBadge(step.decision),
          h('span', { class: 'agent-hits', text: `${step.hits} hit${step.hits === 1 ? '' : 's'}${step.critical ? ` · ${step.critical} crit` : ''}${step.high ? ` · ${step.high} high` : ''}` }),
          step.scan_id ? h('a', { class: 'agent-scan-link', href: `#scans`, text: step.scan_id, onclick: () => openReport(step.scan_id) }) : null
        ),
        h('p', { class: 'agent-rationale', text: step.rationale })
      )),
      run.summary ? h('p', { class: 'agent-summary', text: run.summary }) : null
    );
  }

  async function pollAgentRun(runId) {
    const { run } = await api(`/api/agent/runs/${runId}`);
    renderAgentRun(run);
    const badge = $('agent-badge');
    if (badge) badge.textContent = run.status;
    if (run.status !== 'running') {
      clearInterval(agentState.timer);
      agentState.timer = null;
      const button = $('btn-agent-run');
      if (button) { button.disabled = false; button.textContent = 'Run the loop'; }
      if (run.summary) toast(run.summary);
    }
  }

  /**
   * Agent page boot: rule packs with hit counts from the most recent completed
   * scan, plus the last loop run so the timeline survives a reload.
   */
  async function loadAgentPage() {
    const scans = state.scans || [];
    const latest = scans.find((scan) => scan.status === 'completed') || scans[0] || null;
    await loadRules(latest?.id || null).catch(() => {});
    await loadLatestAgentRun().catch(() => {});
  }

  async function loadLatestAgentRun() {
    const { runs } = await api('/api/agent/runs?limit=1');
    if (!runs || !runs.length) return;
    const { run } = await api(`/api/agent/runs/${runs[0].id}`);
    renderAgentRun(run);
    if (run.status === 'running') {
      agentState.run = run.id;
      clearInterval(agentState.timer);
      agentState.timer = setInterval(() => pollAgentRun(run.id).catch(() => {}), 3000);
      const button = $('btn-agent-run');
      if (button) { button.disabled = true; button.textContent = 'Running…'; }
    }
  }

  async function startAgentLoop() {
    const target = $('target').value.trim();
    if (!target) {
      toast('Enter a target on the console first.', true);
      setPage('console');
      $('target').focus();
      return;
    }
    const button = $('btn-agent-run');
    button.disabled = true;
    button.textContent = 'Running…';
    try {
      const res = await api('/api/agent/loop', {
        method: 'POST',
        body: JSON.stringify({
          target,
          goal: $('agent-goal')?.value || 'balanced',
          maxIterations: Number($('agent-iterations')?.value) || 3,
        }),
      });
      agentState.run = res.runId;
      if ($('agent-badge')) $('agent-badge').textContent = 'running';
      $('agent-timeline').replaceChildren(h('div', { class: 'empty' }, h('span', { text: `Loop ${res.runId} started — the first iteration is scanning now.` })));
      clearInterval(agentState.timer);
      agentState.timer = setInterval(() => pollAgentRun(res.runId).catch(() => {}), 3000);
      pollAgentRun(res.runId).catch(() => {});
    } catch (err) {
      button.disabled = false;
      button.textContent = 'Run the loop';
      toast(err.message || 'Could not start the loop', true);
    }
  }

  function findingEl(finding) {
    const el = h('article', {
      class: 'finding',
      tabindex: '0',
      role: 'button',
      'aria-label': `${finding.severity} ${finding.title} — open details`,
    },
      h('div', { class: 'top' },
        h('span', { class: 'tag ' + String(finding.severity).toLowerCase(), text: finding.severity }),
        h('span', { class: 'pill-note', text: finding.verified ? 'verified' : 'triage' }),
        h('span', { class: 'finding-caret', text: '›', 'aria-hidden': 'true' })
      ),
      h('div', { class: 'title', text: finding.title }),
      h('div', { class: 'endpoint', title: finding.endpoint, text: finding.endpoint }),
      h('div', { class: 'foot' },
        h('span', { class: 'pill-note', text: finding.apex_domain || 'target' }),
        h('span', { class: 'when', text: when(finding.created_at) })
      )
    );
    el.addEventListener('click', () => openFinding(finding.id, el));
    el.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        openFinding(finding.id, el);
      }
    });
    return el;
  }

  function renderFindings() {
    const host = $('finding-list');
    if (!host) return;
    host.replaceChildren();
    const list = state.filter === 'all'
      ? state.findings
      : state.findings.filter((finding) => finding.severity === state.filter);

    $('finding-count').textContent = String(state.findings.length);
    if ($('kpi-findings')) $('kpi-findings').textContent = String(state.findings.length);
    if ($('nav-findings')) $('nav-findings').textContent = String(state.findings.length);
    if ($('report-chip-findings')) $('report-chip-findings').textContent = String(state.findings.length);

    if (!list.length) {
      host.append(h('div', { class: 'empty' },
        h('strong', { text: state.findings.length ? 'Nothing at this severity' : 'No findings yet' }),
        h('span', { text: state.findings.length ? 'Clear the filter to see everything.' : 'Run a scan, or POST a manual finding.' })
      ));
      return;
    }

    for (const finding of list.slice(0, 80)) host.append(findingEl(finding));
  }

  function renderCounts() {
    const host = $('counts');
    if (!host) return;
    host.replaceChildren();
    const levels = [['Critical', 'crit'], ['High', 'high'], ['Med', 'med'], ['Low', 'low']];
    for (const [level, cls] of levels) {
      host.append(h('button', {
        class: `sev ${cls}`,
        type: 'button',
        'aria-pressed': String(state.filter === level),
        onclick: () => {
          state.filter = state.filter === level ? 'all' : level;
          renderCounts();
          renderFindings();
        },
      },
        h('i', { 'aria-hidden': 'true' }),
        level,
        h('span', { class: 'n', text: String(state.counts[level] || 0) })
      ));
    }
  }

  function renderReport() {
    const host = $('report-sev');
    if (!host) return;
    const levels = [['Critical', 'crit'], ['High', 'high'], ['Med', 'med'], ['Low', 'low']];
    const total = levels.reduce((sum, [level]) => sum + (state.counts[level] || 0), 0);
    if ($('report-chip-targets')) $('report-chip-targets').textContent = String(state.targets.length);
    if ($('report-chip-findings')) $('report-chip-findings').textContent = String(total);

    host.replaceChildren();
    if (!total) {
      host.append(h('div', { class: 'empty' }, h('span', { text: 'No findings to summarise yet.' })));
      return;
    }
    for (const [level, cls] of levels) {
      const count = state.counts[level] || 0;
      const pct = total ? Math.round((count / total) * 100) : 0;
      host.append(h('div', { class: 'report-row' },
        h('span', { class: 'rr-label', text: level }),
        h('div', { class: `rr-bar ${cls}` }, h('i', { style: `width:${pct}%` })),
        h('span', { class: 'rr-count', text: String(count) })
      ));
    }
  }

  function renderToolchain(tools) {
    if (!Array.isArray(tools) || !tools.length) return;
    const host = $('tool-list');
    if (!host) return;
    host.replaceChildren();
    const ready = tools.filter((tool) => tool.available).length;
    $('tool-count').textContent = `${ready}/${tools.length}`;

    for (const tool of tools) {
      host.append(h('div', { class: 'tool' },
        h('span', { class: 'dot ' + (tool.available ? 'ok' : 'bad') }),
        h('div', { class: 'grow' },
          h('span', { class: 'name name--mono', text: tool.tool }),
          h('span', { class: 'meta' }, h('span', { text: tool.role || '' }))
        ),
        h('span', {
          class: 'pill-note' + (tool.available ? '' : ' bad'),
          text: tool.available ? tool.version || 'ok' : 'missing',
        })
      ));
    }
  }

  /* ------------------------------------------------------------- drawer */
  function setDrawerTab(tab) {
    state.drawerTab = tab;
    document.querySelectorAll('.drawer-tab').forEach((btn) => {
      btn.setAttribute('aria-selected', String(btn.dataset.dtab === tab));
    });
    renderDrawerBody();
  }

  async function openFinding(id, trigger) {
    state.drawerId = id;
    state.drawerFocus = trigger || document.activeElement;
    state.drawer = null;
    const drawer = $('finding-drawer');
    const backdrop = $('drawer-backdrop');
    backdrop.hidden = false;
    drawer.hidden = false;
    void drawer.offsetWidth; // commit the closed transform before transitioning
    drawer.classList.add('open');
    $('drawer-body').replaceChildren(h('div', { class: 'empty' }, h('span', { text: 'Loading…' })));
    $('drawer-copy').disabled = true;
    setDrawerTab('overview');
    try {
      state.drawer = await api(`/api/findings/${id}`);
      renderDrawer();
      $('drawer-copy').disabled = false;
      $('drawer-close').focus();
    } catch (err) {
      $('drawer-body').replaceChildren(h('div', { class: 'empty' },
        h('strong', { text: 'Could not load this finding' }),
        h('span', { text: err.body?.error || err.message })
      ));
    }
  }

  function closeFinding() {
    const drawer = $('finding-drawer');
    drawer.classList.remove('open');
    $('drawer-backdrop').hidden = true;
    state.drawerId = null;
    state.drawer = null;
    setTimeout(() => { drawer.hidden = true; }, 240);
    if (state.drawerFocus && state.drawerFocus.isConnected) state.drawerFocus.focus();
  }

  function renderDrawer() {
    const data = state.drawer;
    if (!data) return;
    const finding = data.finding || {};
    const proof = data.proof || null;

    const sev = $('drawer-sev');
    sev.textContent = finding.severity || 'Low';
    sev.className = 'tag ' + String(finding.severity || 'low').toLowerCase();
    $('drawer-verified').textContent = finding.verified ? 'verified' : 'triage';
    $('drawer-target').textContent = finding.apex_domain || 'target';
    $('drawer-title').textContent = finding.title || 'Finding';
    $('drawer-endpoint').textContent = finding.endpoint || '';

    const link = $('drawer-link');
    if (/^https?:\/\//i.test(finding.endpoint || '')) {
      link.href = finding.endpoint;
      link.hidden = false;
    } else {
      link.hidden = true;
      link.removeAttribute('href');
    }

    renderDrawerBody();
  }

  function renderDrawerBody() {
    const host = $('drawer-body');
    const data = state.drawer;
    if (!host || !data) return;
    const finding = data.finding || {};
    const proof = data.proof || null;
    const rec = data.recommendation || {};

    if (state.drawerTab === 'overview') {
      const rows = [
        ['Severity', finding.severity || '—'],
        ['Target', finding.apex_domain || '—'],
        ['Endpoint', finding.endpoint || '—'],
        ['Template', proof?.template || '—'],
        ['Matcher', proof?.matcher || '—'],
        ['Detected', when(finding.created_at) || '—'],
        ['Status', finding.verified ? 'verified' : 'unverified (triage)'],
        ['Finding ID', String(finding.id ?? '—')],
      ];
      setChildren(host,
        finding.verified ? null : h('div', { class: 'drawer-callout' },
          h('strong', { text: 'Unverified' }),
          h('span', { text: 'Reproduce the match before it goes into a report; severity is the template’s, not this host’s.' })
        ),
        h('div', { class: 'drawer-section' },
          h('h3', { text: 'At a glance' }),
          h('dl', { class: 'kv' }, rows.flatMap(([key, value]) => [
            h('dt', { text: key }),
            h('dd', { text: String(value) }),
          ]))
        ),
        proof?.description ? h('div', { class: 'drawer-section' },
          h('h3', { text: 'What the template detected' }),
          h('p', { class: 'drawer-copy', text: proof.description })
        ) : null,
        proof?.extracted?.length ? h('div', { class: 'drawer-section' },
          h('h3', { text: 'Extracted evidence' }),
          h('pre', { class: 'rawpre', text: proof.extracted.join('\n') })
        ) : null,
        h('p', { class: 'drawer-note', text: 'Findings are unverified until you reproduce them. Severity comes from the template, not from this host.' })
      );
      return;
    }

    if (state.drawerTab === 'remediation') {
      const steps = Array.isArray(rec.steps) ? rec.steps : [];
      const refs = Array.isArray(rec.references) ? rec.references : [];
      setChildren(host,
        h('div', { class: 'drawer-section' },
          h('h3', { text: rec.source === 'template' ? 'Template guidance' : 'Recommended fix' }),
          h('p', { class: 'drawer-copy', text: rec.summary || 'No recommendation available for this template.' }),
          steps.length ? h('ol', { class: 'drawer-steps' }, steps.map((step) => h('li', { text: step }))) : null
        ),
        refs.length ? h('div', { class: 'drawer-section' },
          h('h3', { text: 'References' }),
          h('div', { class: 'drawer-refs' },
            refs.map((ref) => h('a', { href: ref, target: '_blank', rel: 'noreferrer noopener', text: ref }))
          )
        ) : null,
        h('p', { class: 'drawer-note', text: 'Apply the fix at the layer that produced the match, then re-run the template and mark the finding verified.' })
      );
      return;
    }

    if (state.drawerTab === 'parsed') {
      if (!proof) {
        host.replaceChildren(h('div', { class: 'empty' },
          h('strong', { text: 'No parsed evidence' }),
          h('span', { text: 'This finding has no structured proof — check the Raw tab.' })
        ));
        return;
      }
      const entries = Object.entries(proof).filter(([, value]) => value !== null && value !== '' && !(Array.isArray(value) && !value.length));
      host.replaceChildren(
        h('div', { class: 'drawer-section' },
          h('h3', { text: 'Structured fields' }),
          h('dl', { class: 'kv' }, entries.flatMap(([key, value]) => [
            h('dt', { text: key }),
            h('dd', { text: typeof value === 'object' ? JSON.stringify(value) : String(value) }),
          ]))
        )
      );
      return;
    }

    // raw
    let rawText = finding.raw_proof || '';
    try {
      if (rawText) rawText = JSON.stringify(JSON.parse(rawText), null, 2);
    } catch (_) { /* keep the literal text */ }
    host.replaceChildren(
      rawText
        ? h('pre', { class: 'rawpre', text: rawText })
        : h('div', { class: 'empty' }, h('strong', { text: 'No raw proof stored' }), h('span', { text: 'This finding was added manually.' }))
    );
  }

  /* ---------------------------------------------------------------- loaders */
  async function loadHealth() {
    try {
      const health = await api('/api/health');
      $('api-dot').className = 'dot ok';
      $('api-label').textContent = 'online';
      $('db-foot').textContent = health.database.driver;
      $('app-version').textContent = `NEXUS-BOUNTY v${health.version}`;
      renderToolchain(health.tools);
      const missing = (health.tools || []).filter((tool) => !tool.available);
      $('db-foot').title = missing.length
        ? 'Missing tools: ' + missing.map((tool) => tool.tool).join(', ')
        : 'All recon tools available';
      if ((health.activeScans || []).length > 0) {
        setScanState('running', 'ok');
        $('btn-kill').disabled = false;
      }
    } catch (_) {
      $('api-dot').className = 'dot bad';
      $('api-label').textContent = 'offline';
    }
  }

  async function loadTargets() {
    const { targets } = await api('/api/targets');
    state.targets = targets;
    renderTargets();
    renderReport();
  }

  async function loadScans() {
    const { scans, active } = await api('/api/scans');
    renderScans(scans);
    const running = (active || []).length > 0;
    $('btn-kill').disabled = !running;
    if (running && !state.activeScanId) {
      state.activeScanId = active[0].scanId;
      $('scan-ref').textContent = active[0].scanId;
      setScanState('running', 'ok');
      if (state.ws?.readyState === WebSocket.OPEN) {
        state.ws.send(JSON.stringify({ type: 'subscribe', scanId: state.activeScanId }));
      }
    }
    renderStages();
  }

  async function loadFindings() {
    const { findings, counts } = await api('/api/findings');
    state.findings = findings;
    state.counts = counts;
    renderCounts();
    renderFindings();
    renderReport();
  }

  async function loadScanHistory(scanId) {
    try {
      const detail = await api(`/api/scans/${scanId}`);
      $('view-activity').replaceChildren();
      $('view-raw').replaceChildren();
      state.progressLine = {};
      state.assets = [];
      resetStages();
      for (const event of (detail.events || []).slice(-300)) {
        const line = String(event.line || '');
        const system = line.startsWith('[nexus]');
        writeLine(line, event.stream === 'stderr' ? 'err' : '', event.stage, !system);
      }
      const seen = new Set((detail.events || []).map((event) => event.stage));
      for (const meta of STAGES) {
        if (detail.scan?.status === 'running' && detail.live?.stage === meta.name) {
          setStage(meta.name, { state: 'running', count: state.stages[meta.name].count });
        } else if (seen.has(meta.name)) {
          setStage(meta.name, { state: 'done', percent: 100 });
        }
      }
      $('scan-ref').textContent = `${scanId} · ${detail.scan?.status || 'unknown'}`;
      setScanState(detail.scan?.status || 'idle', 'neutral');
      setPage('console');
      toast(`Loaded ${scanId}`);
    } catch (err) {
      toast(`Could not load scan: ${err.message}`, true);
    }
  }

  /** Replay the latest scan so a page reload does not lose the evidence trail. */
  async function hydrateTerminal() {
    if (state.activeScanId || $('view-activity').childElementCount > 2) return;
    try {
      const { scans } = await api('/api/scans');
      if (!scans.length) return;
      const detail = await api(`/api/scans/${scans[0].id}`);
      if (state.activeScanId) return;
      for (const event of (detail.events || []).slice(-200)) {
        const line = String(event.line || '');
        const system = line.startsWith('[nexus]');
        writeLine(line, event.stream === 'stderr' ? 'err' : '', event.stage, !system);
      }
      if (detail.scan) {
        $('scan-ref').textContent = `${detail.scan.id} · ${detail.scan.status}`;
        setScanState(detail.scan.status, 'neutral');
      }
    } catch (_) {
      /* history is a convenience, never block the console on it */
    }
  }

  /* ---------------------------------------------------------------- actions */
  const PRESETS = {
    quick: { severity: 'critical,high', includeTags: 'cve,exposure,misconfig,default-login,takeover', maxEndpoints: 40, rateLimit: 150, katanaDepth: 2, timeoutMinutes: 20 },
    standard: { severity: 'critical,high', includeTags: '', maxEndpoints: 100, rateLimit: 150, katanaDepth: 2, timeoutMinutes: 45 },
    deep: { severity: 'critical,high,medium', includeTags: '', maxEndpoints: 150, rateLimit: 200, katanaDepth: 3, timeoutMinutes: 60 },
  };

  function applyPreset(name) {
    const preset = PRESETS[name];
    if (!preset) return;
    $('severity').value = preset.severity;
    $('include-tags').value = preset.includeTags;
    $('max-endpoints').value = String(preset.maxEndpoints);
    $('rate').value = String(preset.rateLimit);
    $('depth').value = String(preset.katanaDepth);
    $('timeout').value = String(preset.timeoutMinutes);
  }

  function collectOptions() {
    const lines = (id) => $(id).value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    const num = (id) => {
      const value = Number($(id).value);
      return Number.isFinite(value) && $(id).value !== '' ? value : undefined;
    };
    const skipStages = [...document.querySelectorAll('[data-skip]')]
      .filter((el) => el.checked)
      .map((el) => el.dataset.skip);

    return {
      seedUrls: lines('seed'),
      ports: $('ports').value.trim() || undefined,
      headers: lines('headers'),
      severity: $('severity').value.trim() || undefined,
      includeTags: $('include-tags').value.trim(),
      excludeTags: $('exclude-tags').value.trim(),
      rateLimit: num('rate'),
      katanaDepth: num('depth'),
      maxEndpoints: num('max-endpoints'),
      timeoutMinutes: num('timeout'),
      skipStages,
      browserSession: Boolean($('browser-session')?.checked),
      credentials: (() => {
        const username = $('login-user')?.value.trim() || '';
        const password = $('login-pass')?.value || '';
        if (!username || !password) return undefined;
        return { username, password, loginUrl: $('login-url')?.value.trim() || '' };
      })(),
    };
  }

  function mergeSeeds(options, seeds) {
    if (!Array.isArray(seeds) || !seeds.length) return options;
    return { ...options, seedUrls: [...new Set([...(options.seedUrls || []), ...seeds])] };
  }

  function mergePorts(options, port) {
    if (!port) return options;
    const ports = new Set(String(options.ports || '').split(',').map((value) => value.trim()).filter(Boolean));
    ports.add(String(port));
    return { ...options, ports: [...ports].join(',') };
  }

  async function startScanFor(target) {
    try {
      const result = await api('/api/scan/start', {
        method: 'POST',
        body: JSON.stringify({ targetId: target.id, options: collectOptions() }),
      });
      beginScan(result.scanId, result.target);
    } catch (err) {
      toast(`${err.body?.error || 'error'}: ${err.message}`, true);
    }
  }

  function beginScan(scanId, target) {
    /* A very fast scan can end before the HTTP response that started it lands.
       The terminal already shows the real outcome; don't overwrite it with a
       stale "running" badge. */
    if (state.ended.has(scanId)) {
      $('scan-ref').textContent = scanId;
      loadScans();
      return;
    }
    state.activeScanId = scanId;
    $('scan-ref').textContent = scanId;
    $('pipeline-scan').textContent = scanId;
    setScanState('running', 'ok');
    resetStages();
    $('btn-kill').disabled = false;
    if (state.ws?.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ type: 'subscribe', scanId }));
    }
    writeLine(`accepted ${scanId} for ${target}`, 'sys', 'nexus');
    loadScans();
  }

  async function startScan(event) {
    event.preventDefault();
    const input = $('target');
    const value = input.value.trim();
    const button = $('btn-scan');

    if (!value) {
      toast('Enter an authorised host, host:port or URL first.', true);
      input.focus();
      return;
    }

    button.disabled = true;
    button.textContent = 'Starting…';

    try {
      const body = { target: value, wildcardScope: $('wildcard').checked };
      const cidr = $('cidr').value.trim();
      if (cidr) body.blacklistCidrs = [cidr];

      let target;
      let seeds = [];
      let port = '';
      try {
        const created = await api('/api/targets', { method: 'POST', body: JSON.stringify(body) });
        target = created.target;
        seeds = created.seeds || [];
        port = created.port || '';
        toast(`${target.apex_domain}${port ? ':' + port : ''} added to scope.`);
      } catch (err) {
        if (err.status !== 409) throw err;
        target = err.body.target;
        seeds = err.body.seeds || [];
        port = err.body.port || '';
      }

      let options = mergeSeeds(collectOptions(), seeds);
      options = mergePorts(options, port);

      const result = await api('/api/scan/start', {
        method: 'POST',
        body: JSON.stringify({ targetId: target.id, options }),
      });
      beginScan(result.scanId, result.target);
      input.value = '';
      loadTargets();
    } catch (err) {
      toast(`${err.body?.error || 'error'}: ${err.message}`, true);
    } finally {
      button.disabled = false;
      button.textContent = 'Start scan';
    }
  }

  async function killAll() {
    try {
      const result = await api('/api/scan/kill', {
        method: 'POST',
        body: JSON.stringify({ all: true }),
      });
      toast(`Stopped ${result.stopped.length} scan${result.stopped.length === 1 ? '' : 's'}.`);
    } catch (err) {
      toast(err.body?.error === 'NO_ACTIVE_SCAN' ? 'Nothing is running.' : err.message, true);
    }
  }

  /* ---------------------------------------------------------------- wiring */
  $('scan-form').addEventListener('submit', startScan);
  $('btn-kill').addEventListener('click', killAll);

  $('btn-clear').addEventListener('click', () => {
    $('view-activity').replaceChildren();
    $('view-raw').replaceChildren();
    state.assets = [];
    $('asset-count').textContent = '0';
    $('view-assets').replaceChildren(
      h('div', { class: 'empty' },
        h('strong', { text: 'No assets yet' }),
        h('span', { text: 'Subdomains, live URLs and crawled endpoints land here.' })
      )
    );
  });

  document.querySelectorAll('.viewtab').forEach((tab) => {
    tab.addEventListener('click', () => setView(tab.dataset.view));
  });

  document.querySelectorAll('.sidenav a[data-view]').forEach((link) => {
    link.addEventListener('click', (event) => {
      event.preventDefault();
      setPage(link.dataset.view, { push: true });
    });
  });

  /* sidebar collapse, remembered across reloads */
  const COLLAPSE_KEY = 'nexus.sidebar.collapsed';
  function applyCollapse(collapsed) {
    document.body.classList.toggle('is-collapsed', collapsed);
    $('btn-collapse').setAttribute('aria-expanded', String(!collapsed));
    $('btn-collapse').setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
  }
  applyCollapse(localStorage.getItem(COLLAPSE_KEY) === '1');
  $('btn-collapse').addEventListener('click', () => {
    const collapsed = !document.body.classList.contains('is-collapsed');
    applyCollapse(collapsed);
    localStorage.setItem(COLLAPSE_KEY, collapsed ? '1' : '0');
  });

  /* scan history page */
  document.querySelectorAll('#scan-filter .seg').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.scanFilter = btn.dataset.filter;
      document.querySelectorAll('#scan-filter .seg').forEach((other) => {
        other.setAttribute('aria-selected', String(other === btn));
      });
      renderScans(state.scans);
    });
  });
  $('scan-search').addEventListener('input', debounce((event) => {
    state.scanQuery = event.target.value;
    renderScans(state.scans);
  }, 160));
  $('btn-scans-refresh').addEventListener('click', () => {
    loadScans().then(() => toast('Scan log refreshed.')).catch(() => toast('Refresh failed.', true));
  });

  /* payload forge */
  $('payload-search').addEventListener('input', debounce((event) => {
    forge.query = event.target.value;
    renderPayloads();
  }, 140));
  $('btn-synth').addEventListener('click', renderSynthetic);

  /* payload families: checkbox selection, applied with one button */
  $('btn-fam-apply').addEventListener('click', () => {
    saveEnabledFamilies();
    renderPayloads();
    buildSynthFamilies();
    toast(`${forge.enabled.size} payload famil${forge.enabled.size === 1 ? 'y' : 'ies'} applied`);
  });
  $('btn-fam-all').addEventListener('click', () => {
    const all = forge.enabled.size === forge.families.length;
    forge.enabled = new Set(all ? [] : forge.families.map((fam) => fam.id));
    renderFamilyList();
    renderPayloads();
    buildSynthFamilies();
  });

  /* report modal */
  const modal = $('report-modal');
  if (modal) {
    modal.addEventListener('click', (event) => {
      if (event.target.dataset.close || event.target.id === 'rm-close') closeReport();
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !modal.hidden) closeReport();
    });
  }

  /* agent loop */
  $('btn-agent-run').addEventListener('click', startAgentLoop);

  /* rule packs: checklist, one apply button at the bottom */
  bindPackDelegation();
  $('btn-apply-packs').addEventListener('click', () => applySelectedPacks());
  $('btn-packs-all').addEventListener('click', () => {
    const allSelected = packsState.selected.size === packsState.rows.length && packsState.rows.length > 0;
    packsState.selected = new Set(allSelected ? [] : packsState.rows.map((pack) => pack.id));
    const note = $('pack-apply-note');
    if (note) delete note.dataset.sticky;
    renderRulePacks();
    updatePackFooter();
  });

  /* profile */
  $('profile-form').addEventListener('submit', saveProfile);
  $('profile-form').addEventListener('input', () => { profileState.dirty = true; });
  $('btn-profile-reset').addEventListener('click', () => {
    if (profileState.loaded) {
      fillProfileForm(profileState.loaded.operator);
      toast('Reverted to the saved profile.');
    }
  });

  $('preset').addEventListener('change', (event) => applyPreset(event.target.value));

  $('btn-refresh').addEventListener('click', () => {
    loadFindings().then(() => toast('Findings refreshed.')).catch(() => toast('Refresh failed.', true));
  });
  $('btn-new').addEventListener('click', () => {
    setPage('console');
    $('target').focus();
    $('target').scrollIntoView({ block: 'center', behavior: 'smooth' });
  });

  $('follow').addEventListener('change', (event) => {
    state.follow = event.target.checked;
    const view = $(`view-${state.view}`);
    if (state.follow) view.scrollTop = view.scrollHeight;
  });

  for (const name of ['activity', 'assets', 'raw']) {
    $(`view-${name}`).addEventListener('scroll', (event) => {
      const el = event.currentTarget;
      const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
      if (!atBottom && state.follow) {
        state.follow = false;
        $('follow').checked = false;
      }
    });
  }

  /* drawer */
  $('drawer-close').addEventListener('click', closeFinding);
  $('drawer-backdrop').addEventListener('click', closeFinding);
  document.querySelectorAll('.drawer-tab').forEach((tab) => {
    tab.addEventListener('click', () => setDrawerTab(tab.dataset.dtab));
  });
  $('drawer-copy').addEventListener('click', async () => {
    const raw = state.drawer?.finding?.raw_proof || '';
    if (!raw) return;
    try {
      await navigator.clipboard.writeText(raw);
      toast('Raw JSON copied');
    } catch (_) {
      toast('Clipboard blocked', true);
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && state.drawerId) closeFinding();
  });

  /* ---------------------------------------------------------------- boot */
  setView('activity');
  applyPreset($('preset').value);
  const initial = location.hash.replace('#', '');
  setPage(PAGES[initial] ? initial : 'console');
  window.addEventListener('hashchange', () => {
    const page = location.hash.replace('#', '');
    if (PAGES[page]) setPage(page);
  });
  connect();
  loadHealth();
  loadTargets().catch(() => {});
  loadScans().then(hydrateTerminal).catch(() => {});
  loadFindings().catch(() => {});
  loadFamilies().catch(() => {});
  loadProfile().catch(() => {});
  ensurePayloads().catch(() => {});
  renderCounts();
  renderStages();
  setInterval(loadHealth, 15000);
})();