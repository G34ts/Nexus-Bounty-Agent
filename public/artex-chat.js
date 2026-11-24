'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX live workspace & split-pane terminal module
 * ---------------------------------------------------------------------------
 * Mirrors ARTEX's live Sessions terminal (Main Agent, Planner, System audit,
 * Workers + per-session token counters + collapsible thinking & tool traces)
 * alongside Overview, Findings, Coverage, Approvals, and Report tabs.
 *
 * Uses DOM builders + textContent only (no raw innerHTML with upstream output).
 */
(() => {
  const byId = (id) => document.getElementById(id);

  let activeSource = null;
  let streamingTaskId = '';
  let activeTab = 'sessions';
  let activeSession = 'plan';

  const renderedKeys = new Map();
  let currentSessions = [];
  let currentApprovals = [];
  let currentTask = null;
  let currentOutcome = null;
  let currentUsage = null;
  let currentFindings = [];
  let currentCoverage = null;
  let currentProfiles = [];
  let currentAgents = [];
  let currentReportMd = '';
  const liveActivitySessions = new Set();

  function nexusTokenHeader() {
    try {
      const token = localStorage.getItem('nexus_api_token') || '';
      return token ? { 'X-Nexus-Token': token } : {};
    } catch (_) {
      return {};
    }
  }

  function formatCompact(n) {
    const v = Number(n);
    if (!Number.isFinite(v) || v <= 0) return '0';
    if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(1)}M`;
    if (v >= 1_000) return `${Math.round(v / 1_000)}k`;
    return String(Math.round(v));
  }

  function formatInt(n) {
    const v = Number(n);
    if (!Number.isFinite(v) || v < 0) return '0';
    return Math.round(v).toLocaleString();
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.round(Number(sec) || 0));
    if (!s) return '';
    const m = Math.floor(s / 60);
    const r = s % 60;
    if (m >= 60) {
      const h = Math.floor(m / 60);
      return `${h}h${m % 60}m`;
    }
    return m ? `${m}m${r}s` : `${r}s`;
  }

  function setBadge(el, text, tone) {
    if (!el) return;
    el.textContent = text;
    el.className = `badge ${tone || 'neutral'}`;
  }

  function setStatus(text, isWarn = false) {
    const el = byId('artex-chat-status');
    if (!el) return;
    el.textContent = text;
    el.style.color = isWarn ? 'var(--warn, #f5b942)' : '';
  }

  function setStreamIndicator(mode) {
    const dot = byId('artex-live-dot');
    const railDot = byId('artex-rail-dot');
    const txt = byId('artex-stat-mode-text');
    const railTxt = byId('artex-rail-live-text');
    const btn = byId('btn-artex-chat-stream');

    const dotClass = mode === 'sse'
      ? 'artex-live-dot artex-live-dot--live'
      : mode === 'poll'
        ? 'artex-live-dot artex-live-dot--poll'
        : 'artex-live-dot';
    if (dot) dot.className = dotClass;
    if (railDot) railDot.className = dotClass;

    const label = mode === 'sse'
      ? 'SSE live'
      : mode === 'poll'
        ? 'live poll'
        : mode === 'connecting'
          ? 'connecting…'
          : 'standby';
    if (txt) txt.textContent = label;
    if (railTxt) railTxt.textContent = mode === 'sse' ? 'Live' : mode === 'poll' ? 'Poll' : 'Standby';

    if (btn) {
      const active = Boolean(activeSource);
      btn.textContent = active ? 'Stop stream' : 'Live stream';
      btn.className = active ? 'btn ghost sm' : 'btn primary sm';
    }
  }

  function activeTaskId() {
    const chatInput = byId('artex-chat-task');
    const recInput = byId('artex-task-id');
    const direct = chatInput ? String(chatInput.value || '').trim() : '';
    if (direct) return direct;
    const fallback = recInput ? String(recInput.value || '').trim() : '';
    if (fallback && chatInput) chatInput.value = fallback;
    return fallback;
  }

  function activeScanId() {
    const sel = byId('artex-scan-select');
    return sel ? String(sel.value || '').trim() : '';
  }

  function modelForSession(sessionId) {
    if (!currentProfiles.length) return 'multi-model';
    const profById = new Map(currentProfiles.map((p) => [String(p.id), p.model || p.name]));
    const agentRole = sessionId === 'plan' ? 'planner'
      : sessionId.startsWith('main:') ? 'mainagent'
        : sessionId.startsWith('intent:') ? 'worker'
          : null;
    if (agentRole) {
      const agent = currentAgents.find((a) => a.key === agentRole);
      if (agent && agent.llmProfileId && profById.has(String(agent.llmProfileId))) {
        return profById.get(String(agent.llmProfileId));
      }
    }
    return currentProfiles[0].model || 'multi-model';
  }

  function renderTelemetry(task, usage, outcome) {
    if (task !== undefined) currentTask = task;
    if (usage !== undefined) currentUsage = usage;
    if (outcome !== undefined) currentOutcome = outcome;

    const taskEl = byId('artex-stat-task');
    const inEl = byId('artex-stat-in');
    const cacheEl = byId('artex-stat-cache');
    const outEl = byId('artex-stat-out');
    const turnsEl = byId('artex-stat-turns');
    const railTotal = byId('artex-rail-total-line');

    const tState = (currentOutcome && currentOutcome.status) || (currentTask && (currentTask.status || currentTask.state));
    const dur = currentOutcome && currentOutcome.wall_seconds ? formatDuration(currentOutcome.wall_seconds) : '';
    if (taskEl) {
      const parts = [tState, dur].filter(Boolean);
      taskEl.textContent = parts.length ? parts.join(' · ') : '—';
      taskEl.title = taskEl.textContent;
    }

    const u = currentUsage;
    if (inEl) inEl.textContent = u ? formatInt(u.inputTokens) : '0';
    if (outEl) outEl.textContent = u ? formatInt(u.outputTokens) : '0';
    if (cacheEl) {
      if (!u || !u.cacheReadTokens) {
        cacheEl.textContent = '0';
      } else {
        const pct = u.inputTokens > 0 ? Math.round((u.cacheReadTokens / u.inputTokens) * 100) : 0;
        cacheEl.textContent = `${formatCompact(u.cacheReadTokens)} (${pct}%)`;
        cacheEl.title = `${formatInt(u.cacheReadTokens)} cached input tokens`;
      }
    }
    if (railTotal) {
      railTotal.textContent = u
        ? `In ${formatCompact(u.inputTokens)} · Cache ${formatCompact(u.cacheReadTokens)} · Out ${formatCompact(u.outputTokens)}`
        : 'In 0 · Cache 0 · Out 0';
    }
    if (turnsEl) {
      const fCount = currentOutcome && currentOutcome.findings ? currentOutcome.findings.total : currentFindings.length;
      const calls = currentOutcome && currentOutcome.tool_calls ? currentOutcome.tool_calls : (u ? u.turns : 0);
      turnsEl.textContent = `${formatInt(fCount)} found · ${formatInt(calls)} calls`;
      turnsEl.title = turnsEl.textContent;
    }

    const findBadge = byId('artex-tab-findings-n');
    if (findBadge) {
      const n = currentFindings.length || (currentOutcome && currentOutcome.findings ? currentOutcome.findings.total : 0);
      findBadge.textContent = String(n);
    }
    const appBadge = byId('artex-tab-approvals-n');
    if (appBadge) appBadge.textContent = String(currentApprovals.length);
  }

  function renderSessionHeader() {
    const titleEl = byId('artex-active-session-title');
    const modelEl = byId('artex-active-session-model');
    const tokHost = byId('artex-active-session-tokens');

    const sess = currentSessions.find((s) => s.id === activeSession);
    if (titleEl) {
      titleEl.textContent = sess ? sess.label : (activeSession === 'plan' ? 'Planner · situational analysis' : activeSession);
      titleEl.title = titleEl.textContent;
    }
    if (modelEl) {
      modelEl.textContent = modelForSession(activeSession);
    }
    if (tokHost) {
      tokHost.textContent = '';
      const t = (sess && sess.tokens) || null;
      const pairs = [
        ['input', formatCompact(t ? t.inputTokens : 0)],
        ['cache', formatCompact(t ? t.cacheReadTokens : 0)],
        ['output', formatCompact(t ? t.outputTokens : 0)],
      ];
      for (const [k, v] of pairs) {
        const sp = document.createElement('span');
        sp.textContent = `${k} `;
        const b = document.createElement('b');
        b.textContent = v;
        sp.appendChild(b);
        tokHost.appendChild(sp);
      }
    }
  }

  function renderSessionsRail(sessions = []) {
    currentSessions = Array.isArray(sessions) ? sessions : [];
    const list = byId('artex-sessions-list');
    if (!list) return;
    list.textContent = '';

    if (!currentSessions.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-rail-empty';
      empty.textContent = 'No sessions reported yet for this task.';
      list.appendChild(empty);
      renderSessionHeader();
      return;
    }

    const groups = [
      { key: 'main', title: 'Main Agent' },
      { key: 'planner', title: 'Planner' },
      { key: 'system', title: 'System audit' },
      { key: 'worker', title: 'Workers' },
    ];

    for (const grp of groups) {
      const rows = currentSessions.filter((s) => s.group === grp.key);
      if (!rows.length) continue;

      const hdr = document.createElement('div');
      hdr.className = 'artex-rail-group';
      hdr.textContent = grp.key === 'worker' ? `${grp.title} (${rows.length})` : grp.title;
      list.appendChild(hdr);

      for (const s of rows) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `artex-sess-item${s.id === activeSession ? ' is-active' : ''}`;
        btn.dataset.sessionId = s.id;
        btn.title = s.label;

        const dot = document.createElement('span');
        const st = String(s.state || '').toLowerCase();
        const isLive = liveActivitySessions.has(s.id) || st === 'running' || st === 'in_progress';
        if (isLive) {
          dot.className = 'artex-sess-dot artex-sess-dot--live';
          dot.textContent = '●';
        } else if (st === 'done' || st === 'completed' || st === 'closed') {
          dot.className = 'artex-sess-dot artex-sess-dot--done';
          dot.textContent = '✓';
        } else if (st === 'blocked' || st === 'failed' || st === 'error') {
          dot.className = 'artex-sess-dot artex-sess-dot--err';
          dot.textContent = '✕';
        } else {
          dot.className = 'artex-sess-dot artex-sess-dot--idle';
          dot.textContent = grp.key === 'worker' ? '○' : '◆';
        }

        const lbl = document.createElement('span');
        lbl.className = 'artex-sess-label';
        lbl.textContent = s.label;

        btn.appendChild(dot);
        btn.appendChild(lbl);

        if (isLive) {
          const lp = document.createElement('span');
          lp.className = 'artex-sess-livepill';
          lp.textContent = 'Live';
          btn.appendChild(lp);
        } else if (s.tokens && s.tokens.inputTokens > 0) {
          const meta = document.createElement('span');
          meta.className = 'artex-sess-meta';
          meta.textContent = formatCompact(s.tokens.inputTokens);
          btn.appendChild(meta);
        }

        btn.addEventListener('click', () => selectSession(s.id));
        list.appendChild(btn);
      }
    }

    renderSessionHeader();
  }

  async function selectSession(sessionId) {
    if (!sessionId) return;
    activeSession = sessionId;
    renderSessionsRail(currentSessions);
    const taskId = activeTaskId();
    if (!taskId) return;

    setStatus(`Loading session ${sessionId}…`);
    try {
      const res = await fetch(
        `/api/artex/tasks/${encodeURIComponent(taskId)}/sessions/${encodeURIComponent(sessionId)}/activity?limit=250`,
        { headers: nexusTokenHeader() },
      );
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Could not load session ${sessionId}: ${body.detail || body.error || `HTTP ${res.status}`}`, true);
        return;
      }
      renderEntries([], body.activity || []);
      setStatus(`Viewing ${sessionId} (${(body.activity || []).length} trace event(s)).`);
    } catch (err) {
      setStatus(`Session load failed: ${err.message}`, true);
    }
  }

  function isNearBottom(el) {
    if (!el) return true;
    return (el.scrollHeight - el.scrollTop - el.clientHeight) < 56;
  }

  function buildTraceElement(msg, entryKey) {
    const kind = String(msg.kind || '').toLowerCase();

    /* Round separator */
    if (kind === 'round') {
      const sep = document.createElement('div');
      sep.className = 'artex-round-sep';
      sep.textContent = msg.content || 'Planning round';
      if (entryKey) sep.dataset.entryKey = entryKey;
      return { row: sep, body: sep };
    }

    /* Compact ARTEX-style tool_use row with green icon & check */
    if (kind === 'tool_use' || kind === 'tool_call') {
      const wrap = document.createElement('div');
      wrap.className = 'artex-tool-row';
      if (entryKey) wrap.dataset.entryKey = entryKey;

      const icon = document.createElement('span');
      icon.className = 'artex-tool-icon';
      icon.textContent = '⚙';

      const name = document.createElement('span');
      name.className = 'artex-tool-name';
      name.textContent = msg.tool || 'tool';

      const args = document.createElement('span');
      args.className = 'artex-tool-args';
      const cleanedArgs = msg.tool && msg.content && msg.content.startsWith(msg.tool)
        ? msg.content.slice(msg.tool.length).trim()
        : (msg.content || '');
      args.textContent = cleanedArgs || '{}';
      args.title = cleanedArgs;

      const mark = document.createElement('span');
      mark.className = msg.isError ? 'artex-tool-err' : 'artex-tool-ok';
      mark.textContent = msg.isError ? '✕' : '✓';

      wrap.appendChild(icon);
      wrap.appendChild(name);
      wrap.appendChild(args);
      wrap.appendChild(mark);
      return { row: wrap, body: args };
    }

    /* Collapsible thinking or tool_result row */
    if (kind === 'thinking' || kind === 'tool_result') {
      const det = document.createElement('details');
      det.className = 'artex-trace-details';
      if (entryKey) det.dataset.entryKey = entryKey;

      const sum = document.createElement('summary');
      const lead = document.createElement('span');
      const preview = String(msg.content || '').replace(/\s+/g, ' ').slice(0, 110);
      lead.textContent = kind === 'thinking'
        ? (preview || 'Reasoning step')
        : `${msg.tool || 'tool_result'} · ${preview || 'output'}`;
      const tag = document.createElement('span');
      tag.className = 'artex-trace-tag';
      tag.textContent = kind === 'thinking' ? 'includes thinking' : (msg.isError ? 'error output' : 'tool output');
      sum.appendChild(lead);
      sum.appendChild(tag);

      const pre = document.createElement('pre');
      pre.className = 'artex-trace-pre';
      pre.textContent = msg.content || '';

      det.appendChild(sum);
      det.appendChild(pre);
      return { row: det, body: pre };
    }

    /* Standard card for text, operator user prompt, result, error, or generic message */
    const row = document.createElement('div');
    const roleClass = msg.isError || kind === 'error' ? 'error' : (msg.role || 'agent');
    row.className = `artex-chat-msg artex-chat-msg--${roleClass}`;
    if (entryKey) row.dataset.entryKey = entryKey;

    const head = document.createElement('div');
    head.className = 'artex-chat-msg-head';
    const roleEl = document.createElement('b');
    const tag = msg.tool
      ? `${msg.role || 'tool'} · ${msg.tool}`
      : (msg.worker ? `${msg.worker}${kind && kind !== 'text' ? ` · ${kind}` : ''}` : (msg.role || 'agent'));
    roleEl.textContent = tag;
    head.appendChild(roleEl);

    if (msg.at) {
      const ts = document.createElement('span');
      ts.textContent = String(msg.at).replace('T', ' ').slice(0, 19);
      head.appendChild(ts);
    }

    const body = document.createElement('pre');
    body.className = 'artex-chat-msg-body';
    body.textContent = msg.content || '';

    row.appendChild(head);
    row.appendChild(body);
    return { row, body };
  }

  function upsertEntry(entryKey, msg, { forceScroll = false } = {}) {
    if (!msg) return;
    if (msg.kind === 'usage') return;
    const log = byId('artex-chat-log');
    if (!log) return;
    const sticky = forceScroll || isNearBottom(log);
    const empty = log.querySelector('.artex-chat-empty');
    if (empty) empty.remove();

    if (entryKey && renderedKeys.has(entryKey)) {
      const existing = renderedKeys.get(entryKey);
      if (msg.content && existing.body.textContent !== msg.content) {
        existing.body.textContent = msg.content;
      }
      if (sticky) log.scrollTop = log.scrollHeight;
      return;
    }

    const built = buildTraceElement(msg, entryKey);
    if (entryKey) renderedKeys.set(entryKey, built);
    log.appendChild(built.row);
    if (sticky) log.scrollTop = log.scrollHeight;
  }

  function appendDelta(deltaObj) {
    const log = byId('artex-chat-log');
    if (!log || !deltaObj || !deltaObj.delta) return;
    const sticky = isNearBottom(log);
    const empty = log.querySelector('.artex-chat-empty');
    if (empty) empty.remove();

    const key = `msg:${deltaObj.id || 'live'}`;
    if (renderedKeys.has(key)) {
      const existing = renderedKeys.get(key);
      existing.body.textContent += deltaObj.delta;
    } else {
      const built = buildTraceElement({
        role: deltaObj.role || 'agent',
        tool: deltaObj.tool || null,
        content: deltaObj.delta,
        at: deltaObj.at || new Date().toISOString(),
      }, key);
      renderedKeys.set(key, built);
      log.appendChild(built.row);
    }
    if (sticky) log.scrollTop = log.scrollHeight;
  }

  function renderEntries(messages = [], activity = []) {
    const log = byId('artex-chat-log');
    if (!log) return;
    log.textContent = '';
    renderedKeys.clear();

    const combined = [
      ...(Array.isArray(messages) ? messages.map((m, i) => ({ key: `msg:${m.id || i}`, item: m })) : []),
      ...(Array.isArray(activity)
        ? activity.filter((a) => a && a.kind !== 'usage').map((a, i) => ({ key: `act:${a.id || i}`, item: a }))
        : []),
    ];

    if (!combined.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No trace events in this session yet. Pick another session on the left, send a prompt below, or wait for live stream events.';
      log.appendChild(empty);
      return;
    }

    for (const entry of combined) {
      upsertEntry(entry.key, entry.item, { forceScroll: true });
    }
  }

  function appendLocalMessage(msg) {
    upsertEntry(null, msg, { forceScroll: true });
  }

  /* ---------------------------------------------- Results tabs renderers */

  function renderOverview() {
    const host = byId('artex-overview-body');
    if (!host) return;
    host.textContent = '';

    if (!currentTask && !currentOutcome) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'Load or stream a task to inspect outcome metrics, active LLM role routing, and task goals.';
      host.appendChild(empty);
      return;
    }

    const kpis = document.createElement('div');
    kpis.className = 'artex-ws-kpis';
    const o = currentOutcome || {};
    const f = o.findings || {};
    const u = currentUsage || {};
    const cachePct = u.inputTokens > 0 ? `${Math.round(((u.cacheReadTokens || 0) / u.inputTokens) * 100)}%` : '0%';
    const cards = [
      ['Status', (o.status || (currentTask && currentTask.status) || '—')],
      ['Findings', `${f.total ?? currentFindings.length} (${f.confirmed ?? 0} confirmed)`],
      ['Tool calls', formatInt(o.tool_calls || 0)],
      ['Wall time', formatDuration(o.wall_seconds) || '—'],
      ['Input (Cache hit)', `${formatCompact(u.inputTokens)} (${cachePct})`],
      ['Output tokens', formatCompact(u.outputTokens)],
    ];
    for (const [label, val] of cards) {
      const m = document.createElement('div');
      m.className = 'artex-metric';
      const l = document.createElement('span');
      l.className = 'artex-metric-label';
      l.textContent = label;
      const v = document.createElement('strong');
      v.className = 'artex-metric-val';
      v.textContent = String(val);
      m.appendChild(l);
      m.appendChild(v);
      kpis.appendChild(m);
    }
    host.appendChild(kpis);

    if (currentAgents.length) {
      const box = document.createElement('div');
      box.className = 'artex-ws-box';
      const h3 = document.createElement('h3');
      h3.textContent = 'Active multi-model role routing';
      box.appendChild(h3);

      const profById = new Map(currentProfiles.map((p) => [String(p.id), p.model || p.name]));
      const grid = document.createElement('div');
      grid.className = 'artex-role-grid';
      for (const a of currentAgents) {
        const chip = document.createElement('div');
        chip.className = 'artex-role-chip';
        const nm = document.createElement('span');
        nm.textContent = a.key;
        const mdl = document.createElement('code');
        mdl.textContent = (a.llmProfileId && profById.get(String(a.llmProfileId))) || 'default';
        chip.appendChild(nm);
        chip.appendChild(mdl);
        grid.appendChild(chip);
      }
      box.appendChild(grid);
      host.appendChild(box);
    }

    if (currentTask && (currentTask.description || currentTask.goal)) {
      const box = document.createElement('div');
      box.className = 'artex-ws-box';
      const h3 = document.createElement('h3');
      h3.textContent = currentTask.name || 'Task brief';
      box.appendChild(h3);
      const pre = document.createElement('pre');
      pre.className = 'artex-chat-msg-body';
      pre.textContent = [currentTask.description, currentTask.goal].filter(Boolean).join('\n\n');
      box.appendChild(pre);
      host.appendChild(box);
    }
  }

  function renderFindings(findings = []) {
    currentFindings = Array.isArray(findings) ? findings : [];
    const host = byId('artex-findings-body');
    if (!host) return;
    host.textContent = '';

    const badge = byId('artex-tab-findings-n');
    if (badge) badge.textContent = String(currentFindings.length);

    if (!currentFindings.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No findings recorded by ARTEX for this task yet.';
      host.appendChild(empty);
      return;
    }

    for (const f of currentFindings) {
      const card = document.createElement('div');
      card.className = 'artex-finding-card';

      const top = document.createElement('div');
      top.className = 'artex-finding-top';
      const sev = document.createElement('span');
      sev.className = `badge ${f.severity === 'critical' || f.severity === 'high' ? 'warn' : 'neutral'}`;
      sev.textContent = (f.severity || 'info').toUpperCase();
      top.appendChild(sev);

      if (f.vulnclass) {
        const vc = document.createElement('code');
        vc.textContent = f.vulnclass;
        top.appendChild(vc);
      }
      const st = document.createElement('span');
      st.className = 'artex-session-pill';
      st.textContent = f.verificationStatus || f.status || 'open';
      top.appendChild(st);
      if (f.poeLevel) {
        const poe = document.createElement('span');
        poe.className = 'artex-session-pill';
        poe.textContent = `POE ${f.poeLevel}`;
        top.appendChild(poe);
      }

      const title = document.createElement('div');
      title.className = 'artex-finding-title';
      title.textContent = f.name || 'Untitled finding';

      card.appendChild(top);
      card.appendChild(title);
      if (f.endpoint) {
        const ep = document.createElement('code');
        ep.className = 'artex-chat-msg-body';
        ep.textContent = f.endpoint;
        card.appendChild(ep);
      }
      if (f.summary) {
        const sum = document.createElement('p');
        sum.className = 'artex-finding-summary';
        sum.textContent = f.summary;
        card.appendChild(sum);
      }
      host.appendChild(card);
    }
  }

  function renderCoverage(cov) {
    currentCoverage = cov || null;
    const host = byId('artex-coverage-body');
    if (!host) return;
    host.textContent = '';

    if (!currentCoverage) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No ARTEX asset coverage reported for this task.';
      host.appendChild(empty);
      return;
    }

    const pct = Math.round((Number(currentCoverage.pct) || 0) * 100);
    const box = document.createElement('div');
    box.className = 'artex-ws-box';
    const h3 = document.createElement('h3');
    h3.textContent = `Asset coverage · ${currentCoverage.tested ?? 0} / ${currentCoverage.denominator ?? 0} (${pct}%)`;
    box.appendChild(h3);

    const barWrap = document.createElement('div');
    barWrap.className = 'artex-cov-bar-wrap';
    const barFill = document.createElement('div');
    barFill.className = 'artex-cov-bar-fill';
    barFill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
    barWrap.appendChild(barFill);
    box.appendChild(barWrap);

    if (Array.isArray(currentCoverage.by_type) && currentCoverage.by_type.length) {
      const row = document.createElement('div');
      row.className = 'artex-role-grid';
      for (const bt of currentCoverage.by_type) {
        const chip = document.createElement('div');
        chip.className = 'artex-role-chip';
        const nm = document.createElement('span');
        nm.textContent = bt.type || 'asset';
        const cnt = document.createElement('code');
        cnt.textContent = `${bt.tested ?? 0}/${bt.total ?? 0}`;
        chip.appendChild(nm);
        chip.appendChild(cnt);
        row.appendChild(chip);
      }
      box.appendChild(row);
    }
    host.appendChild(box);

    const entries = Array.isArray(currentCoverage.entries) ? currentCoverage.entries : [];
    for (const e of entries.slice(0, 40)) {
      const card = document.createElement('div');
      card.className = 'artex-finding-card';
      const top = document.createElement('div');
      top.className = 'artex-finding-top';
      if (e.risk_area) {
        const ra = document.createElement('code');
        ra.textContent = e.risk_area;
        top.appendChild(ra);
      }
      if (e.outcome) {
        const oc = document.createElement('span');
        oc.className = 'artex-session-pill';
        oc.textContent = e.outcome;
        top.appendChild(oc);
      }
      const title = document.createElement('div');
      title.className = 'artex-finding-title';
      title.textContent = e.surface || 'Tested surface';
      card.appendChild(top);
      card.appendChild(title);
      if (e.evidence) {
        const ev = document.createElement('p');
        ev.className = 'artex-finding-summary';
        ev.textContent = e.evidence;
        card.appendChild(ev);
      }
      host.appendChild(card);
    }
  }

  function renderApprovals(approvals = []) {
    currentApprovals = Array.isArray(approvals) ? approvals : [];
    const host = byId('artex-chat-approvals');
    const empty = byId('artex-approvals-empty');
    const tabBadge = byId('artex-tab-approvals-n');
    if (tabBadge) tabBadge.textContent = String(currentApprovals.length);
    if (empty) empty.hidden = currentApprovals.length > 0;
    if (!host) return;
    host.textContent = '';

    for (const item of currentApprovals) {
      const row = document.createElement('div');
      row.className = 'artex-approval-row';

      const meta = document.createElement('div');
      meta.className = 'artex-approval-meta';
      const title = document.createElement('b');
      title.textContent = `Pending approval #${item.id} · `;
      const tool = document.createElement('code');
      tool.textContent = item.tool || 'action';
      const summary = document.createElement('span');
      summary.textContent = item.summary || 'Operator decision required in ARTEX.';
      meta.appendChild(title);
      meta.appendChild(tool);
      meta.appendChild(summary);

      const actions = document.createElement('div');
      actions.className = 'artex-actions';
      actions.style.marginTop = '0';

      const approveBtn = document.createElement('button');
      approveBtn.type = 'button';
      approveBtn.className = 'artex-pill-btn';
      approveBtn.textContent = 'Approve';
      approveBtn.addEventListener('click', () => decideApproval(item.id, 'approve', approveBtn, denyBtn));

      const denyBtn = document.createElement('button');
      denyBtn.type = 'button';
      denyBtn.className = 'artex-pill-btn';
      denyBtn.textContent = 'Deny';
      denyBtn.addEventListener('click', () => decideApproval(item.id, 'deny', approveBtn, denyBtn));

      actions.appendChild(approveBtn);
      actions.appendChild(denyBtn);
      row.appendChild(meta);
      row.appendChild(actions);
      host.appendChild(row);
    }
  }

  async function loadReport() {
    const taskId = activeTaskId();
    const pre = byId('artex-report-body');
    const st = byId('artex-report-status');
    if (!taskId) {
      if (st) st.textContent = 'Enter a task id first.';
      return;
    }
    if (st) st.textContent = `Fetching report for task #${taskId}…`;
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/report`, { headers: nexusTokenHeader() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        if (st) st.textContent = `Report error (HTTP ${res.status}): ${body.detail || body.error || 'unavailable'}`;
        return;
      }
      currentReportMd = body.markdown || '';
      if (pre) pre.textContent = currentReportMd || 'Report is empty for this task.';
      if (st) st.textContent = `Loaded report for task #${taskId} (${currentReportMd.length.toLocaleString()} chars).`;
    } catch (err) {
      if (st) st.textContent = `Report fetch failed: ${err.message}`;
    }
  }

  function switchTab(tabName) {
    activeTab = tabName;
    const tabs = document.querySelectorAll('#artex-ws-tabs [data-artex-tab]');
    for (const t of tabs) {
      const on = t.dataset.artexTab === tabName;
      t.classList.toggle('is-active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
    }
    const panels = document.querySelectorAll('#artex-chat-card [data-artex-panel]');
    for (const p of panels) {
      p.hidden = p.dataset.artexPanel !== tabName;
    }
    if (tabName === 'report' && !currentReportMd && activeTaskId()) {
      loadReport();
    }
  }

  /* ------------------------------------------ Workspace load & SSE stream */

  async function refreshWorkspaceResults(taskId) {
    if (!taskId) return;
    try {
      const res = await fetch(
        `/api/artex/tasks/${encodeURIComponent(taskId)}/workspace?session=${encodeURIComponent(activeSession)}`,
        { headers: nexusTokenHeader() },
      );
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) return;
      currentProfiles = body.profiles || [];
      currentAgents = body.agents || [];
      renderFindings(body.findings || []);
      renderCoverage(body.coverage || null);
      renderApprovals(body.approvals || []);
      renderTelemetry(body.task || undefined, body.usage || undefined, body.outcome || undefined);
      if (Array.isArray(body.sessions) && body.sessions.length) {
        renderSessionsRail(body.sessions);
      }
      renderOverview();
    } catch (_) {
      /* secondary results refresh is best-effort */
    }
  }

  function stopStream({ quiet = false } = {}) {
    if (activeSource) {
      try { activeSource.close(); } catch (_) {}
      activeSource = null;
    }
    streamingTaskId = '';
    liveActivitySessions.clear();
    setStreamIndicator('standby');
    renderSessionsRail(currentSessions);
    if (!quiet) {
      setBadge(byId('artex-chat-badge'), 'paused', 'neutral');
      setStatus('Live stream stopped.');
    }
  }

  function startStream() {
    const taskId = activeTaskId();
    const badge = byId('artex-chat-badge');
    const routeEl = byId('artex-chat-route');
    const openLink = byId('artex-chat-open');

    if (!taskId) {
      setStatus('Enter a task id first (e.g. 2, or create one via Send to ARTEX below).', true);
      return;
    }
    if (typeof EventSource !== 'function') {
      setStatus('EventSource unavailable in this browser; loading snapshot instead.', true);
      loadChat();
      return;
    }

    stopStream({ quiet: true });
    streamingTaskId = taskId;
    currentReportMd = '';
    setBadge(badge, 'connecting', 'neutral');
    setStatus(`Opening live SSE stream for ARTEX task #${taskId}…`);

    const url = `/api/artex/tasks/${encodeURIComponent(taskId)}/stream?session=${encodeURIComponent(activeSession)}`;
    const es = new EventSource(url);
    activeSource = es;
    setStreamIndicator('connecting');

    /* Also hydrate Findings, Coverage, Profiles & Agents for the results tabs */
    refreshWorkspaceResults(taskId);

    const safeParse = (raw) => {
      try { return JSON.parse(raw); } catch (_) { return null; }
    };

    es.addEventListener('snapshot', (ev) => {
      const body = safeParse(ev.data);
      if (!body) return;
      if (openLink && body.openUrl) openLink.href = body.openUrl;
      renderTelemetry(body.task || null, body.usage || null, body.outcome || null);
      renderApprovals(body.approvals || []);
      renderSessionsRail(body.sessions || []);
      renderEntries(body.messages || [], body.activity || []);
      renderOverview();
      setStreamIndicator(body.mode === 'sse' ? 'sse' : 'poll');

      if (routeEl) {
        const taskState = (body.outcome && body.outcome.status) || (body.task && body.task.status) || `#${taskId}`;
        const via = body.mode === 'sse'
          ? `SSE ${body.sseRoute || ''}`.trim()
          : `live poll`;
        routeEl.textContent = `task ${taskState} · ${via}`;
      }

      const count = (body.activity || []).filter((a) => a.kind !== 'usage').length + (body.messages || []).length;
      setBadge(badge, body.mode === 'sse' ? 'live SSE' : 'live poll', 'ok');
      setStatus(`Streaming ARTEX task #${taskId} (${count} trace event(s) in ${activeSession}).`);
    });

    es.addEventListener('message', (ev) => {
      const msg = safeParse(ev.data);
      if (!msg) return;
      upsertEntry(`msg:${msg.id || Date.now()}`, msg);
    });

    es.addEventListener('delta', (ev) => {
      const delta = safeParse(ev.data);
      if (delta) appendDelta(delta);
    });

    es.addEventListener('activity', (ev) => {
      const act = safeParse(ev.data);
      if (!act) return;
      if (act.session) {
        liveActivitySessions.add(act.session);
        if (!currentSessions.some((s) => s.id === act.session)) {
          renderSessionsRail([
            ...currentSessions,
            { id: act.session, group: act.session.startsWith('intent:') ? 'worker' : 'system', label: act.session, state: 'running', tokens: null },
          ]);
        } else {
          renderSessionsRail(currentSessions);
        }
      }
      if (!act.session || act.session === activeSession) {
        upsertEntry(`act:${act.id || Date.now()}`, act);
      }
    });

    es.addEventListener('usage', (ev) => {
      const usage = safeParse(ev.data);
      if (usage) {
        renderTelemetry(undefined, usage, undefined);
        renderOverview();
      }
    });

    es.addEventListener('usage_delta', (ev) => {
      const d = safeParse(ev.data);
      if (!d) return;
      const prev = currentUsage || { inputTokens: 0, outputTokens: 0, totalTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, turns: 0 };
      const next = {
        ...prev,
        inputTokens: prev.inputTokens + (d.inputTokens || 0),
        outputTokens: prev.outputTokens + (d.outputTokens || 0),
        totalTokens: prev.totalTokens + (d.totalTokens || 0),
        cacheReadTokens: prev.cacheReadTokens + (d.cacheReadTokens || 0),
      };
      renderTelemetry(undefined, next, undefined);
    });

    es.addEventListener('sessions', (ev) => {
      const payload = safeParse(ev.data);
      if (!payload) return;
      if (payload.total || payload.outcome) {
        renderTelemetry(undefined, payload.total || undefined, payload.outcome || undefined);
      }
      if (Array.isArray(payload.sessions)) renderSessionsRail(payload.sessions);
      renderOverview();
    });

    es.addEventListener('task', (ev) => {
      const task = safeParse(ev.data);
      if (task) {
        renderTelemetry(task, undefined, undefined);
        renderOverview();
      }
    });

    es.addEventListener('approvals', (ev) => {
      const payload = safeParse(ev.data);
      if (payload && Array.isArray(payload.approvals)) renderApprovals(payload.approvals);
    });

    es.addEventListener('approval', (ev) => {
      const item = safeParse(ev.data);
      if (!item || !item.id) return;
      const filtered = currentApprovals.filter((a) => String(a.id) !== String(item.id));
      if (item.status === 'pending' || item.status === 'waiting') filtered.push(item);
      renderApprovals(filtered);
    });

    es.addEventListener('status', (ev) => {
      const st = safeParse(ev.data);
      if (!st) return;
      if (st.mode === 'sse' || st.mode === 'poll') {
        setStreamIndicator(st.mode);
        setBadge(badge, st.mode === 'sse' ? 'live SSE' : 'live poll', 'ok');
      }
      if (st.detail) setStatus(st.detail, Boolean(st.warn));
    });

    es.addEventListener('error', (ev) => {
      const payload = ev && ev.data ? safeParse(ev.data) : null;
      if (payload && (payload.error || payload.detail)) {
        setBadge(badge, payload.status ? `HTTP ${payload.status}` : 'error', 'warn');
        setStatus(`${payload.error || 'STREAM_ERROR'}: ${payload.detail || 'ARTEX stream rejected'}`, true);
        if (openLink && payload.openUrl) openLink.href = payload.openUrl;
        stopStream({ quiet: true });
        return;
      }
      if (es.readyState === EventSource.CLOSED) {
        setBadge(badge, 'closed', 'warn');
        setStatus('Live stream disconnected.', true);
        stopStream({ quiet: true });
      } else {
        setBadge(badge, 'reconnecting', 'warn');
        setStatus(`Reconnecting live stream for task #${taskId}…`, true);
      }
    });
  }

  function toggleStream() {
    if (activeSource) stopStream();
    else startStream();
  }

  async function decideApproval(approvalId, decision, approveBtn, denyBtn) {
    if (approveBtn) approveBtn.disabled = true;
    if (denyBtn) denyBtn.disabled = true;
    setStatus(`Sending ${decision} for approval #${approvalId}…`);
    try {
      const res = await fetch(`/api/artex/approvals/${encodeURIComponent(approvalId)}/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ decision }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Approval ${decision} failed (HTTP ${res.status}): ${body.detail || body.error || 'upstream error'}`, true);
        if (approveBtn) approveBtn.disabled = false;
        if (denyBtn) denyBtn.disabled = false;
        return;
      }
      appendLocalMessage({
        role: 'system',
        content: `Approval #${approvalId} marked ${decision}.`,
        at: new Date().toISOString(),
      });
      setStatus(`Approval #${approvalId}: ${decision} recorded.`);
      renderApprovals(currentApprovals.filter((a) => String(a.id) !== String(approvalId)));
    } catch (err) {
      setStatus(`Approval request failed: ${err.message}`, true);
      if (approveBtn) approveBtn.disabled = false;
      if (denyBtn) denyBtn.disabled = false;
    }
  }

  async function loadChat({ quiet = false } = {}) {
    const taskId = activeTaskId();
    const badge = byId('artex-chat-badge');
    const routeEl = byId('artex-chat-route');
    const openLink = byId('artex-chat-open');
    if (!taskId) {
      if (!quiet) setStatus('Enter a task id first (e.g. 2, or create one via Send to ARTEX below).', true);
      return;
    }
    currentReportMd = '';
    setBadge(badge, 'loading', 'neutral');
    if (!quiet) setStatus(`Loading ARTEX workspace for task #${taskId}…`);
    try {
      const res = await fetch(
        `/api/artex/tasks/${encodeURIComponent(taskId)}/workspace?session=${encodeURIComponent(activeSession)}`,
        { headers: nexusTokenHeader() },
      );
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setBadge(badge, `HTTP ${res.status}`, 'warn');
        setStatus(`${body.error || 'ERROR'}: ${body.detail || `HTTP ${res.status}`}`, true);
        if (openLink && body.openUrl) openLink.href = body.openUrl;
        return;
      }
      if (openLink && body.openUrl) openLink.href = body.openUrl;
      currentProfiles = body.profiles || [];
      currentAgents = body.agents || [];
      renderFindings(body.findings || []);
      renderCoverage(body.coverage || null);
      renderApprovals(body.approvals || []);
      renderTelemetry(body.task || null, body.usage || null, body.outcome || null);
      renderSessionsRail(body.sessions || []);
      renderEntries(body.messages || [], body.activity || []);
      renderOverview();

      if (routeEl) {
        const st = (body.outcome && body.outcome.status) || (body.task && body.task.status) || `#${taskId}`;
        routeEl.textContent = `task ${st} · ${(body.sessions || []).length} session(s) · ${(body.findings || []).length} finding(s)`;
      }
      const count = (body.activity || []).filter((a) => a.kind !== 'usage').length + (body.messages || []).length;
      setBadge(badge, `${count} events`, 'ok');
      setStatus(`Loaded ARTEX task #${taskId} (${count} trace event(s), ${(body.findings || []).length} finding(s)).`);
    } catch (err) {
      setBadge(badge, 'error', 'warn');
      setStatus(`Failed to load ARTEX workspace: ${err.message}`, true);
    }
  }

  async function sendPrompt() {
    const taskId = activeTaskId();
    const input = byId('artex-chat-input');
    const sendBtn = byId('btn-artex-chat-send');
    const badge = byId('artex-chat-badge');
    const text = input ? String(input.value || '').trim() : '';
    if (!taskId) return setStatus('Enter an ARTEX task id before sending (or click Copy prompt for manual paste).', true);
    if (!text) return setStatus('Type a prompt or insert scan context first.', true);

    if (sendBtn) sendBtn.disabled = true;
    setBadge(badge, 'sending', 'neutral');
    setStatus(`Sending prompt to ARTEX task #${taskId}…`);
    appendLocalMessage({ role: 'operator', worker: 'operator', content: text, at: new Date().toISOString() });

    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ message: text }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setBadge(badge, `HTTP ${res.status}`, 'warn');
        const msg = `${body.error || 'SEND_FAILED'} (HTTP ${res.status}): ${body.detail || 'upstream rejected message'}`;
        appendLocalMessage({ role: 'system', isError: true, content: msg, at: new Date().toISOString() });
        setStatus(msg, true);
        return;
      }
      if (input) input.value = '';
      if (Array.isArray(body.messages) && body.messages.length) {
        for (const m of body.messages) upsertEntry(`msg:${m.id || Date.now()}`, m, { forceScroll: true });
      } else if (!activeSource) {
        appendLocalMessage({ role: 'system', content: `Prompt accepted by ARTEX (${body.ms || 0} ms). Click Live stream to watch live output.`, at: new Date().toISOString() });
      }
      setBadge(badge, activeSource ? 'live SSE' : 'sent', 'ok');
      setStatus(`Sent to ARTEX task #${taskId} (${body.ms || 0} ms).`);
    } catch (err) {
      setBadge(badge, 'error', 'warn');
      setStatus(`Send failed: ${err.message}`, true);
    } finally {
      if (sendBtn) sendBtn.disabled = false;
    }
  }

  async function insertContext(kind) {
    const input = byId('artex-chat-input');
    const scanId = activeScanId();
    const taskId = activeTaskId();
    if (!scanId && kind !== 'conflicts') {
      return setStatus('Pick a scan in Coverage preview below to attach its context.', true);
    }
    setStatus(`Building ${kind} context from Nexus ledger…`);
    try {
      const qs = new URLSearchParams({ kind });
      if (scanId) qs.set('scanId', scanId);
      if (taskId) qs.set('taskId', taskId);
      const res = await fetch(`/api/artex/context?${qs.toString()}`, { headers: nexusTokenHeader() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        return setStatus(`Context error (HTTP ${res.status}): ${body.detail || body.error || 'unavailable'}`, true);
      }
      if (input && body.snippet) {
        input.value = input.value.trim() ? `${input.value.trim()}\n\n${body.snippet}` : body.snippet;
        input.focus();
      }
      setStatus(`Inserted ${kind} context${scanId ? ` for ${scanId}` : ''}.`);
    } catch (err) {
      setStatus(`Could not build context: ${err.message}`, true);
    }
  }

  async function copyText(text, label) {
    if (!text) return setStatus(`Nothing to copy (${label} is empty).`, true);
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        setStatus(`Copied ${label} (${text.length.toLocaleString()} chars) to clipboard.`);
      } else {
        setStatus('Clipboard unavailable in this browser context.', true);
      }
    } catch (err) {
      setStatus(`Copy failed: ${err.message}`, true);
    }
  }

  function clearChat() {
    stopStream({ quiet: true });
    const input = byId('artex-chat-input');
    if (input) input.value = '';
    currentReportMd = '';
    currentFindings = [];
    currentCoverage = null;
    currentProfiles = [];
    currentAgents = [];
    renderTelemetry(null, null, null);
    renderSessionsRail([]);
    renderApprovals([]);
    renderFindings([]);
    renderCoverage(null);
    renderOverview();
    renderEntries([], []);
    const repPre = byId('artex-report-body');
    if (repPre) repPre.textContent = 'Load a task and click Refresh report to view the full ARTEX report.';
    setBadge(byId('artex-chat-badge'), 'standby', 'neutral');
    setStatus('Cleared local workspace view.');
  }

  async function refreshProxyState() {
    const el = byId('artex-proxy-state');
    if (!el) return;
    try {
      const res = await fetch('/api/artex/proxy', { headers: nexusTokenHeader() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        el.textContent = 'unavailable';
        return;
      }
      if (!body.configured) {
        el.textContent = `ARTEX unwired (${body.pool?.live || 0} Nexus exit(s) cached)`;
        return;
      }
      const st = body.state || {};
      const masked = body.artex ? body.artex.globalProxySet : Boolean(st.lastProxy);
      if (masked) {
        const parts = [
          st.lastIp ? `masked · ${st.lastIp}` : 'masked (ARTEX global_proxy active)',
          st.lastMs ? `${st.lastMs}ms` : '',
          st.autoRotate ? `auto-rotate ${st.intervalMin}m` : '',
        ].filter(Boolean);
        el.textContent = parts.join(' · ');
        el.style.color = 'var(--ok, #35d39a)';
      } else {
        el.textContent = `direct (unmasked · ${body.pool?.live || 0} proven exit(s) ready)`;
        el.style.color = 'var(--warn, #f5b942)';
      }
    } catch (_) {
      el.textContent = 'status error';
    }
  }

  async function syncArtexProxyAction({ mode = 'auto', rotate = false, autoRotate = undefined, btn = null }) {
    const el = byId('artex-proxy-state');
    const orig = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = mode === 'off' ? 'Clearing…' : (rotate ? 'Rotating…' : 'Proving…');
    }
    if (el) {
      el.textContent = mode === 'off'
        ? 'Clearing ARTEX proxy…'
        : 'Scraping & verifying live exits for ARTEX (5–15s)…';
      el.style.color = '';
    }
    try {
      const res = await fetch('/api/artex/proxy/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ mode, rotate, autoRotate, refresh: mode === 'auto' && !rotate }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        if (el) {
          el.textContent = `failed: ${body.detail || body.error || `HTTP ${res.status}`}`;
          el.style.color = 'var(--warn, #f5b942)';
        }
        setStatus(`ARTEX proxy sync failed: ${body.detail || body.error || `HTTP ${res.status}`}`, true);
        return;
      }
      if (mode === 'off') {
        setStatus('ARTEX global proxy cleared (direct egress).');
      } else {
        setStatus(`ARTEX masked via ${body.proxy}${body.ip ? ` (egress ${body.ip}` : ''}${body.ms ? `, ${body.ms} ms)` : (body.ip ? ')' : '')}${body.state?.autoRotate ? ` · auto-rotating every ${body.state.intervalMin}m` : ''}.`);
      }
      await refreshProxyState();
    } catch (err) {
      setStatus(`ARTEX proxy sync error: ${err.message}`, true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = orig;
      }
    }
  }

  function init() {
    if (!byId('artex-chat-card')) return;
    const streamBtn = byId('btn-artex-chat-stream');
    const loadBtn = byId('btn-artex-chat-load');
    const sendBtn = byId('btn-artex-chat-send');
    const clearBtn = byId('btn-artex-chat-clear');
    const copyBtn = byId('btn-artex-chat-copy');
    const gapsBtn = byId('btn-artex-ctx-gaps');
    const surfaceBtn = byId('btn-artex-ctx-surface');
    const conflictsBtn = byId('btn-artex-ctx-conflicts');
    const repRefresh = byId('btn-artex-report-refresh');
    const repCopy = byId('btn-artex-report-copy');
    const proxyAutoBtn = byId('btn-artex-proxy-auto');
    const proxyRotateBtn = byId('btn-artex-proxy-rotate');
    const proxyOffBtn = byId('btn-artex-proxy-off');
    const bridgeRefreshBtn = byId('btn-artex-refresh');
    const input = byId('artex-chat-input');
    const recTask = byId('artex-task-id');
    const chatTask = byId('artex-chat-task');

    for (const tabBtn of document.querySelectorAll('#artex-ws-tabs [data-artex-tab]')) {
      tabBtn.addEventListener('click', () => switchTab(tabBtn.dataset.artexTab));
    }

    if (streamBtn) streamBtn.addEventListener('click', () => toggleStream());
    if (loadBtn) loadBtn.addEventListener('click', () => loadChat());
    if (sendBtn) sendBtn.addEventListener('click', () => sendPrompt());
    if (clearBtn) clearBtn.addEventListener('click', () => clearChat());
    if (copyBtn) copyBtn.addEventListener('click', () => copyText(input ? input.value.trim() : '', 'prompt'));
    if (gapsBtn) gapsBtn.addEventListener('click', () => insertContext('gaps'));
    if (surfaceBtn) surfaceBtn.addEventListener('click', () => insertContext('surface'));
    if (conflictsBtn) conflictsBtn.addEventListener('click', () => insertContext('conflicts'));
    if (repRefresh) repRefresh.addEventListener('click', () => loadReport());
    if (repCopy) repCopy.addEventListener('click', () => copyText(currentReportMd, 'report markdown'));
    if (proxyAutoBtn) proxyAutoBtn.addEventListener('click', () => syncArtexProxyAction({ mode: 'auto', autoRotate: true, btn: proxyAutoBtn }));
    if (proxyRotateBtn) proxyRotateBtn.addEventListener('click', () => syncArtexProxyAction({ mode: 'auto', rotate: true, btn: proxyRotateBtn }));
    if (proxyOffBtn) proxyOffBtn.addEventListener('click', () => syncArtexProxyAction({ mode: 'off', btn: proxyOffBtn }));
    if (bridgeRefreshBtn) bridgeRefreshBtn.addEventListener('click', () => refreshProxyState());
    refreshProxyState();

    if (chatTask) {
      chatTask.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          startStream();
        }
      });
      chatTask.addEventListener('change', () => {
        if (activeSource && streamingTaskId && chatTask.value.trim() !== streamingTaskId) {
          stopStream({ quiet: true });
        }
      });
    }

    if (input) {
      input.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          sendPrompt();
        }
      });
    }
    if (recTask && chatTask) {
      recTask.addEventListener('change', () => {
        if (!chatTask.value.trim() && recTask.value.trim()) chatTask.value = recTask.value.trim();
      });
    }
    window.addEventListener('beforeunload', () => stopStream({ quiet: true }));
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
