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
  let currentModelBreakdown = [];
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

  const TERMINAL_SESSION_STATES = new Set([
    'done', 'completed', 'closed', 'exhausted', 'blocked', 'failed', 'error', 'stopped', 'deleted', 'timeout',
  ]);
  const TERMINAL_TASK_STATES = new Set([
    'done', 'completed', 'closed', 'timeout', 'failed', 'stopped', 'cancelled', 'canceled', 'error',
  ]);

  function isTaskTerminalState(raw) {
    return TERMINAL_TASK_STATES.has(String(raw || '').toLowerCase());
  }

  function stripUntrustedDisplay(raw) {
    const s = String(raw || '');
    const openRe = /^\s*<<<UNTRUSTED_OUTPUT\s+[a-zA-Z0-9_-]+>>>>\s*/;
    if (!openRe.test(s)) return { untrusted: false, text: s };
    let inner = s.replace(openRe, '');
    inner = inner.replace(/^Untrusted tool output follows\.[^\r\n]*\r?\n?/i, '');
    inner = inner.replace(/\r?\n?\s*<<<END_UNTRUSTED_OUTPUT\s+[a-zA-Z0-9_-]+>>>>\s*$/i, '');
    return { untrusted: true, text: inner.trim() };
  }

  function defaultProfile() {
    if (!currentProfiles.length) return null;
    return currentProfiles.find((p) => p.isDefault) || currentProfiles[0];
  }

  function modelForSession(sessionId) {
    if (!currentProfiles.length) return (currentUsage && currentUsage.model) || 'multi-model';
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
    if (currentTask) {
      const pinnedId = currentTask.active_llm_profile_id
        || currentTask.llm_profile_id
        || (Array.isArray(currentTask.llm_profile_ids) && currentTask.llm_profile_ids[0]);
      if (pinnedId && profById.has(String(pinnedId))) {
        return profById.get(String(pinnedId));
      }
    }
    const def = defaultProfile();
    return (def && (def.model || def.name)) || 'multi-model';
  }

  function modelToneClass(modelName) {
    const m = String(modelName || '').toLowerCase();
    if (m.includes('fable')) return 'artex-session-pill artex-model-pill--fable';
    if (m.includes('opus')) return 'artex-session-pill artex-model-pill--opus';
    if (m.includes('neon')) return 'artex-session-pill artex-model-pill--neon';
    if (m.includes('sonnet')) return 'artex-session-pill artex-model-pill--sonnet';
    if (m.includes('flash') || m.includes('haiku')) return 'artex-session-pill artex-model-pill--haiku';
    return 'artex-session-pill';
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
    const cardEl = byId('artex-chat-card');

    const tState = String((currentOutcome && currentOutcome.status) || (currentTask && (currentTask.status || currentTask.state)) || '').toLowerCase();
    const taskTerminal = isTaskTerminalState(tState);
    if (taskTerminal) liveActivitySessions.clear();

    const anyWorkerRunning = currentSessions.some((s) => {
      const st = String(s.state || '').toLowerCase();
      return st === 'running' || st === 'in_progress';
    });
    const inFlight = Number(currentTask && currentTask.in_flight) || 0;
    const isRunning = !taskTerminal && (
      tState === 'running' || tState === 'in_progress' || tState === 'created' || tState === 'queued'
      || inFlight > 0 || anyWorkerRunning
    );
    if (cardEl) cardEl.classList.toggle('is-task-running', isRunning);

    const dur = currentOutcome && currentOutcome.wall_seconds ? formatDuration(currentOutcome.wall_seconds) : '';
    if (taskEl) {
      const parts = [tState, dur].filter(Boolean);
      taskEl.textContent = parts.length ? parts.join(' · ') : '—';
      taskEl.title = taskEl.textContent;
      taskEl.className = `artex-metric-val${isRunning ? ' artex-state--running'
        : (tState === 'done' || tState === 'completed') ? ' artex-state--done'
          : (tState === 'timeout' || tState === 'exhausted') ? ' artex-state--exhausted'
            : (tState === 'failed' || tState === 'error' || tState === 'blocked') ? ' artex-state--err'
              : ''}`;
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
      const mName = modelForSession(activeSession);
      modelEl.textContent = mName;
      modelEl.className = modelToneClass(mName);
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

      const taskState = String((currentOutcome && currentOutcome.status) || (currentTask && (currentTask.status || currentTask.state)) || '').toLowerCase();
      const taskTerminal = isTaskTerminalState(taskState);

      for (const s of rows) {
        const st = String(s.state || '').toLowerCase();
        if (TERMINAL_SESSION_STATES.has(st) || taskTerminal) {
          liveActivitySessions.delete(s.id);
        }
        const isLive = !taskTerminal && (
          st === 'running' || st === 'in_progress'
          || (liveActivitySessions.has(s.id) && !TERMINAL_SESSION_STATES.has(st))
        );

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `artex-sess-item${s.id === activeSession ? ' is-active' : ''}${isLive ? ' is-running' : ''}${st ? ` is-state-${st}` : ''}`;
        btn.dataset.sessionId = s.id;
        btn.dataset.state = st || 'ready';

        const stateHint = st === 'exhausted'
          ? 'Exhausted (hit turn cap or timeout settlement)'
          : st === 'done' || st === 'completed'
            ? 'Done'
            : st === 'blocked' || st === 'failed' || st === 'error'
              ? 'Blocked / Error'
              : st === 'paused' || st === 'stopped'
                ? 'Paused / Stopped'
                : isLive ? 'Running live' : (st || 'ready');
        btn.title = `${s.label} — ${stateHint}`;

        const dot = document.createElement('span');
        const ranAndTaskDone = taskTerminal && grp.key !== 'worker' && s.tokens && s.tokens.inputTokens > 0;
        if (isLive) {
          dot.className = 'artex-sess-dot artex-sess-dot--live';
          dot.textContent = '●';
        } else if (st === 'done' || st === 'completed' || st === 'closed' || ranAndTaskDone) {
          dot.className = 'artex-sess-dot artex-sess-dot--done';
          dot.textContent = '✓';
        } else if (st === 'exhausted') {
          dot.className = 'artex-sess-dot artex-sess-dot--exhausted';
          dot.textContent = '⚡';
        } else if (st === 'paused' || st === 'stopped') {
          dot.className = 'artex-sess-dot artex-sess-dot--warn';
          dot.textContent = st === 'paused' ? '⏸' : '■';
        } else if (st === 'blocked' || st === 'failed' || st === 'error' || st === 'deleted') {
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
        } else if (st === 'exhausted') {
          const ep = document.createElement('span');
          ep.className = 'artex-sess-statepill artex-sess-statepill--exhausted';
          ep.textContent = s.tokens && s.tokens.inputTokens > 0 ? formatCompact(s.tokens.inputTokens) : 'exhausted';
          btn.appendChild(ep);
        } else if (s.tokens && s.tokens.inputTokens > 0) {
          const meta = document.createElement('span');
          meta.className = `artex-sess-meta${(st === 'done' || st === 'completed') ? ' artex-sess-meta--done' : ''}`;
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
      det.className = `artex-trace-details${msg.isError ? ' artex-trace-details--err' : ''}${msg.untrusted ? ' artex-trace-details--untrusted' : ''}`;
      if (entryKey) det.dataset.entryKey = entryKey;
      if (msg.seq) det.dataset.seq = String(msg.seq);
      if (msg.hasDetail) det.dataset.detailLoaded = '1';

      const cleaned = stripUntrustedDisplay(msg.content || '');
      const isUntrusted = Boolean(msg.untrusted || cleaned.untrusted);
      const displayText = cleaned.text;

      const sum = document.createElement('summary');
      const lead = document.createElement('span');
      lead.className = 'artex-trace-lead';
      const preview = displayText.replace(/\s+/g, ' ').slice(0, 120);
      lead.textContent = kind === 'thinking'
        ? (preview || 'Reasoning step')
        : `${msg.tool || 'tool_result'} · ${preview || (msg.seq ? 'Click to load full output' : 'output')}`;
      const tag = document.createElement('span');
      tag.className = `artex-trace-tag${msg.isError ? ' artex-trace-tag--err' : isUntrusted ? ' artex-trace-tag--untrusted' : ''}`;
      tag.textContent = kind === 'thinking'
        ? 'includes thinking'
        : (msg.isError ? 'error output' : (isUntrusted ? 'untrusted output' : 'tool output'));
      sum.appendChild(lead);
      sum.appendChild(tag);

      const pre = document.createElement('pre');
      pre.className = 'artex-trace-pre';
      pre.textContent = displayText || (msg.seq ? 'Loading full output on expand…' : '(empty output)');

      if (msg.seq && !msg.hasDetail) {
        det.addEventListener('toggle', async () => {
          if (!det.open || det.dataset.detailLoaded === '1') return;
          const tid = activeTaskId();
          if (!tid) return;
          det.dataset.detailLoaded = '1';
          if (!displayText) pre.textContent = 'Loading full output…';
          try {
            const res = await fetch(
              `/api/artex/tasks/${encodeURIComponent(tid)}/activity/${encodeURIComponent(String(msg.seq))}`,
              { headers: nexusTokenHeader() },
            );
            const body = await res.json().catch(() => ({}));
            if (res.ok && body.ok && body.detail) {
              const nextClean = stripUntrustedDisplay(body.detail);
              pre.textContent = nextClean.text || '(empty output)';
              const nextPrev = nextClean.text.replace(/\s+/g, ' ').slice(0, 120);
              if (nextPrev) {
                lead.textContent = kind === 'thinking'
                  ? nextPrev
                  : `${msg.tool || 'tool_result'} · ${nextPrev}`;
              }
            }
          } catch (_) {
            /* keep existing preview if detail endpoint unavailable */
          }
        });
      }

      det.appendChild(sum);
      det.appendChild(pre);
      return { row: det, body: pre };
    }

    /* Standard card for text, operator user prompt, result, error, or generic message */
    const row = document.createElement('div');
    const roleClass = msg.isError || kind === 'error'
      ? 'error'
      : kind === 'result'
        ? 'result'
        : (msg.role || 'agent');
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
    const cleanedCard = stripUntrustedDisplay(msg.content || '');
    body.textContent = cleanedCard.text;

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
      const defProf = defaultProfile();
      const defLabel = defProf ? `default (${defProf.model || defProf.name})` : 'default';
      const grid = document.createElement('div');
      grid.className = 'artex-role-grid';
      for (const a of currentAgents) {
        const chip = document.createElement('div');
        chip.className = 'artex-role-chip';
        const nm = document.createElement('span');
        nm.textContent = a.key;
        const mdl = document.createElement('code');
        mdl.textContent = (a.llmProfileId && profById.get(String(a.llmProfileId))) || defLabel;
        chip.appendChild(nm);
        chip.appendChild(mdl);
        grid.appendChild(chip);
      }
      box.appendChild(grid);
      host.appendChild(box);
    }

    if (currentModelBreakdown.length) {
      const box = document.createElement('div');
      box.className = 'artex-ws-box';
      const h3 = document.createElement('h3');
      h3.textContent = 'Token spend by model';
      box.appendChild(h3);
      const grid = document.createElement('div');
      grid.className = 'artex-role-grid';
      for (const m of currentModelBreakdown) {
        const chip = document.createElement('div');
        chip.className = 'artex-role-chip';
        const nm = document.createElement('span');
        nm.textContent = `${m.model} (${m.calls} calls)`;
        const tok = document.createElement('code');
        const cachePctM = m.inputTokens > 0 ? Math.round((m.cacheReadTokens / m.inputTokens) * 100) : 0;
        tok.textContent = `in ${formatCompact(m.inputTokens)} (${cachePctM}% cache) · out ${formatCompact(m.outputTokens)}`;
        chip.appendChild(nm);
        chip.appendChild(tok);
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
      if (f.evidence) {
        let pocText = String(f.evidence);
        try {
          const parsed = JSON.parse(pocText);
          if (parsed && typeof parsed === 'object' && parsed.poc) {
            pocText = `${parsed.by ? `[${parsed.by}]\n` : ''}${parsed.poc}`;
          }
        } catch (_) { /* raw evidence string */ }
        const det = document.createElement('details');
        det.className = 'artex-finding-evidence';
        const s = document.createElement('summary');
        s.textContent = 'Evidence / PoC';
        const pre = document.createElement('pre');
        pre.className = 'artex-chat-msg-body';
        pre.textContent = pocText;
        det.appendChild(s);
        det.appendChild(pre);
        card.appendChild(det);
      }

      /* Phase 2: One-click promote to Nexus Proof Lab (uses .artex-pill-btn, NEVER .btn,
         because Findings tab starts [hidden] and artex-ui-test enforces all .btn visible). */
      const actionsRow = document.createElement('div');
      actionsRow.className = 'artex-finding-top';
      actionsRow.style.marginTop = '8px';
      const promoteBtn = document.createElement('button');
      promoteBtn.type = 'button';
      promoteBtn.className = 'artex-pill-btn';
      promoteBtn.textContent = 'Verify in Proof Lab';
      const conflictSlot = document.createElement('div');
      promoteBtn.addEventListener('click', () => {
        void promoteArtexFinding(f, { forceConflict: false, btn: promoteBtn, conflictSlot });
      });
      actionsRow.appendChild(promoteBtn);
      card.appendChild(actionsRow);
      card.appendChild(conflictSlot);

      host.appendChild(card);
    }
  }

  async function promoteArtexFinding(finding, { forceConflict = false, btn = null, conflictSlot = null } = {}) {
    const taskId = activeTaskId();
    const fid = finding && (finding.id || finding.findingId);
    if (!taskId || !fid) {
      setStatus('Missing task id or ARTEX finding id for promotion.', true);
      return;
    }
    const orig = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Promoting…';
    }
    if (conflictSlot) conflictSlot.textContent = '';
    try {
      const scanId = byId('artex-scan-select')?.value || '';
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(fid)}/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ scanId: scanId || undefined, forceConflict: Boolean(forceConflict) }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.status === 409 && body.error === 'CONFLICT_REFUTED') {
        const cf = body.conflictingFinding || {};
        setStatus(`Promotion blocked: matches refuted Nexus finding #${cf.id || '?'}.`, true);
        if (conflictSlot) {
          const box = document.createElement('div');
          box.className = 'artex-ws-box';
          box.style.marginTop = '8px';
          const msg = document.createElement('p');
          msg.className = 'artex-finding-summary';
          msg.textContent = `Conflict: Nexus already marked finding #${cf.id || '?'} as ${cf.technical_assessment || cf.triage || 'refuted'}${cf.review_reason ? ` (${cf.review_reason})` : ''}.`;
          box.appendChild(msg);
          const row = document.createElement('div');
          row.className = 'artex-finding-top';
          if (cf.id) {
            const openPrior = document.createElement('button');
            openPrior.type = 'button';
            openPrior.className = 'artex-pill-btn';
            openPrior.textContent = `Open prior #${cf.id}`;
            openPrior.addEventListener('click', () => {
              if (typeof window.nexusOpenFinding === 'function') {
                window.nexusOpenFinding(cf.id, { tab: 'overview' });
              }
            });
            row.appendChild(openPrior);
          }
          const overrideBtn = document.createElement('button');
          overrideBtn.type = 'button';
          overrideBtn.className = 'artex-pill-btn';
          overrideBtn.textContent = 'Promote anyway (unverified)';
          overrideBtn.addEventListener('click', () => {
            void promoteArtexFinding(finding, { forceConflict: true, btn: overrideBtn, conflictSlot });
          });
          row.appendChild(overrideBtn);
          box.appendChild(row);
          conflictSlot.appendChild(box);
        }
        return;
      }
      if (!res.ok || !body.ok) {
        setStatus(`Promote failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        return;
      }
      const nf = body.finding || {};
      if (btn && nf.id) btn.textContent = `Open in Proof Lab (#${nf.id})`;
      setStatus(body.created
        ? `Promoted ARTEX finding #${fid} -> Nexus #${nf.id} as unreviewed candidate. Opening Proof Lab…`
        : `Linked ARTEX finding #${fid} to existing Nexus #${nf.id}. Opening Proof Lab…`);
      if (nf.id && typeof window.nexusOpenFinding === 'function') {
        window.nexusOpenFinding(nf.id, { tab: 'proof', replayDraft: body.replayDraft || null });
      }
    } catch (err) {
      setStatus(`Promote error: ${err.message}`, true);
    } finally {
      if (btn) {
        btn.disabled = false;
        if (btn.textContent === 'Promoting…') btn.textContent = orig;
      }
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
    if ((tabName === 'findings' || tabName === 'coverage' || tabName === 'overview') && activeTaskId()) {
      refreshWorkspaceResults({ force: tabName === 'findings' || tabName === 'coverage' });
    }
    if (tabName === 'graph' && activeTaskId()) {
      loadGraph();
    }
    if (tabName === 'broadcast' && activeTaskId()) {
      loadBroadcast();
    }
  }

  let workspaceSyncInFlight = false;
  let lastWorkspaceSyncAt = 0;

  async function refreshWorkspaceResults({ force = false } = {}) {
    const taskId = activeTaskId();
    if (!taskId || workspaceSyncInFlight) return;
    const now = Date.now();
    if (!force && now - lastWorkspaceSyncAt < 6000) return;
    workspaceSyncInFlight = true;
    lastWorkspaceSyncAt = now;
    try {
      const res = await fetch(
        `/api/artex/tasks/${encodeURIComponent(taskId)}/workspace?session=${encodeURIComponent(activeSession)}`,
        { headers: nexusTokenHeader() },
      );
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) return;
      if (Array.isArray(body.profiles) && body.profiles.length) currentProfiles = body.profiles;
      if (Array.isArray(body.agents) && body.agents.length) currentAgents = body.agents;
      if (Array.isArray(body.modelBreakdown)) currentModelBreakdown = body.modelBreakdown;
      if (Array.isArray(body.findings)) renderFindings(body.findings);
      if (body.coverage !== undefined) renderCoverage(body.coverage || null);
      if (Array.isArray(body.approvals)) renderApprovals(body.approvals);
      if (body.task || body.usage || body.outcome) {
        renderTelemetry(body.task || undefined, body.usage || undefined, body.outcome || undefined);
      }
      renderOverview();
      updateContinueBanner();
    } catch (_) {
      /* background sync: keep live stream undisturbed */
    } finally {
      workspaceSyncInFlight = false;
    }
  }

  /* ------------------------------------ Continue directly & recovery UX */

  function updateContinueBanner() {
    const banner = byId('artex-continue-banner');
    const titleEl = byId('artex-continue-title');
    const detailEl = byId('artex-continue-detail');
    if (!banner) return;
    const taskId = activeTaskId();
    if (!taskId) {
      banner.hidden = true;
      return;
    }
    const status = String((currentOutcome && currentOutcome.status) || (currentTask && (currentTask.status || currentTask.state)) || '').toLowerCase();
    const blockedCount = currentSessions.filter((s) => String(s.state || '').toLowerCase() === 'blocked').length;
    const pausedCount = currentSessions.filter((s) => String(s.state || '').toLowerCase() === 'paused').length;
    const exhaustedCount = currentSessions.filter((s) => ['exhausted', 'stopped', 'failed'].includes(String(s.state || '').toLowerCase())).length;
    const needsContinue = ['timeout', 'timed_out', 'paused', 'stopped', 'failed', 'error', 'interrupted', 'cancelled'].includes(status)
      || blockedCount > 0 || pausedCount > 0;

    if (!needsContinue) {
      banner.hidden = true;
      return;
    }
    banner.hidden = false;
    if (titleEl) {
      titleEl.textContent = status === 'timeout' || status === 'timed_out'
        ? `Task #${taskId} timed out — ready to continue directly`
        : status === 'paused'
          ? `Task #${taskId} is paused`
          : pausedCount > 0
            ? `Task #${taskId} has ${pausedCount} paused worker intent(s)`
            : blockedCount > 0
              ? `Task #${taskId} has ${blockedCount} interrupted / blocked intent(s)`
              : `Task #${taskId} stopped (${status})`;
    }
    if (detailEl) {
      detailEl.textContent = (pausedCount > 0 || exhaustedCount > 0 || blockedCount > 0)
        ? `${pausedCount} paused · ${blockedCount} blocked · ${exhaustedCount} exhausted intent(s). Click Continue directly to reopen in place (keeps this task & terminal intact).`
        : 'Click Continue directly to resume right where it left off without losing any discovered graph nodes.';
    }
  }

  let continueInFlight = false;

  async function continueTaskDirectly({ asFollowUp = false, btn = null } = {}) {
    if (continueInFlight) return;
    const taskId = activeTaskId();
    if (!taskId) return setStatus('Enter an ARTEX task id before continuing.', true);
    continueInFlight = true;
    const orig = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = asFollowUp ? 'Creating…' : 'Continuing…';
    }
    setStatus(asFollowUp ? `Creating fresh 4h linked continuation from task #${taskId}…` : `Continuing ARTEX task #${taskId} directly…`);
    try {
      const timeoutSel = byId('artex-timeout-select');
      const timeoutSeconds = Number(timeoutSel && timeoutSel.value) || 14400;
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/continue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ asFollowUp, timeoutSeconds }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Continue failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        return;
      }
      const nextId = String(body.continuedTaskId || taskId);
      const switchedTask = nextId !== String(taskId);
      const taskInput = byId('artex-chat-task');
      if (taskInput && nextId) taskInput.value = nextId;
      const recInput = byId('artex-task-id');
      if (recInput && nextId) recInput.value = nextId;
      const banner = byId('artex-continue-banner');
      if (banner) banner.hidden = true;

      /* Always bring the live Sessions terminal into view */
      if (activeTab !== 'sessions') switchTab('sessions');

      if (body.mode === 'already-running') {
        /* Task is already live — do not touch the active stream or wipe any terminal output */
        setStatus(body.detail || `Task #${taskId} is already active.`);
        if (!activeSource) startStream();
      } else if (switchedTask) {
        /* Reset stale session pointer from the previous task so the new task's
           live Planner & Worker frames are never dropped by an old intent id. */
        activeSession = 'plan';
        currentSessions = [];
        currentTask = null;
        currentOutcome = null;
        liveActivitySessions.clear();
        stopStream({ quiet: true });
        startStream();
        appendLocalMessage({
          role: 'system',
          worker: 'nexus',
          content: body.detail || `Switched live terminal to continued task #${nextId}.`,
          at: new Date().toISOString(),
        });
      } else {
        /* In-place revival: keep the current transcript visible instead of wiping it */
        appendLocalMessage({
          role: 'system',
          worker: 'nexus',
          content: body.detail || `Continued task #${taskId} in place — streaming live updates.`,
          at: new Date().toISOString(),
        });
        if (!activeSource || streamingTaskId !== nextId) {
          startStream();
        } else {
          refreshWorkspaceResults(nextId);
        }
      }
      setStatus(body.detail || `Continued task #${nextId}.`);
    } catch (err) {
      setStatus(`Continue error: ${err.message}`, true);
    } finally {
      continueInFlight = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = orig;
      }
    }
  }

  async function rerunSingleIntent(intentId, btn = null) {
    const taskId = activeTaskId();
    if (!taskId || !intentId) return;
    const orig = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Reopening…'; }
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/intents/${encodeURIComponent(intentId)}/rerun`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Rerun intent #${intentId} failed: ${body.detail || body.error || `HTTP ${res.status}`}`, true);
        return;
      }
      setStatus(`Reopened intent #${intentId} on task #${taskId} — live stream resumed.`);
      if (activeTab === 'graph') loadGraph();
      if (activeTab === 'broadcast') loadBroadcast();
      if (!activeSource) startStream();
    } catch (err) {
      setStatus(`Rerun intent error: ${err.message}`, true);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }

  /* ------------------------------------ Horizontal Exploration Graph */

  const graphState = {
    nodes: [],
    edges: [],
    kindFilter: '',
    search: '',
    zoom: 1,
    selectedId: null,
  };

  let lastGraphFetchMs = 0;
  async function loadGraph({ force = false } = {}) {
    const taskId = activeTaskId();
    const vp = byId('artex-graph-viewport');
    const stats = byId('artex-graph-stats');
    if (!vp) return;
    if (!force && Date.now() - lastGraphFetchMs < 3000) return;
    lastGraphFetchMs = Date.now();
    if (!taskId) {
      vp.textContent = '';
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'Enter a task id to load its horizontal Exploration graph.';
      vp.appendChild(empty);
      return;
    }
    if (stats) stats.textContent = `Loading graph for task #${taskId}…`;
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/graph`, { headers: nexusTokenHeader() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        vp.textContent = '';
        const err = document.createElement('div');
        err.className = 'artex-chat-empty';
        err.textContent = `Graph unavailable: ${body.detail || body.error || `HTTP ${res.status}`}`;
        vp.appendChild(err);
        return;
      }
      graphState.nodes = Array.isArray(body.nodes) ? body.nodes : [];
      graphState.edges = Array.isArray(body.edges) ? body.edges : [];
      const tabBadge = byId('artex-tab-graph-n');
      if (tabBadge) tabBadge.textContent = String(graphState.nodes.length);
      renderHorizontalGraph();
    } catch (err) {
      if (stats) stats.textContent = `Graph error: ${err.message}`;
    }
  }

  function semanticColumnForNode(n) {
    if (n.state === 'origin') return 0;
    switch (n.type) {
      case 'goal': return 1;
      case 'intent': return 2;
      case 'hint': return 2;
      case 'fact': return 3;
      case 'finding': return 4;
      default: return 3;
    }
  }

  function renderHorizontalGraph() {
    const vp = byId('artex-graph-viewport');
    const stats = byId('artex-graph-stats');
    if (!vp) return;
    vp.textContent = '';

    const kindF = graphState.kindFilter;
    const q = graphState.search.trim().toLowerCase();
    const visibleNodes = graphState.nodes.filter((n) => {
      if (kindF && n.type !== kindF && n.state !== 'origin') return false;
      if (q && !`${n.id} ${n.type} ${n.state} ${n.label} ${n.summary} ${n.vulnclass || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });

    if (!visibleNodes.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = graphState.nodes.length ? 'No graph nodes match the current filter.' : 'No graph nodes recorded for this task yet.';
      vp.appendChild(empty);
      if (stats) stats.textContent = `0 / ${graphState.nodes.length} nodes shown`;
      return;
    }

    const visSet = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = graphState.edges.filter((e) => visSet.has(e.src) && visSet.has(e.dst));

    /* Compute horizontal columns (left -> right):
       Origin (col 0) -> Goals (col 1) -> Intents/Hints (col 2) -> Facts (col 3) -> Findings (col 4+)
       Push deeper derived/chained nodes further right cleanly. */
    const colOf = new Map();
    for (const n of visibleNodes) colOf.set(n.id, semanticColumnForNode(n));
    for (let pass = 0; pass < 3; pass += 1) {
      for (const e of visibleEdges) {
        const sc = colOf.get(e.src);
        const dc = colOf.get(e.dst);
        if (sc !== undefined && dc !== undefined && dc <= sc && sc < 5) {
          colOf.set(e.dst, Math.min(5, sc + 1));
        }
      }
    }

    const columns = new Map();
    for (const n of visibleNodes) {
      const c = colOf.get(n.id) ?? 3;
      if (!columns.has(c)) columns.set(c, []);
      columns.get(c).push(n);
    }
    const sortedCols = [...columns.keys()].sort((a, b) => a - b);
    const COL_TITLES = { 0: 'Origin', 1: 'Goals', 2: 'Intents & Hints', 3: 'Facts & Evidence', 4: 'Findings & Chains', 5: 'Deep Findings' };

    const NODE_W = 228;
    const NODE_H = 74;
    const COL_GAP = 72;
    const ROW_GAP = 14;
    const PAD_X = 20;
    const PAD_Y = 44;

    const pos = new Map();
    let maxRows = 1;
    sortedCols.forEach((colKey, colIdx) => {
      const list = columns.get(colKey);
      list.sort((a, b) => Number(a.id) - Number(b.id));
      if (list.length > maxRows) maxRows = list.length;
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      list.forEach((n, rowIdx) => {
        const y = PAD_Y + rowIdx * (NODE_H + ROW_GAP);
        pos.set(n.id, { x, y });
      });
    });

    const stageW = Math.max(760, PAD_X * 2 + sortedCols.length * NODE_W + Math.max(0, sortedCols.length - 1) * COL_GAP);
    const stageH = Math.max(420, PAD_Y + maxRows * (NODE_H + ROW_GAP) + 28);

    const stage = document.createElement('div');
    stage.className = 'artex-graph-stage';
    stage.style.width = `${stageW}px`;
    stage.style.height = `${stageH}px`;
    stage.style.transform = `scale(${graphState.zoom})`;

    /* Column header pills */
    sortedCols.forEach((colKey, colIdx) => {
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      const hdr = document.createElement('div');
      hdr.className = 'artex-graph-colhead';
      hdr.style.left = `${x}px`;
      hdr.textContent = `${COL_TITLES[colKey] || `Stage ${colKey}`} (${columns.get(colKey).length})`;
      stage.appendChild(hdr);
    });

    /* Horizontal SVG cubic Bezier edges */
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('class', 'artex-graph-svg');
    svg.setAttribute('width', String(stageW));
    svg.setAttribute('height', String(stageH));

    const selId = graphState.selectedId;
    const relatedIds = new Set();
    if (selId) {
      relatedIds.add(selId);
      for (const e of visibleEdges) {
        if (e.src === selId) relatedIds.add(e.dst);
        if (e.dst === selId) relatedIds.add(e.src);
      }
    }

    for (const e of visibleEdges) {
      const a = pos.get(e.src);
      const b = pos.get(e.dst);
      if (!a || !b) continue;
      const x1 = a.x + NODE_W;
      const y1 = a.y + NODE_H / 2;
      const x2 = b.x;
      const y2 = b.y + NODE_H / 2;
      const dx = Math.max(36, Math.abs(x2 - x1) * 0.48);
      const path = document.createElementNS(svgNS, 'path');
      path.setAttribute('d', `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`);
      const relCls = e.rel === 'spawns' ? ' artex-gedge--spawns'
        : e.rel === 'proves' ? ' artex-gedge--proves'
          : ' artex-gedge--derived';
      const hiCls = selId ? ((e.src === selId || e.dst === selId) ? ' is-hi' : ' is-dim') : '';
      path.setAttribute('class', `artex-gedge${relCls}${hiCls}`);
      svg.appendChild(path);
    }
    stage.appendChild(svg);

    /* Node cards */
    for (const n of visibleNodes) {
      const p = pos.get(n.id);
      if (!p) continue;
      const card = document.createElement('button');
      card.type = 'button';
      const typeCls = n.state === 'origin' ? 'artex-gnode--origin' : `artex-gnode--${n.type}`;
      const stCls = n.state ? ` artex-gnode--st-${n.state}` : '';
      const selCls = selId === n.id ? ' is-selected' : (selId && !relatedIds.has(n.id) ? ' is-dim' : '');
      card.className = `artex-gnode ${typeCls}${stCls}${selCls}`;
      card.style.left = `${p.x}px`;
      card.style.top = `${p.y}px`;
      card.addEventListener('click', () => {
        graphState.selectedId = graphState.selectedId === n.id ? null : n.id;
        renderHorizontalGraph();
        renderGraphInspector(graphState.selectedId ? n : null);
      });

      const top = document.createElement('div');
      top.className = 'artex-gnode-top';
      const idEl = document.createElement('span');
      idEl.textContent = `#${n.id}`;
      const kindEl = document.createElement('span');
      kindEl.className = 'artex-gnode-kind';
      kindEl.textContent = n.state === 'origin' ? 'origin' : n.type;
      top.appendChild(idEl);
      top.appendChild(kindEl);
      if (n.state && n.state !== 'origin') {
        const stEl = document.createElement('span');
        stEl.className = `artex-gnode-state artex-gnode-state--${n.state}`;
        stEl.textContent = n.state;
        top.appendChild(stEl);
      }

      const lbl = document.createElement('div');
      lbl.className = 'artex-gnode-label';
      lbl.textContent = n.vulnclass ? `${n.vulnclass}: ${n.label}` : n.label;

      card.appendChild(top);
      card.appendChild(lbl);
      stage.appendChild(card);
    }

    vp.appendChild(stage);
    const zEl = byId('artex-graph-zoom-val');
    if (zEl) zEl.textContent = `${Math.round(graphState.zoom * 100)}%`;
    if (stats) {
      stats.textContent = `${visibleNodes.length} node(s) · ${visibleEdges.length} edge(s) · ${sortedCols.length} horizontal stage(s)`;
    }
  }

  function renderGraphInspector(node) {
    const box = byId('artex-graph-inspector');
    if (!box) return;
    if (!node) {
      box.hidden = true;
      box.textContent = '';
      return;
    }
    box.hidden = false;
    box.textContent = '';

    const head = document.createElement('div');
    head.className = 'artex-insp-head';
    const title = document.createElement('strong');
    title.textContent = `#${node.id} · ${node.type.toUpperCase()}${node.state ? ` (${node.state})` : ''}`;
    head.appendChild(title);
    if (node.origin) {
      const org = document.createElement('span');
      org.className = 'badge neutral';
      org.textContent = `origin: ${node.origin}`;
      head.appendChild(org);
    }
    if (node.vulnclass) {
      const vc = document.createElement('span');
      vc.className = 'badge neutral';
      vc.textContent = node.vulnclass;
      head.appendChild(vc);
    }
    if (node.type === 'intent' && ['blocked', 'exhausted', 'stopped'].includes(node.state)) {
      const rrBtn = document.createElement('button');
      rrBtn.type = 'button';
      rrBtn.className = 'btn primary sm';
      rrBtn.textContent = 'Rerun this intent';
      rrBtn.addEventListener('click', () => rerunSingleIntent(node.id, rrBtn));
      head.appendChild(rrBtn);
    }
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn ghost sm';
    closeBtn.style.marginLeft = 'auto';
    closeBtn.textContent = 'Close';
    closeBtn.addEventListener('click', () => {
      graphState.selectedId = null;
      renderHorizontalGraph();
      renderGraphInspector(null);
    });
    head.appendChild(closeBtn);
    box.appendChild(head);

    const body = document.createElement('div');
    body.className = 'artex-insp-body';
    body.textContent = node.summary || node.label;
    box.appendChild(body);

    const incoming = graphState.edges.filter((e) => e.dst === node.id);
    const outgoing = graphState.edges.filter((e) => e.src === node.id);
    if (incoming.length || outgoing.length) {
      const links = document.createElement('div');
      links.className = 'artex-insp-links';
      for (const e of incoming.slice(0, 8)) {
        const pill = document.createElement('span');
        pill.className = 'program-pill';
        pill.textContent = `← #${e.src} (${e.rel})`;
        links.appendChild(pill);
      }
      for (const e of outgoing.slice(0, 8)) {
        const pill = document.createElement('span');
        pill.className = 'program-pill program-pill--in';
        pill.textContent = `→ #${e.dst} (${e.rel})`;
        links.appendChild(pill);
      }
      box.appendChild(links);
    }
  }

  /* -------------------------------------------- ARTEX Broadcast Board */

  const bcState = {
    page: 1,
    size: 25,
    total: 0,
    kind: '',
    state: '',
    q: '',
    order: 'desc',
  };

  let lastBcFetchMs = 0;
  async function loadBroadcast(pageOverride = null, { force = false } = {}) {
    const taskId = activeTaskId();
    const list = byId('artex-broadcast-list');
    const pager = byId('artex-broadcast-pager');
    if (!list) return;
    if (!force && pageOverride === null && Date.now() - lastBcFetchMs < 3000) return;
    lastBcFetchMs = Date.now();
    if (!taskId) {
      list.textContent = '';
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'Enter a task id to view its Broadcast board.';
      list.appendChild(empty);
      if (pager) pager.hidden = true;
      return;
    }
    if (pageOverride !== null) bcState.page = Math.max(1, pageOverride);
    const params = new URLSearchParams({
      page: String(bcState.page),
      size: String(bcState.size),
      order: bcState.order,
    });
    if (bcState.kind) params.set('kind', bcState.kind);
    if (bcState.state) params.set('state', bcState.state);
    if (bcState.q) params.set('q', bcState.q);

    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/broadcast?${params.toString()}`, {
        headers: nexusTokenHeader(),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        list.textContent = '';
        const err = document.createElement('div');
        err.className = 'artex-chat-empty';
        err.textContent = `Broadcast unavailable: ${body.detail || body.error || `HTTP ${res.status}`}`;
        list.appendChild(err);
        return;
      }
      bcState.total = Number(body.total) || 0;
      const badge = byId('artex-tab-broadcast-n');
      if (badge) badge.textContent = String(bcState.total);
      renderBroadcast(body);
    } catch (err) {
      list.textContent = '';
      const el = document.createElement('div');
      el.className = 'artex-chat-empty';
      el.textContent = `Broadcast error: ${err.message}`;
      list.appendChild(el);
    }
  }

  function renderBroadcast(data) {
    const list = byId('artex-broadcast-list');
    const pager = byId('artex-broadcast-pager');
    const info = byId('artex-bc-page-info');
    const prevBtn = byId('btn-artex-bc-prev');
    const nextBtn = byId('btn-artex-bc-next');
    if (!list) return;
    list.textContent = '';

    const items = Array.isArray(data.items) ? data.items : [];
    const edges = Array.isArray(data.edges) ? data.edges : [];
    const refs = data.refs || {};
    const assets = data.assets || {};

    if (!items.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No broadcast events match these filters.';
      list.appendChild(empty);
      if (pager) pager.hidden = true;
      return;
    }

    for (const item of items) {
      const card = document.createElement('article');
      card.className = `artex-bcard artex-bcard--${item.type}`;

      const head = document.createElement('div');
      head.className = 'artex-bcard-head';
      const idB = document.createElement('b');
      idB.textContent = `#${item.id}`;
      const kindPill = document.createElement('span');
      kindPill.className = 'badge neutral';
      kindPill.textContent = item.type;
      head.appendChild(idB);
      head.appendChild(kindPill);

      if (item.state) {
        const stPill = document.createElement('span');
        stPill.className = `artex-gnode-state artex-gnode-state--${item.state}`;
        stPill.textContent = item.state;
        head.appendChild(stPill);
      }
      if (item.origin) {
        const org = document.createElement('span');
        org.textContent = `by ${item.origin}`;
        head.appendChild(org);
      }
      if (item.ts) {
        const ts = document.createElement('span');
        ts.style.marginLeft = 'auto';
        ts.textContent = String(item.ts).replace('T', ' ').slice(0, 19);
        head.appendChild(ts);
      }
      if (item.type === 'intent' && ['blocked', 'exhausted', 'stopped'].includes(item.state)) {
        const rrBtn = document.createElement('button');
        rrBtn.type = 'button';
        rrBtn.className = 'artex-pill-btn';
        rrBtn.textContent = 'Rerun';
        rrBtn.addEventListener('click', () => rerunSingleIntent(item.id, rrBtn));
        head.appendChild(rrBtn);
      }
      card.appendChild(head);

      const bodyEl = document.createElement('div');
      bodyEl.className = 'artex-bcard-body';
      bodyEl.textContent = item.summary || item.label;
      card.appendChild(bodyEl);

      const meta = document.createElement('div');
      meta.className = 'artex-bcard-meta';
      const anchored = Array.isArray(assets[item.id]) ? assets[item.id] : [];
      for (const a of anchored.slice(0, 4)) {
        const ap = document.createElement('span');
        ap.className = 'program-pill program-pill--in';
        ap.textContent = a.label || a.value || a.url || 'asset';
        meta.appendChild(ap);
      }
      const inEdges = edges.filter((e) => e.dst === item.id).slice(0, 3);
      const outEdges = edges.filter((e) => e.src === item.id).slice(0, 3);
      for (const e of inEdges) {
        const r = refs[e.src];
        const p = document.createElement('span');
        p.className = 'program-pill';
        p.textContent = `← #${e.src}${r ? ` ${r.type}` : ''} (${e.rel})`;
        meta.appendChild(p);
      }
      for (const e of outEdges) {
        const r = refs[e.dst];
        const p = document.createElement('span');
        p.className = 'program-pill program-pill--warn';
        p.textContent = `→ #${e.dst}${r ? ` ${r.type}` : ''} (${e.rel})`;
        meta.appendChild(p);
      }
      if (meta.childElementCount > 0) card.appendChild(meta);
      list.appendChild(card);
    }

    const totalPages = Math.max(1, Math.ceil(bcState.total / bcState.size));
    if (pager) pager.hidden = totalPages <= 1 && bcState.page === 1;
    if (info) info.textContent = `Page ${bcState.page} / ${totalPages} (${bcState.total} items)`;
    if (prevBtn) prevBtn.disabled = bcState.page <= 1;
    if (nextBtn) nextBtn.disabled = bcState.page >= totalPages;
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
      currentModelBreakdown = body.modelBreakdown || [];
      renderFindings(body.findings || []);
      renderCoverage(body.coverage || null);
      renderApprovals(body.approvals || []);
      renderTelemetry(body.task || undefined, body.usage || undefined, body.outcome || undefined);
      if (Array.isArray(body.sessions) && body.sessions.length) {
        renderSessionsRail(body.sessions);
      }
      renderOverview();
      updateContinueBanner();
      if (activeTab === 'graph') loadGraph();
      if (activeTab === 'broadcast') loadBroadcast();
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
      if (Array.isArray(body.profiles) && body.profiles.length) currentProfiles = body.profiles;
      if (Array.isArray(body.agents) && body.agents.length) currentAgents = body.agents;
      const sessions = Array.isArray(body.sessions) ? body.sessions : [];
      const hadInvalidSession = sessions.length > 0 && !sessions.some((s) => s.id === activeSession);
      if (hadInvalidSession) {
        const fallbackSess = sessions.find((s) => s.id === 'plan') || sessions[0];
        activeSession = fallbackSess ? fallbackSess.id : 'plan';
      }
      if (body.watchdog) renderWatchdog(body.watchdog);
      renderTelemetry(body.task || null, body.usage || null, body.outcome || null);
      renderApprovals(body.approvals || []);
      renderSessionsRail(sessions);
      if (hadInvalidSession) {
        selectSession(activeSession);
      } else {
        renderEntries(body.messages || [], body.activity || []);
      }
      renderOverview();
      updateContinueBanner();
      if (activeTab === 'graph') loadGraph();
      if (activeTab === 'broadcast') loadBroadcast();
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
      /* Hydrate Findings, Coverage & Model breakdown right after SSE connects so
         those tabs never stay empty while live SSE is active. */
      refreshWorkspaceResults({ force: true });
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
        if (act.kind === 'result') {
          liveActivitySessions.delete(act.session);
          const match = currentSessions.find((s) => s.id === act.session);
          if (match && match.group === 'worker' && !TERMINAL_SESSION_STATES.has(String(match.state || '').toLowerCase())) {
            match.state = 'done';
          }
          renderSessionsRail(currentSessions);
        } else {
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
      }
      /* If the user is watching a freshly continued task with 0 entries yet, auto-follow
         the first live session that emits output so the terminal never stays blank. */
      if (act.session && act.session !== activeSession && renderedKeys.size === 0 && act.kind !== 'usage') {
        activeSession = act.session;
        renderSessionsRail(currentSessions);
      }
      if (!act.session || act.session === activeSession) {
        upsertEntry(`act:${act.id || Date.now()}`, act);
      }
    });

    es.addEventListener('watchdog', (ev) => {
      const wd = safeParse(ev.data);
      if (wd) renderWatchdog(wd);
    });

    es.addEventListener('usage', (ev) => {
      const usage = safeParse(ev.data);
      if (usage) {
        renderTelemetry(undefined, usage, undefined);
        renderOverview();
      updateContinueBanner();
      if (activeTab === 'graph') loadGraph();
      if (activeTab === 'broadcast') loadBroadcast();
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
      if (Array.isArray(payload.profiles) && payload.profiles.length) currentProfiles = payload.profiles;
      if (Array.isArray(payload.agents) && payload.agents.length) currentAgents = payload.agents;
      if (payload.total || payload.outcome) {
        renderTelemetry(undefined, payload.total || undefined, payload.outcome || undefined);
        const reportedFindings = Number(payload.outcome && payload.outcome.findings && payload.outcome.findings.total) || 0;
        if (reportedFindings !== currentFindings.length || activeTab === 'findings' || activeTab === 'coverage') {
          refreshWorkspaceResults({ force: reportedFindings !== currentFindings.length });
        }
      }
      if (Array.isArray(payload.sessions)) renderSessionsRail(payload.sessions);
      else renderSessionHeader();
      renderOverview();
      updateContinueBanner();
      if (activeTab === 'graph') loadGraph();
      if (activeTab === 'broadcast') loadBroadcast();
    });

    es.addEventListener('task', (ev) => {
      const task = safeParse(ev.data);
      if (task) {
        renderTelemetry(task, undefined, undefined);
        renderSessionsRail(currentSessions);
        renderOverview();
      updateContinueBanner();
      if (activeTab === 'graph') loadGraph();
      if (activeTab === 'broadcast') loadBroadcast();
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
      currentModelBreakdown = body.modelBreakdown || [];
      renderFindings(body.findings || []);
      renderCoverage(body.coverage || null);
      renderApprovals(body.approvals || []);
      if (body.watchdog) renderWatchdog(body.watchdog);
      renderTelemetry(body.task || null, body.usage || null, body.outcome || null);
      renderSessionsRail(body.sessions || []);
      renderEntries(body.messages || [], body.activity || []);
      renderOverview();
      updateContinueBanner();
      if (activeTab === 'graph') loadGraph();
      if (activeTab === 'broadcast') loadBroadcast();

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
    currentModelBreakdown = [];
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

  let proxyCountdownState = { nextRotateAt: null, autoRotate: false, deferredReason: null, ticker: null };

  function renderProxyCountdown() {
    const el = byId('artex-proxy-countdown');
    if (!el) return;
    if (!proxyCountdownState.autoRotate) {
      el.textContent = 'timer off';
      el.style.color = '';
      return;
    }
    if (proxyCountdownState.deferredReason) {
      el.textContent = proxyCountdownState.deferredReason;
      el.style.color = 'var(--warn, #f5b942)';
      return;
    }
    if (!proxyCountdownState.nextRotateAt) {
      el.textContent = 'armed';
      el.style.color = 'var(--ok, #35d39a)';
      return;
    }
    const remSec = Math.max(0, Math.round((new Date(proxyCountdownState.nextRotateAt).getTime() - Date.now()) / 1000));
    const m = Math.floor(remSec / 60);
    const s = remSec % 60;
    el.textContent = `next rotate ${m}m ${String(s).padStart(2, '0')}s`;
    el.style.color = 'var(--ok, #35d39a)';
    if (remSec === 0) {
      refreshProxyState().catch(() => {});
    }
  }

  function populateArtexProxyProfiles(profiles, selectedId = null) {
    const sel = byId('artex-proxy-profile');
    if (!sel) return;
    const list = Array.isArray(profiles) ? profiles : [];
    const prev = selectedId || sel.value;
    sel.innerHTML = '';
    if (!list.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No private profiles';
      sel.appendChild(opt);
      return;
    }
    for (const p of list) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = `${p.name} (${p.displayUrl})`;
      sel.appendChild(opt);
    }
    if (prev && list.some((p) => p.id === prev)) sel.value = prev;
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
      if (Array.isArray(body.profiles)) {
        populateArtexProxyProfiles(body.profiles, body.state?.profileId || null);
      }
      if (!body.configured) {
        el.textContent = `ARTEX unwired (${body.pool?.live || 0} Nexus exit(s) cached)`;
        return;
      }
      const st = body.state || {};
      const masked = body.artex ? body.artex.globalProxySet : Boolean(st.lastProxy);
      if (masked) {
        const cls = st.egressClass || (st.lastMode === 'profile' ? 'private' : (st.lastMode === 'manual' ? 'manual' : 'public'));
        const prefix = cls === 'private'
          ? `PRIVATE (auth-safe)${st.profileName ? ` · ${st.profileName}` : ''}`
          : (cls === 'manual' ? 'MANUAL' : 'PUBLIC (recon only)');
        const parts = [
          prefix,
          st.lastIp ? st.lastIp : (st.lastProxy || 'active'),
          st.lastMs ? `${st.lastMs}ms` : '',
          st.autoRotate ? `timer ${st.intervalMin}m${st.nonInterrupting !== false ? ' (safe)' : ''}` : '',
        ].filter(Boolean);
        el.textContent = parts.join(' · ');
        el.style.color = 'var(--ok, #35d39a)';
      } else {
        el.textContent = `DIRECT (unmasked · ${body.pool?.live || 0} proven exit(s) ready)`;
        el.style.color = 'var(--warn, #f5b942)';
      }
      const sel = byId('artex-proxy-interval');
      if (sel) sel.value = st.autoRotate ? String(st.intervalMin || 15) : '0';
      const safeCb = byId('artex-proxy-safe');
      if (safeCb && st.nonInterrupting !== undefined) safeCb.checked = Boolean(st.nonInterrupting);
      proxyCountdownState.autoRotate = Boolean(st.autoRotate);
      proxyCountdownState.nextRotateAt = st.nextRotateAt || null;
      proxyCountdownState.deferredReason = st.deferredReason || null;
      renderProxyCountdown();
      if (!proxyCountdownState.ticker) {
        proxyCountdownState.ticker = setInterval(renderProxyCountdown, 1000);
      }
    } catch (_) {
      el.textContent = 'status error';
    }
  }

  async function syncArtexProxyAction({ mode = 'auto', profileId = '', rotate = false, autoRotate = undefined, timerOnly = false, btn = null }) {
    const el = byId('artex-proxy-state');
    const sel = byId('artex-proxy-interval');
    const safeCb = byId('artex-proxy-safe');
    const intervalMin = sel ? Number(sel.value) : 15;
    const nonInterrupting = safeCb ? Boolean(safeCb.checked) : true;
    const effectiveAutoRotate = autoRotate !== undefined ? autoRotate : ((mode === 'off' || mode === 'profile') ? false : intervalMin > 0);
    if (mode === 'profile' && !profileId) {
      setStatus('Select or create a private egress profile in Console → Egress first.', true);
      return;
    }
    const orig = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = mode === 'off' ? 'Clearing…' : (mode === 'profile' ? 'Applying…' : (rotate ? 'Rotating…' : 'Proving…'));
    }
    if (el && !timerOnly) {
      el.textContent = mode === 'off'
        ? 'Clearing ARTEX proxy…'
        : (mode === 'profile'
          ? 'Verifying & pushing private egress profile to ARTEX…'
          : 'Scraping & verifying live exits for ARTEX (5–15s)…');
      el.style.color = '';
    }
    try {
      const res = await fetch('/api/artex/proxy/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({
          mode,
          profileId: mode === 'profile' ? profileId : undefined,
          rotate,
          autoRotate: effectiveAutoRotate,
          intervalMin: intervalMin > 0 ? intervalMin : 15,
          nonInterrupting,
          timerOnly,
          refresh: mode === 'auto' && !rotate && !timerOnly,
        }),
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
      if (timerOnly) {
        setStatus(effectiveAutoRotate
          ? `IP rotation timer set to every ${intervalMin}m (${nonInterrupting ? 'non-interrupting: waits for quiet gap' : 'immediate'}).`
          : 'IP auto-rotation timer disabled (current proxy unchanged).');
      } else if (mode === 'off') {
        setStatus('ARTEX global proxy cleared (direct egress).');
      } else if (mode === 'profile') {
        setStatus(`ARTEX set to PRIVATE (auth-safe) profile ${body.profileName || body.profileId} (${body.proxy}${body.ip ? ` · ${body.ip}` : ''}). Public auto-rotation disabled.`);
      } else {
        setStatus(`ARTEX masked via ${body.proxy}${body.ip ? ` (egress ${body.ip}` : ''}${body.ms ? `, ${body.ms} ms)` : (body.ip ? ')' : '')}${body.state?.autoRotate ? ` · auto-rotating every ${body.state.intervalMin}m${body.state.nonInterrupting ? ' (non-interrupting)' : ''}` : ''}.`);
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

  function renderWatchdog(wd) {
    const el = byId('artex-stat-burn');
    if (!el) return;
    if (!wd || typeof wd !== 'object') {
      el.textContent = '—';
      el.style.color = '';
      return;
    }
    const rate = Number(wd.tokensPerMin) || 0;
    const rateTxt = rate >= 1000 ? `${(rate / 1000).toFixed(1)}k tok/m` : (rate > 0 ? `${rate} tok/m` : 'idle');
    const stalled = Array.isArray(wd.stalledWorkers) ? wd.stalledWorkers : [];
    if (stalled.length) {
      el.textContent = `STALLED (${stalled.length}) · ${rateTxt}`;
      el.style.color = 'var(--warn, #f5b942)';
      el.title = stalled.map((w) => `${w.session}: ${w.toolCalls} tool calls without progress`).join('\n');
    } else {
      el.textContent = wd.budgetPct ? `${rateTxt} · ${wd.budgetPct}%` : rateTxt;
      el.style.color = '';
      el.title = 'Rolling token burn rate & worker stall watchdog';
    }
  }

  async function controlArtexTask(action, btn = null) {
    const taskId = activeTaskId();
    if (!taskId) return setStatus('Enter an ARTEX task id first.', true);
    const orig = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = `${action}…`;
    }
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ action }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Task ${action} failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        return;
      }
      setStatus(`ARTEX task #${taskId}: ${action} accepted.`);
    } catch (err) {
      setStatus(`Task ${action} error: ${err.message}`, true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = orig;
      }
    }
  }

  async function syncLearningsToNexus() {
    const taskId = activeTaskId();
    const btn = byId('btn-artex-learn');
    if (!taskId) return setStatus('Enter an ARTEX task id before syncing learnings.', true);
    const orig = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Syncing…';
    }
    setStatus(`Parsing ARTEX task #${taskId} facts, endpoints, and coverage into Nexus…`);
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/learn`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({}),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Sync learnings failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        return;
      }
      const l = body.learned || {};
      setStatus(
        `Synced task #${taskId} (${body.target}): +${l.assetsAdded || 0} in-scope asset(s), `
        + `${l.traitsWritten || 0} trait(s) (${(l.notApplicable || []).length} not-applicable, ${(l.covered || []).length} covered), `
        + `${l.outOfScopeSkipped || 0} out-of-scope skipped.`,
      );
    } catch (err) {
      setStatus(`Sync learnings error: ${err.message}`, true);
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
    const learnBtn = byId('btn-artex-learn');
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
    const proxyPrivateBtn = byId('btn-artex-proxy-private');
    const proxyProfileSel = byId('artex-proxy-profile');
    const bridgeRefreshBtn = byId('btn-artex-refresh');
    const input = byId('artex-chat-input');
    const recTask = byId('artex-task-id');
    const chatTask = byId('artex-chat-task');

    for (const tabBtn of document.querySelectorAll('#artex-ws-tabs [data-artex-tab]')) {
      tabBtn.addEventListener('click', () => switchTab(tabBtn.dataset.artexTab));
    }

    if (streamBtn) streamBtn.addEventListener('click', () => toggleStream());
    if (loadBtn) loadBtn.addEventListener('click', () => loadChat());
    if (learnBtn) learnBtn.addEventListener('click', () => syncLearningsToNexus());
    const contBtn = byId('btn-artex-continue');
    const bannerContBtn = byId('btn-artex-banner-continue');
    const bannerFollowBtn = byId('btn-artex-banner-followup');
    const ctrlPauseBtn = byId('btn-artex-ctrl-pause');
    const ctrlResumeBtn = byId('btn-artex-ctrl-resume');
    if (contBtn) contBtn.addEventListener('click', () => continueTaskDirectly({ btn: contBtn }));
    if (bannerContBtn) bannerContBtn.addEventListener('click', () => continueTaskDirectly({ btn: bannerContBtn }));
    if (bannerFollowBtn) bannerFollowBtn.addEventListener('click', () => continueTaskDirectly({ asFollowUp: true, btn: bannerFollowBtn }));
    if (ctrlPauseBtn) ctrlPauseBtn.addEventListener('click', () => controlArtexTask('pause', ctrlPauseBtn));
    if (ctrlResumeBtn) ctrlResumeBtn.addEventListener('click', () => controlArtexTask('resume', ctrlResumeBtn));
    if (sendBtn) sendBtn.addEventListener('click', () => sendPrompt());
    if (clearBtn) clearBtn.addEventListener('click', () => clearChat());
    if (copyBtn) copyBtn.addEventListener('click', () => copyText(input ? input.value.trim() : '', 'prompt'));
    if (gapsBtn) gapsBtn.addEventListener('click', () => insertContext('gaps'));
    if (surfaceBtn) surfaceBtn.addEventListener('click', () => insertContext('surface'));
    if (conflictsBtn) conflictsBtn.addEventListener('click', () => insertContext('conflicts'));
    if (repRefresh) repRefresh.addEventListener('click', () => loadReport());
    if (repCopy) repCopy.addEventListener('click', () => copyText(currentReportMd, 'report markdown'));
    if (proxyAutoBtn) proxyAutoBtn.addEventListener('click', () => syncArtexProxyAction({ mode: 'auto', btn: proxyAutoBtn }));
    if (proxyRotateBtn) proxyRotateBtn.addEventListener('click', () => syncArtexProxyAction({ mode: 'auto', rotate: true, btn: proxyRotateBtn }));
    if (proxyOffBtn) proxyOffBtn.addEventListener('click', () => syncArtexProxyAction({ mode: 'off', autoRotate: false, btn: proxyOffBtn }));
    if (proxyPrivateBtn) {
      proxyPrivateBtn.addEventListener('click', () => syncArtexProxyAction({
        mode: 'profile',
        profileId: proxyProfileSel ? proxyProfileSel.value : '',
        autoRotate: false,
        btn: proxyPrivateBtn,
      }));
    }
    window.addEventListener('nexus:egress-profiles-updated', (ev) => {
      if (Array.isArray(ev?.detail)) populateArtexProxyProfiles(ev.detail);
    });
    const proxyIntSel = byId('artex-proxy-interval');
    const proxySafeCb = byId('artex-proxy-safe');
    if (proxyIntSel) proxyIntSel.addEventListener('change', () => syncArtexProxyAction({ timerOnly: true }));
    if (proxySafeCb) proxySafeCb.addEventListener('change', () => syncArtexProxyAction({ timerOnly: true }));
    if (bridgeRefreshBtn) bridgeRefreshBtn.addEventListener('click', () => refreshProxyState());

    /* Exploration graph toolbar */
    for (const btn of document.querySelectorAll('#artex-graph-filters [data-graph-kind]')) {
      btn.addEventListener('click', () => {
        graphState.kindFilter = btn.dataset.graphKind || '';
        for (const b of document.querySelectorAll('#artex-graph-filters [data-graph-kind]')) {
          b.classList.toggle('is-active', b === btn);
        }
        renderHorizontalGraph();
      });
    }
    const gSearch = byId('artex-graph-search');
    if (gSearch) gSearch.addEventListener('input', () => { graphState.search = gSearch.value; renderHorizontalGraph(); });
    if (byId('btn-artex-graph-zin')) byId('btn-artex-graph-zin').addEventListener('click', () => { graphState.zoom = Math.min(1.6, +(graphState.zoom + 0.15).toFixed(2)); renderHorizontalGraph(); });
    if (byId('btn-artex-graph-zout')) byId('btn-artex-graph-zout').addEventListener('click', () => { graphState.zoom = Math.max(0.55, +(graphState.zoom - 0.15).toFixed(2)); renderHorizontalGraph(); });
    if (byId('btn-artex-graph-reset')) byId('btn-artex-graph-reset').addEventListener('click', () => { graphState.zoom = 1; graphState.selectedId = null; renderHorizontalGraph(); renderGraphInspector(null); });
    if (byId('btn-artex-graph-refresh')) byId('btn-artex-graph-refresh').addEventListener('click', () => loadGraph({ force: true }));

    /* Broadcast board toolbar */
    for (const btn of document.querySelectorAll('#artex-broadcast-kinds [data-bc-kind]')) {
      btn.addEventListener('click', () => {
        bcState.kind = btn.dataset.bcKind || '';
        for (const b of document.querySelectorAll('#artex-broadcast-kinds [data-bc-kind]')) {
          b.classList.toggle('is-active', b === btn);
        }
        loadBroadcast(1);
      });
    }
    const bcStateSel = byId('artex-broadcast-state');
    if (bcStateSel) bcStateSel.addEventListener('change', () => { bcState.state = bcStateSel.value; loadBroadcast(1); });
    const bcSearch = byId('artex-broadcast-search');
    let bcDebounce = null;
    if (bcSearch) {
      bcSearch.addEventListener('input', () => {
        bcState.q = bcSearch.value.trim();
        clearTimeout(bcDebounce);
        bcDebounce = setTimeout(() => loadBroadcast(1), 250);
      });
    }
    const bcOrderBtn = byId('btn-artex-broadcast-order');
    if (bcOrderBtn) {
      bcOrderBtn.addEventListener('click', () => {
        bcState.order = bcState.order === 'desc' ? 'asc' : 'desc';
        bcOrderBtn.textContent = bcState.order === 'desc' ? 'Newest first' : 'Oldest first';
        loadBroadcast(1);
      });
    }
    if (byId('btn-artex-broadcast-refresh')) byId('btn-artex-broadcast-refresh').addEventListener('click', () => loadBroadcast(null, { force: true }));
    if (byId('btn-artex-bc-prev')) byId('btn-artex-bc-prev').addEventListener('click', () => loadBroadcast(bcState.page - 1));
    if (byId('btn-artex-bc-next')) byId('btn-artex-bc-next').addEventListener('click', () => loadBroadcast(bcState.page + 1));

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
