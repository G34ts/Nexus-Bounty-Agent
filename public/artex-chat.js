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
  let currentOperatorRequests = [];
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

  let liveTimerInterval = null;
  const autoFlushedTasks = new Set();
  const seenAlertApprovalIds = new Set();
  const seenAlertOpReqIds = new Set();
  const seenAlertFindingIds = new Set();
  const seenAuthAlertTasks = new Set();
  const dismissedAuthAlertTasks = new Set();
  let lastImportedSurface = null;

  function playAlertChime(kind = 'approval') {
    const toggle = byId('artex-alert-sound');
    if (toggle && !toggle.checked) return;
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      const ctx = new Ctx();
      const now = ctx.currentTime;
      const freqs = kind === 'finding' ? [660, 880, 1100] : [587.33, 880];
      freqs.forEach((f, idx) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(f, now + idx * 0.11);
        gain.gain.setValueAtTime(0.0001, now + idx * 0.11);
        gain.gain.exponentialRampToValueAtTime(0.07, now + idx * 0.11 + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + idx * 0.11 + 0.18);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + idx * 0.11);
        osc.stop(now + idx * 0.11 + 0.2);
      });
      setTimeout(() => { try { ctx.close(); } catch (_) {} }, 700);
    } catch (_) { /* autoplay policy or unsupported audio context */ }
  }

  async function maybeTriggerAutoFlush(info) {
    if (!info || !info.isTicking || info.timeoutSec < 600 || info.remainingSec === null || info.remainingSec > 180) return;
    const toggle = byId('artex-auto-flush');
    if (toggle && !toggle.checked) return;
    const tid = activeTaskId();
    if (!tid || autoFlushedTasks.has(tid)) return;
    autoFlushedTasks.add(tid);
    setStatus(`T-${Math.max(1, Math.round(info.remainingSec / 60))}m before timeout: auto-sending 90s conclude flush for task #${tid}…`);
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(tid)}/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ action: 'conclude', reason: 'Auto-flush 3 minutes before task timeout so workers bind traffic and wrap up cleanly.' }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok && body.ok) {
        appendLocalMessage({
          role: 'system',
          worker: 'watchdog',
          content: `Auto-flush triggered at ${formatClock(info.remainingSec)} remaining: instructed active workers to finalize evidence, bind proof traffic, and wrap up before timeout.`,
          at: new Date().toISOString(),
        });
      }
    } catch (_) { /* best effort */ }
  }

  function formatClock(totalSeconds) {
    const s = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    const mm = String(m).padStart(2, '0');
    const ss = String(r).padStart(2, '0');
    return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
  }

  function parseTimestampMs(raw) {
    if (raw === null || raw === undefined || raw === '') return null;
    if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
      return raw < 1e12 ? raw * 1000 : raw;
    }
    const n = Number(raw);
    if (Number.isFinite(n) && n > 1e8) return n < 1e12 ? n * 1000 : n;
    const ms = Date.parse(String(raw));
    return Number.isFinite(ms) ? ms : null;
  }

  function computeTaskTiming() {
    const t = currentTask;
    const o = currentOutcome;
    if (!t && !o) return null;

    const tState = String((o && o.status) || (t && (t.status || t.state)) || '').toLowerCase();
    const isTerminal = isTaskTerminalState(tState);
    const isPaused = tState === 'paused' || Boolean(t && t.paused);
    const startMs = parseTimestampMs(
      (t && (t.first_run_at || t.started_at || t.created_unix || t.created_at)) || null,
    );
    const endMs = parseTimestampMs(
      (t && (t.completed_unix || t.completed_at || t.last_activity_unix)) || null,
    );
    const pausedMs = parseTimestampMs(t && t.paused_at);
    const deadlineMs = parseTimestampMs(t && t.deadline_at);

    let timeoutSec = Number((t && (t.timeout_seconds || t.timeoutSeconds)) || 0);
    if ((!Number.isFinite(timeoutSec) || timeoutSec <= 0) && deadlineMs && startMs && deadlineMs > startMs) {
      timeoutSec = Math.round((deadlineMs - startMs) / 1000);
    }
    if (!Number.isFinite(timeoutSec) || timeoutSec < 0) timeoutSec = 0;

    const wallSec = Number(o && o.wall_seconds) || 0;
    let elapsedSec = 0;
    if (isTerminal) {
      if (wallSec > 0) elapsedSec = Math.round(wallSec);
      else if (startMs && endMs && endMs >= startMs) elapsedSec = Math.round((endMs - startMs) / 1000);
    } else if (isPaused) {
      if (wallSec > 0) elapsedSec = Math.round(wallSec);
      else if (startMs && pausedMs && pausedMs >= startMs) elapsedSec = Math.round((pausedMs - startMs) / 1000);
      else if (startMs) elapsedSec = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
    } else {
      const liveSec = startMs ? Math.max(0, Math.floor((Date.now() - startMs) / 1000)) : 0;
      elapsedSec = Math.max(Math.round(wallSec), liveSec);
    }

    const remainingSec = timeoutSec > 0 ? Math.max(0, timeoutSec - elapsedSec) : null;
    const pct = timeoutSec > 0 ? Math.min(100, Math.round((elapsedSec / timeoutSec) * 100)) : null;
    return {
      tState,
      isTerminal,
      isPaused,
      isTicking: !isTerminal && !isPaused && Boolean(startMs || wallSec > 0),
      elapsedSec,
      timeoutSec,
      remainingSec,
      pct,
    };
  }

  function updateLiveTimerDisplay() {
    const info = computeTaskTiming();
    const pill = byId('artex-live-timer');
    const taskEl = byId('artex-stat-task');
    const bar = byId('artex-time-bar');
    const fill = byId('artex-time-bar-fill');

    if (!info) {
      if (pill) pill.hidden = true;
      if (bar) bar.hidden = true;
      return;
    }

    const elapsedStr = formatClock(info.elapsedSec);
    const limitStr = info.timeoutSec > 0 ? formatClock(info.timeoutSec) : '';
    const leftStr = info.remainingSec !== null ? formatClock(info.remainingSec) : '';
    const isDanger = info.pct !== null && info.pct >= 90;
    const isWarn = info.pct !== null && info.pct >= 75 && !isDanger;

    if (pill) {
      pill.hidden = false;
      if (info.isTerminal) {
        const icon = info.tState === 'done' || info.tState === 'completed' ? '✓' : '⏱';
        pill.textContent = limitStr
          ? `${icon} ${elapsedStr} / ${limitStr} (${info.tState})`
          : `${icon} ${elapsedStr} (${info.tState})`;
        pill.className = `artex-timer-pill${(info.tState === 'done' || info.tState === 'completed') ? ' is-done' : (info.tState === 'timeout' ? ' is-danger' : '')}`;
      } else if (info.isPaused) {
        pill.textContent = limitStr
          ? `⏸ ${elapsedStr} / ${limitStr} · paused`
          : `⏸ ${elapsedStr} · paused`;
        pill.className = 'artex-timer-pill is-warn';
      } else {
        pill.textContent = limitStr
          ? `⏱ ${elapsedStr} / ${limitStr} · ${leftStr} left`
          : `⏱ ${elapsedStr} elapsed`;
        pill.className = `artex-timer-pill${isDanger ? ' is-danger' : isWarn ? ' is-warn' : ' is-running'}`;
      }
      pill.title = limitStr
        ? `Elapsed ${elapsedStr} of ${limitStr} timeout (${leftStr} remaining)`
        : `Elapsed scan time: ${elapsedStr}`;
    }

    if (taskEl) {
      const timeLabel = limitStr ? `${elapsedStr} / ${limitStr}` : elapsedStr;
      const parts = [info.tState, timeLabel].filter(Boolean);
      taskEl.textContent = parts.length ? parts.join(' · ') : '—';
      taskEl.title = limitStr
        ? `${info.tState || 'task'} · elapsed ${elapsedStr} / ${limitStr} (${leftStr} left)`
        : `${info.tState || 'task'} · elapsed ${elapsedStr}`;
    }

    if (bar && fill) {
      if (info.pct !== null) {
        bar.hidden = false;
        fill.style.width = `${info.pct}%`;
        fill.className = isDanger ? 'is-danger' : isWarn ? 'is-warn' : '';
      } else {
        bar.hidden = true;
      }
    }
    void maybeTriggerAutoFlush(info);
  }

  function syncLiveTimerTicker(shouldTick) {
    if (shouldTick) {
      if (!liveTimerInterval) {
        liveTimerInterval = setInterval(updateLiveTimerDisplay, 1000);
      }
    } else if (liveTimerInterval) {
      clearInterval(liveTimerInterval);
      liveTimerInterval = null;
    }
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

    if (taskEl) {
      taskEl.className = `artex-metric-val${isRunning ? ' artex-state--running'
        : (tState === 'done' || tState === 'completed') ? ' artex-state--done'
          : (tState === 'timeout' || tState === 'exhausted') ? ' artex-state--exhausted'
            : (tState === 'failed' || tState === 'error' || tState === 'blocked') ? ' artex-state--err'
              : ''}`;
    }
    updateLiveTimerDisplay();
    const timing = computeTaskTiming();
    syncLiveTimerTicker(Boolean(timing && timing.isTicking));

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

    /* Keep composer button & placeholder aligned with activeSession routing */
    const sendBtn = byId('btn-artex-chat-send');
    const chatInput = byId('artex-chat-input');
    const intentMatch = /^intent:(\d+)$/i.exec(String(activeSession || ''));
    if (sendBtn && !sendBtn.disabled) {
      sendBtn.textContent = intentMatch ? `Reply to worker #${intentMatch[1]}` : 'Send to Main Agent';
    }
    if (chatInput) {
      chatInput.placeholder = intentMatch
        ? `Reply directly to Worker #${intentMatch[1]} (wakes paused ask_operator)… (Ctrl+Enter to send)`
        : 'Send prompt to Main Agent (steers task & planner)… (Ctrl+Enter to send)';
    }
  }

  function renderOperatorRequests(requests = []) {
    currentOperatorRequests = Array.isArray(requests) ? requests : [];
    let hasNewOpReq = false;
    for (const r of currentOperatorRequests) {
      const k = `${activeTaskId()}:${r && r.intentId}`;
      if (r && r.intentId && !seenAlertOpReqIds.has(k)) {
        seenAlertOpReqIds.add(k);
        hasNewOpReq = true;
      }
    }
    if (hasNewOpReq) playAlertChime('approval');
    const host = byId('artex-operator-requests');
    if (!host) return;
    host.textContent = '';

    if (!currentOperatorRequests.length) {
      host.hidden = true;
      return;
    }

    host.hidden = false;
    for (const req of currentOperatorRequests) {
      const card = document.createElement('div');
      card.className = 'artex-opreq-card';
      card.dataset.intentId = String(req.intentId || '');

      const head = document.createElement('div');
      head.className = 'artex-opreq-head';
      const title = document.createElement('strong');
      title.textContent = `Worker #${req.intentId} requested operator input · ${req.label || req.session}`;
      const jumpBtn = document.createElement('button');
      jumpBtn.type = 'button';
      jumpBtn.className = 'artex-pill-btn';
      jumpBtn.textContent = `Open worker #${req.intentId}`;
      jumpBtn.addEventListener('click', () => {
        if (activeTab !== 'sessions') switchTab('sessions');
        selectSession(req.session || `intent:${req.intentId}`);
      });
      head.appendChild(title);
      head.appendChild(jumpBtn);

      const qPre = document.createElement('pre');
      qPre.className = 'artex-opreq-q';
      qPre.textContent = req.question || 'Worker paused waiting for operator input.';

      const replyRow = document.createElement('div');
      replyRow.className = 'artex-opreq-reply';
      const ta = document.createElement('textarea');
      ta.className = 'input';
      ta.rows = 2;
      ta.placeholder = `Reply to Worker #${req.intentId} (e.g. paste token, snippet output, or "skip this and work independently")…`;
      const sendBtn = document.createElement('button');
      sendBtn.type = 'button';
      sendBtn.className = 'artex-pill-btn artex-pill-btn--primary';
      sendBtn.textContent = `Reply & resume #${req.intentId}`;

      const doReply = async () => {
        const msg = String(ta.value || '').trim();
        const tid = activeTaskId();
        if (!tid || !msg) {
          setStatus('Type a reply for the paused worker first.', true);
          return;
        }
        sendBtn.disabled = true;
        sendBtn.textContent = 'Sending…';
        try {
          const res = await fetch(`/api/artex/tasks/${encodeURIComponent(tid)}/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
            body: JSON.stringify({ message: msg, session: req.session || `intent:${req.intentId}`, intentId: req.intentId }),
          });
          const body = await res.json().catch(() => ({}));
          if (!res.ok || !body.ok) {
            setStatus(`Worker #${req.intentId} reply failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
            sendBtn.disabled = false;
            sendBtn.textContent = `Reply & resume #${req.intentId}`;
            return;
          }
          ta.value = '';
          setStatus(`Reply delivered to Worker #${req.intentId} — worker resumed.`);
          renderOperatorRequests(currentOperatorRequests.filter((r) => String(r.intentId) !== String(req.intentId)));
          if (activeSession === (req.session || `intent:${req.intentId}`)) {
            appendLocalMessage({ role: 'operator', worker: 'operator', content: msg, at: new Date().toISOString() });
          }
        } catch (err) {
          setStatus(`Worker reply error: ${err.message}`, true);
          sendBtn.disabled = false;
          sendBtn.textContent = `Reply & resume #${req.intentId}`;
        }
      };

      sendBtn.addEventListener('click', () => { void doReply(); });
      ta.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          void doReply();
        }
      });

      replyRow.appendChild(ta);
      replyRow.appendChild(sendBtn);
      card.appendChild(head);
      card.appendChild(qPre);
      card.appendChild(replyRow);
      host.appendChild(card);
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

    /* Standard card for text, operator user prompt, worker ask_operator request, result, error, or generic message */
    const row = document.createElement('div');
    const isOpReqMsg = /^OPERATOR INPUT REQUESTED:/i.test(String(msg.content || '').trim());
    const roleClass = msg.isError || kind === 'error'
      ? 'error'
      : isOpReqMsg
        ? 'opreq'
        : kind === 'result'
          ? 'result'
          : (msg.role || 'agent');
    row.className = `artex-chat-msg artex-chat-msg--${roleClass}`;
    if (entryKey) row.dataset.entryKey = entryKey;

    const head = document.createElement('div');
    head.className = 'artex-chat-msg-head';
    const roleEl = document.createElement('b');
    const tag = isOpReqMsg
      ? 'Worker · Operator input requested'
      : msg.tool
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


  /* Shared mutable state mirror for extracted Phase 3D modules */
  const st = {
    get currentTask() { return currentTask; },
    set currentTask(v) { currentTask = v; },
    get currentOutcome() { return currentOutcome; },
    set currentOutcome(v) { currentOutcome = v; },
    get currentUsage() { return currentUsage; },
    set currentUsage(v) { currentUsage = v; },
    get currentFindings() { return currentFindings; },
    set currentFindings(v) { currentFindings = v; },
    get currentCoverage() { return currentCoverage; },
    set currentCoverage(v) { currentCoverage = v; },
    get currentProfiles() { return currentProfiles; },
    set currentProfiles(v) { currentProfiles = v; },
    get currentAgents() { return currentAgents; },
    set currentAgents(v) { currentAgents = v; },
    get currentModelBreakdown() { return currentModelBreakdown; },
    set currentModelBreakdown(v) { currentModelBreakdown = v; },
    get currentReportMd() { return currentReportMd; },
    set currentReportMd(v) { currentReportMd = v; },
    get currentApprovals() { return currentApprovals; },
    set currentApprovals(v) { currentApprovals = v; },
  };

  const resultsMod = window.NexusArtex && typeof window.NexusArtex.createResultsModule === 'function'
    ? window.NexusArtex.createResultsModule({
      byId,
      st,
      activeTaskId,
      nexusTokenHeader,
      formatInt,
      formatDuration,
      formatCompact,
      setStatus,
      decideApproval: (...args) => decideApproval(...args),
      batchDecideApprovals: (...args) => batchDecideApprovals(...args),
      switchTab: (...args) => switchTab(...args),
    })
    : null;

  const renderOverview = (...a) => resultsMod && resultsMod.renderOverview(...a);
  const renderFindings = (list = [], ...rest) => {
    const arr = Array.isArray(list) ? list : [];
    let hasNew = false;
    if (seenAlertFindingIds.size > 0 || (activeSource && arr.length > 0)) {
      for (const f of arr) {
        const k = `${activeTaskId()}:${f && (f.id || f.findingId)}`;
        if (f && (f.id || f.findingId) && !seenAlertFindingIds.has(k)) {
          seenAlertFindingIds.add(k);
          if (activeSource) hasNew = true;
        }
      }
    } else {
      for (const f of arr) {
        if (f && (f.id || f.findingId)) seenAlertFindingIds.add(`${activeTaskId()}:${f.id || f.findingId}`);
      }
    }
    if (hasNew) playAlertChime('finding');
    return resultsMod && resultsMod.renderFindings(arr, ...rest);
  };
  const renderCoverage = (...a) => resultsMod && resultsMod.renderCoverage(...a);
  const renderApprovals = (list = [], ...rest) => {
    const arr = Array.isArray(list) ? list : [];
    let hasNew = false;
    for (const a of arr) {
      const k = `${activeTaskId()}:${a && a.id}`;
      if (a && a.id && !seenAlertApprovalIds.has(k)) {
        seenAlertApprovalIds.add(k);
        hasNew = true;
      }
    }
    if (hasNew) playAlertChime('approval');
    return resultsMod && resultsMod.renderApprovals(arr, ...rest);
  };
  const loadReport = (...a) => resultsMod && resultsMod.loadReport(...a);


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

  async function refreshWorkspaceResults(arg = {}) {
    const opts = typeof arg === 'string' ? { taskId: arg, force: true } : (arg || {});
    const force = Boolean(opts.force);
    const taskId = opts.taskId || activeTaskId();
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
      if (Array.isArray(body.operatorRequests)) renderOperatorRequests(body.operatorRequests);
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
      const isTerminal = ['timeout', 'timed_out', 'completed', 'done', 'failed', 'error', 'cancelled', 'stopped'].includes(status);
      detailEl.textContent = isTerminal
        ? `Task #${taskId} ended (${status}). Click Continue directly to launch a linked continuation inheriting all discovered facts, assets, scope & constraints with a fresh 4h budget.`
        : (pausedCount > 0 || exhaustedCount > 0 || blockedCount > 0)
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


  const graphMod = window.NexusArtex && typeof window.NexusArtex.createGraphModule === 'function'
    ? window.NexusArtex.createGraphModule({
      byId,
      activeTaskId,
      nexusTokenHeader,
      rerunSingleIntent: (...a) => rerunSingleIntent(...a),
      switchTab: (...a) => switchTab(...a),
      selectSession: (...a) => selectSession(...a),
    })
    : null;

  const graphState = graphMod ? graphMod.graphState : { nodes: [], edges: [], kindFilter: '', search: '', zoom: 1, selectedId: null };
  const bcState = graphMod ? graphMod.bcState : { items: [], total: 0, page: 1, size: 30, kind: '', state: '', q: '', order: 'desc' };
  const loadGraph = (...a) => graphMod && graphMod.loadGraph(...a);
  const renderHorizontalGraph = (...a) => graphMod && graphMod.renderHorizontalGraph(...a);
  const renderGraphInspector = (...a) => graphMod && graphMod.renderGraphInspector(...a);
  const loadBroadcast = (...a) => graphMod && graphMod.loadBroadcast(...a);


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
      renderOperatorRequests(body.operatorRequests || []);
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

    es.addEventListener('operator_requests', (ev) => {
      const payload = safeParse(ev.data);
      if (payload && Array.isArray(payload.requests)) renderOperatorRequests(payload.requests);
    });

    es.addEventListener('operator_request', (ev) => {
      const req = safeParse(ev.data);
      if (!req || !req.intentId) return;
      const filtered = currentOperatorRequests.filter((r) => String(r.intentId) !== String(req.intentId));
      filtered.unshift(req);
      renderOperatorRequests(filtered);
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

  async function decideApproval(approvalId, decision, buttonsOrApproveBtn, maybeDenyBtn) {
    const btns = Array.isArray(buttonsOrApproveBtn)
      ? buttonsOrApproveBtn.filter(Boolean)
      : [buttonsOrApproveBtn, maybeDenyBtn].filter(Boolean);
    for (const b of btns) b.disabled = true;
    const label = decision === 'always-allow' ? 'always-allow (pin)' : decision;
    setStatus(`Sending ${label} for approval #${approvalId}…`);
    try {
      const res = await fetch(`/api/artex/approvals/${encodeURIComponent(approvalId)}/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ decision }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Approval ${label} failed (HTTP ${res.status}): ${body.detail || body.error || 'upstream error'}`, true);
        for (const b of btns) b.disabled = false;
        return;
      }
      appendLocalMessage({
        role: 'system',
        content: `Approval #${approvalId} marked ${label} in ARTEX.`,
        at: new Date().toISOString(),
      });
      setStatus(`Approval #${approvalId}: ${label} applied in ARTEX.`);
      renderApprovals(currentApprovals.filter((a) => String(a.id) !== String(approvalId)));
      setTimeout(() => { void refreshWorkspaceResults({ force: true }); }, 400);
    } catch (err) {
      setStatus(`Approval request failed: ${err.message}`, true);
      for (const b of btns) b.disabled = false;
    }
  }

  async function batchDecideApprovals(ids, decision, buttons = []) {
    const list = Array.isArray(ids) ? ids.filter(Boolean) : [];
    if (!list.length) return;
    const btns = Array.isArray(buttons) ? buttons.filter(Boolean) : [];
    for (const b of btns) b.disabled = true;
    setStatus(`Sending batch ${decision} for ${list.length} approval(s)…`);
    try {
      const res = await fetch('/api/artex/approvals/batch-decision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ ids: list, decision }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Batch ${decision} failed (HTTP ${res.status}): ${body.detail || body.error || 'upstream error'}`, true);
        for (const b of btns) b.disabled = false;
        return;
      }
      const idSet = new Set(list.map(String));
      appendLocalMessage({
        role: 'system',
        content: `Batch ${decision} applied to ${list.length} approval(s) in ARTEX.`,
        at: new Date().toISOString(),
      });
      setStatus(`Batch ${decision} applied to ${list.length} approval(s).`);
      renderApprovals(currentApprovals.filter((a) => !idSet.has(String(a.id))));
      setTimeout(() => { void refreshWorkspaceResults({ force: true }); }, 400);
    } catch (err) {
      setStatus(`Batch approval failed: ${err.message}`, true);
      for (const b of btns) b.disabled = false;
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
      renderOperatorRequests(body.operatorRequests || []);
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

    const intentMatch = /^intent:(\d+)$/i.exec(String(activeSession || ''));
    const targetLabel = intentMatch ? `Worker #${intentMatch[1]}` : `Main Agent (task #${taskId})`;
    if (sendBtn) sendBtn.disabled = true;
    setBadge(badge, 'sending', 'neutral');
    setStatus(`Sending to ${targetLabel}…`);
    appendLocalMessage({ role: 'operator', worker: 'operator', content: text, at: new Date().toISOString() });

    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({
          message: text,
          session: activeSession,
          ...(intentMatch ? { intentId: intentMatch[1] } : {}),
        }),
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
      if (intentMatch) {
        renderOperatorRequests(currentOperatorRequests.filter((r) => String(r.intentId) !== String(intentMatch[1])));
      }
      if (Array.isArray(body.messages) && body.messages.length) {
        for (const m of body.messages) upsertEntry(`msg:${m.id || Date.now()}`, m, { forceScroll: true });
      } else if (!activeSource) {
        appendLocalMessage({ role: 'system', content: `Delivered to ${body.deliveredTo || targetLabel} (${body.ms || 0} ms). Click Live stream to watch live output.`, at: new Date().toISOString() });
      }
      setBadge(badge, activeSource ? 'live SSE' : 'sent', 'ok');
      setStatus(`Delivered to ${body.deliveredTo || targetLabel} (${body.ms || 0} ms).`);
    } catch (err) {
      setBadge(badge, 'error', 'warn');
      setStatus(`Send failed: ${err.message}`, true);
    } finally {
      if (sendBtn) {
        sendBtn.disabled = false;
        renderSessionHeader();
      }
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
    const concludeBtn = byId('btn-artex-ctrl-conclude');
    if (!el) return;
    if (!wd || typeof wd !== 'object') {
      el.textContent = '—';
      el.style.color = '';
      if (concludeBtn) concludeBtn.classList.remove('artex-pill-btn--warn');
      return;
    }
    const rate = Number(wd.tokensPerMin) || 0;
    const rateTxt = rate >= 1000 ? `${(rate / 1000).toFixed(1)}k tok/m` : (rate > 0 ? `${rate} tok/m` : 'idle');
    const stalled = Array.isArray(wd.stalledWorkers) ? wd.stalledWorkers : [];
    const overbudget = Array.isArray(wd.overbudgetWorkers) ? wd.overbudgetWorkers : [];
    if (wd.concluding) {
      el.textContent = `FLUSHING (${wd.concludeRemainingSec || 90}s) · ${rateTxt}`;
      el.style.color = '#38bdf8';
      el.title = 'Workers are in their conclude/flush grace window before pausing';
      if (concludeBtn) concludeBtn.classList.remove('artex-pill-btn--warn');
    } else if (wd.proxyDead) {
      el.textContent = `PROXY 502 (${wd.proxy502Count || 2}×) · ${rateTxt}`;
      el.style.color = '#fca5a5';
      el.title = 'Upstream public proxy returned HTTP 502 behind 127.0.0.1:8788 — click Direct (off) in Bridge state to restore recording proxy';
      if (concludeBtn) concludeBtn.classList.add('artex-pill-btn--warn');
    } else if (stalled.length) {
      el.textContent = `STALLED (${stalled.length}) · ${rateTxt}`;
      el.style.color = 'var(--warn, #f5b942)';
      el.title = stalled.map((w) => `${w.session}: ${w.toolCalls} tool calls without progress`).join('\n');
      if (concludeBtn) concludeBtn.classList.add('artex-pill-btn--warn');
    } else if (overbudget.length) {
      el.textContent = `OVERBUDGET (${overbudget.length}) · ${rateTxt}`;
      el.style.color = 'var(--warn, #f5b942)';
      el.title = overbudget.map((w) => `${w.session}: ${w.totalCalls} total tool calls (click Flush & pause to wrap up)`).join('\n');
      if (concludeBtn) concludeBtn.classList.add('artex-pill-btn--warn');
    } else if (wd.authExpired) {
      el.textContent = `AUTH 401 (${wd.auth401Count || 5}+) · ${rateTxt}`;
      el.style.color = '#fde047';
      el.title = 'Repeated HTTP 401 / expired token responses detected — refresh session credentials in the banner above';
      if (concludeBtn) concludeBtn.classList.remove('artex-pill-btn--warn');
    } else {
      el.textContent = wd.budgetPct ? `${rateTxt} · ${wd.budgetPct}%` : rateTxt;
      el.style.color = '';
      el.title = 'Rolling token burn rate & worker stall watchdog';
      if (concludeBtn) concludeBtn.classList.remove('artex-pill-btn--warn');
    }

    const authBanner = byId('artex-auth-banner');
    const authTitle = byId('artex-auth-title');
    const tid = activeTaskId();
    if (authBanner) {
      if (wd.proxyDead && tid) {
        authBanner.hidden = false;
        if (authTitle) {
          authTitle.textContent = `⚠ Recording proxy upstream returned ${wd.proxy502Count || 2}× HTTP 502 on task #${tid} — switch ARTEX egress to Direct (off) to stop voiding requests`;
        }
      } else if (wd.authExpired && tid && !dismissedAuthAlertTasks.has(tid)) {
        authBanner.hidden = false;
        if (authTitle) {
          authTitle.textContent = `⚠ Session token may have expired or auth wall hit (${wd.auth401Count || 5}× 401/UNAUTHENTICATED on task #${tid})`;
        }
        if (!seenAuthAlertTasks.has(tid)) {
          seenAuthAlertTasks.add(tid);
          playAlertChime('approval');
        }
      } else if (!wd.authExpired && !wd.proxyDead) {
        authBanner.hidden = true;
      }
    }
  }

  async function dropLiveHint(overrideText = null) {
    const taskId = activeTaskId();
    const input = byId('artex-hint-input');
    const activeOnly = byId('artex-hint-active-only');
    const btn = byId('btn-artex-drop-hint');
    if (!taskId) return setStatus('Enter an ARTEX task id before dropping a hint.', true);
    const text = overrideText !== null ? String(overrideText).trim() : (input ? String(input.value || '').trim() : '');
    if (!text) return setStatus('Type a short steering hint first.', true);
    const targetSession = (activeOnly && activeOnly.checked && /^intent:\d+$/i.test(activeSession)) ? activeSession : '';
    const orig = btn ? btn.textContent : 'Drop hint';
    if (btn && overrideText === null) { btn.disabled = true; btn.textContent = 'Dropping…'; }
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/hints`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ text, session: targetSession }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Drop hint failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        return false;
      }
      if (input && overrideText === null) input.value = '';
      appendLocalMessage({
        role: 'operator',
        content: `[HINT -> ${body.deliveredVia || 'board'}] ${body.hint || text}`,
        at: new Date().toISOString(),
      });
      setStatus(`Hint injected on task #${taskId} (${body.deliveredVia || 'board'}).`);
      if (activeTab === 'graph') loadGraph({ force: true });
      if (activeTab === 'broadcast') loadBroadcast(1, { force: true });
      return true;
    } catch (err) {
      setStatus(`Drop hint error: ${err.message}`, true);
      return false;
    } finally {
      if (btn && overrideText === null) { btn.disabled = false; btn.textContent = orig; }
    }
  }

  async function togglePlaybooksTray() {
    const tray = byId('artex-playbooks-tray');
    const btn = byId('btn-artex-playbooks');
    if (!tray) return;
    if (!tray.hidden && tray.childElementCount > 0) {
      tray.hidden = true;
      return;
    }
    const scanId = activeScanId();
    const taskId = activeTaskId();
    const qs = new URLSearchParams();
    if (scanId) qs.set('scanId', scanId);
    if (taskId) qs.set('taskId', taskId);
    const orig = btn ? btn.textContent : 'Playbooks ($0)';
    if (btn) { btn.disabled = true; btn.textContent = 'Building…'; }
    try {
      const res = await fetch(`/api/artex/playbooks?${qs.toString()}`, { headers: nexusTokenHeader() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Playbooks error: ${body.detail || body.error || `HTTP ${res.status}`}`, true);
        return;
      }
      tray.textContent = '';
      const list = Array.isArray(body.playbooks) ? body.playbooks : [];
      if (!list.length) {
        const empty = document.createElement('div');
        empty.className = 'artex-chat-empty';
        empty.textContent = 'No playbooks generated for this scan yet.';
        tray.appendChild(empty);
      } else {
        for (const pb of list) {
          const card = document.createElement('div');
          card.className = 'artex-pb-card';
          const head = document.createElement('div');
          head.className = 'artex-pb-head';
          const badge = document.createElement('span');
          badge.className = `badge ${pb.priority === 'high' ? 'warn' : 'neutral'}`;
          badge.textContent = (pb.category || 'playbook').toUpperCase();
          head.appendChild(badge);
          const title = document.createElement('div');
          title.className = 'artex-pb-title';
          title.textContent = pb.title || 'Playbook';
          const why = document.createElement('p');
          why.className = 'artex-pb-why';
          why.textContent = pb.why || '';
          const hintPre = document.createElement('p');
          hintPre.className = 'artex-pb-hint';
          hintPre.textContent = pb.hint || '';
          const actions = document.createElement('div');
          actions.className = 'artex-pb-actions';
          const dropBtn = document.createElement('button');
          dropBtn.className = 'artex-pill-btn';
          dropBtn.type = 'button';
          dropBtn.textContent = 'Drop as hint';
          dropBtn.addEventListener('click', async () => {
            dropBtn.disabled = true;
            dropBtn.textContent = 'Sent…';
            const ok = await dropLiveHint(pb.hint);
            dropBtn.textContent = ok ? 'Dropped ✓' : 'Drop as hint';
            dropBtn.disabled = false;
          });
          const cpBtn = document.createElement('button');
          cpBtn.className = 'artex-pill-btn';
          cpBtn.type = 'button';
          cpBtn.textContent = 'Copy';
          cpBtn.addEventListener('click', () => copyText(pb.hint, 'playbook hint'));
          actions.appendChild(dropBtn);
          actions.appendChild(cpBtn);
          card.appendChild(head);
          card.appendChild(title);
          card.appendChild(why);
          card.appendChild(hintPre);
          card.appendChild(actions);
          tray.appendChild(card);
        }
      }
      tray.hidden = false;
      setStatus(`Generated ${list.length} $0-token playbook(s) for ${body.target || 'scan'} (${body.excludedClassesCount || 0} program exclusions respected).`);
    } catch (err) {
      setStatus(`Playbooks error: ${err.message}`, true);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }

  async function controlArtexTask(action, btn = null, extra = {}) {
    const taskId = activeTaskId();
    if (!taskId) return setStatus('Enter an ARTEX task id first.', true);
    const orig = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = action === 'conclude' ? 'Flushing…' : `${action}…`;
    }
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({ action, ...extra }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Task ${action} failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        return;
      }
      setStatus(body.detail || `ARTEX task #${taskId}: ${action} accepted.`);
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
    const ctrlConcludeBtn = byId('btn-artex-ctrl-conclude');
    const ctrlPauseBtn = byId('btn-artex-ctrl-pause');
    const ctrlResumeBtn = byId('btn-artex-ctrl-resume');
    const dropHintBtn = byId('btn-artex-drop-hint');
    const playbooksBtn = byId('btn-artex-playbooks');
    const hintInput = byId('artex-hint-input');
    if (contBtn) contBtn.addEventListener('click', () => continueTaskDirectly({ btn: contBtn }));
    if (bannerContBtn) bannerContBtn.addEventListener('click', () => continueTaskDirectly({ btn: bannerContBtn }));
    if (bannerFollowBtn) bannerFollowBtn.addEventListener('click', () => continueTaskDirectly({ asFollowUp: true, btn: bannerFollowBtn }));
    if (ctrlConcludeBtn) ctrlConcludeBtn.addEventListener('click', () => controlArtexTask('conclude', ctrlConcludeBtn, { graceSeconds: 90, autoPause: true }));
    if (ctrlPauseBtn) ctrlPauseBtn.addEventListener('click', () => controlArtexTask('pause', ctrlPauseBtn));
    if (ctrlResumeBtn) ctrlResumeBtn.addEventListener('click', () => controlArtexTask('resume', ctrlResumeBtn));
    if (dropHintBtn) dropHintBtn.addEventListener('click', () => dropLiveHint());
    if (playbooksBtn) playbooksBtn.addEventListener('click', () => togglePlaybooksTray());
    if (hintInput) {
      hintInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          dropLiveHint();
        }
      });
    }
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

    /* Phase 1B: Inline Auth-Expiry Token Refresh Banner */
    const authRefreshBtn = byId('btn-artex-auth-refresh');
    const authDismissBtn = byId('btn-artex-auth-dismiss');
    if (authDismissBtn) {
      authDismissBtn.addEventListener('click', () => {
        const tid = activeTaskId();
        if (tid) dismissedAuthAlertTasks.add(tid);
        const b = byId('artex-auth-banner');
        if (b) b.hidden = true;
      });
    }
    if (authRefreshBtn) {
      authRefreshBtn.addEventListener('click', async () => {
        const tid = activeTaskId();
        const userInput = byId('artex-auth-user');
        const secretInput = byId('artex-auth-secret');
        const secret = secretInput ? secretInput.value.trim() : '';
        const username = (userInput && userInput.value.trim()) || 'operator_session';
        if (!tid || !secret) {
          setStatus('Paste a fresh Bearer token or Cookie before clicking Update & notify.', true);
          return;
        }
        const orig = authRefreshBtn.textContent;
        authRefreshBtn.disabled = true;
        authRefreshBtn.textContent = 'Updating…';
        try {
          const domain = (currentTask && currentTask.name)
            ? (String(currentTask.name).match(/Nexus:\s*([^\s(]+)/i)?.[1] || 'target')
            : 'target';
          const res = await fetch(`/api/artex/tasks/${encodeURIComponent(tid)}/refresh-token`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
            body: JSON.stringify({ domain, username, secret, notifyWorkers: true }),
          });
          const body = await res.json().catch(() => ({}));
          if (!res.ok || !body.ok) {
            setStatus(`Token refresh failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
            return;
          }
          if (secretInput) secretInput.value = '';
          dismissedAuthAlertTasks.add(tid);
          const b = byId('artex-auth-banner');
          if (b) b.hidden = true;
          appendLocalMessage({
            role: 'system',
            worker: 'watchdog',
            content: `Updated task #${tid} credential "${username}" (${domain})${body.hinted ? ' and notified active workers to retry 401 endpoints.' : '.'}`,
            at: new Date().toISOString(),
          });
          setStatus(`Refreshed credential "${username}" for task #${tid}.`);
        } catch (err) {
          setStatus(`Token refresh error: ${err.message}`, true);
        } finally {
          authRefreshBtn.disabled = false;
          authRefreshBtn.textContent = orig;
        }
      });
    }

    /* Phase 5: Authenticated .har / OpenAPI Surface Importer */
    const importBtn = byId('btn-artex-import-run');
    const importPinBtn = byId('btn-artex-import-pin');
    const importPushBtn = byId('btn-artex-import-push');
    const importRolesBtn = byId('btn-artex-import-roles');
    const importStatus = byId('artex-import-status');

    function trimHarForUpload(parsed) {
      if (!parsed || !parsed.log || !Array.isArray(parsed.log.entries)) return parsed;
      return {
        log: {
          version: parsed.log.version || '1.2',
          entries: parsed.log.entries.map((e) => ({
            request: e && e.request ? {
              method: e.request.method,
              url: e.request.url,
              headers: Array.isArray(e.request.headers)
                ? e.request.headers.filter((h) => h && /^(authorization|cookie|content-type)$/i.test(String(h.name || '')))
                : [],
              postData: e.request.postData ? {
                mimeType: e.request.postData.mimeType || '',
                params: Array.isArray(e.request.postData.params) ? e.request.postData.params.slice(0, 40) : undefined,
                text: typeof e.request.postData.text === 'string' ? e.request.postData.text.slice(0, 8192) : undefined,
              } : undefined,
            } : null,
            response: e && e.response ? {
              status: e.response.status,
              content: e.response.content ? { mimeType: e.response.content.mimeType || '' } : undefined,
            } : null,
          })),
        },
      };
    }

    async function runSurfaceImport({ pushToTask = false } = {}) {
      const fileInput = byId('artex-import-file');
      const baseInput = byId('artex-import-base');
      const authChk = byId('artex-import-auth');
      const file = fileInput && fileInput.files && fileInput.files[0];
      if (!file && !lastImportedSurface) {
        if (importStatus) importStatus.textContent = 'Select a .har or OpenAPI .json file first.';
        return;
      }
      if (importStatus) importStatus.textContent = pushToTask ? 'Pushing imported surface to ARTEX task…' : 'Parsing file under scope gate…';
      try {
        let docToSend = lastImportedSurface && lastImportedSurface._rawDoc;
        if (file) {
          const text = await file.text();
          const parsedJson = JSON.parse(text);
          docToSend = trimHarForUpload(parsedJson);
        }
        const tid = pushToTask ? activeTaskId() : '';
        if (pushToTask && !tid) {
          if (importStatus) importStatus.textContent = 'Enter an active ARTEX task id first to push imported routes.';
          return;
        }
        const res = await fetch('/api/artex/surface-import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
          body: JSON.stringify({
            document: docToSend,
            baseUrl: baseInput ? baseInput.value.trim() : '',
            includeAuth: Boolean(authChk && authChk.checked),
            taskId: tid || undefined,
          }),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok || !body.ok) {
          if (importStatus) importStatus.textContent = `Import failed: ${body.detail || body.error || `HTTP ${res.status}`}`;
          return;
        }
        lastImportedSurface = { ...body, _rawDoc: docToSend };
        const extra = pushToTask
          ? (body.pushError ? ` · Push error: ${body.pushError}` : ` · Pushed ${body.assetsPushed} asset(s) to task #${tid}`)
          : '';
        if (importStatus) {
          importStatus.textContent = `${body.format.toUpperCase()}: ${body.inScopeCount} in-scope API route(s) across ${body.hosts.length} host(s) (${body.droppedOutOfScope} out-of-scope, ${body.droppedStatic} static dropped)${extra}.`;
        }
        if (importPinBtn) importPinBtn.hidden = !body.suggestedFocus;
        if (importPushBtn) importPushBtn.hidden = body.inScopeCount === 0;
        if (importRolesBtn) importRolesBtn.hidden = !(Array.isArray(body.authCandidates) && body.authCandidates.length > 0);
      } catch (err) {
        if (importStatus) importStatus.textContent = `Import error: ${err.message}`;
      }
    }

    if (importBtn) importBtn.addEventListener('click', () => { void runSurfaceImport({ pushToTask: false }); });
    if (importPushBtn) importPushBtn.addEventListener('click', () => { void runSurfaceImport({ pushToTask: true }); });
    if (importPinBtn) {
      importPinBtn.addEventListener('click', () => {
        const pinInput = byId('artex-sprint-focus');
        if (pinInput && lastImportedSurface && lastImportedSurface.suggestedFocus) {
          pinInput.value = lastImportedSurface.suggestedFocus.slice(0, 300);
          if (importStatus) importStatus.textContent = 'Applied top imported API prefixes to Subsystem / hypothesis pin.';
        }
      });
    }
    if (importRolesBtn) {
      importRolesBtn.addEventListener('click', () => {
        const rolesEl = byId('roles');
        const cands = (lastImportedSurface && lastImportedSurface.authCandidates) || [];
        if (!rolesEl || !cands.length) return;
        let existing = [];
        try {
          const parsed = JSON.parse(rolesEl.value.trim() || '[]');
          if (Array.isArray(parsed)) existing = parsed;
        } catch (_) { existing = []; }
        const first = cands[0];
        const roleObj = {
          name: `imported_${existing.length + 1}`,
          ...(first.authorization ? { authorization: first.authorization } : {}),
          ...(first.cookie ? { cookie: first.cookie } : {}),
        };
        existing.push(roleObj);
        rolesEl.value = JSON.stringify(existing, null, 2);
        const pushRolesChk = byId('artex-push-roles');
        if (pushRolesChk) pushRolesChk.checked = true;
        if (importStatus) importStatus.textContent = `Loaded auth header from ${first.host} into Roles JSON as "${roleObj.name}" (in-memory only) and checked Push Roles JSON.`;
      });
    }

    window.addEventListener('beforeunload', () => stopStream({ quiet: true }));
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

