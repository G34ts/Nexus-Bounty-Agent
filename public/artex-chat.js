'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX live terminal frontend module
 * ---------------------------------------------------------------------------
 * Kept separate from public/app.js so the ARTEX terminal stays modular and
 * does not grow the main console file. Uses DOM builders + textContent only
 * (no raw innerHTML with upstream agent output).
 */
(() => {
  const byId = (id) => document.getElementById(id);

  let activeSource = null;
  let streamingTaskId = '';
  const renderedKeys = new Map(); // entryKey -> { row, body }
  let currentApprovals = [];
  let currentTask = null;
  let currentUsage = null;

  function nexusTokenHeader() {
    try {
      const token = localStorage.getItem('nexus_api_token') || '';
      return token ? { 'X-Nexus-Token': token } : {};
    } catch (_) {
      return {};
    }
  }

  function formatInt(n) {
    const v = Number(n);
    if (!Number.isFinite(v) || v < 0) return '0';
    return Math.round(v).toLocaleString();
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
    const txt = byId('artex-stat-mode-text');
    const btn = byId('btn-artex-chat-stream');
    if (dot) {
      dot.className = mode === 'sse'
        ? 'artex-live-dot artex-live-dot--live'
        : mode === 'poll'
          ? 'artex-live-dot artex-live-dot--poll'
          : 'artex-live-dot';
    }
    if (txt) {
      txt.textContent = mode === 'sse'
        ? 'SSE live'
        : mode === 'poll'
          ? 'live poll'
          : mode === 'connecting'
            ? 'connecting…'
            : 'standby';
    }
    if (btn) {
      const active = Boolean(activeSource);
      btn.textContent = active ? 'Stop stream' : 'Live stream';
      btn.className = active ? 'btn ghost sm' : 'btn primary sm';
    }
  }

  function renderTelemetry(task, usage) {
    if (task !== undefined) currentTask = task;
    if (usage !== undefined) currentUsage = usage;

    const taskEl = byId('artex-stat-task');
    const inEl = byId('artex-stat-in');
    const outEl = byId('artex-stat-out');
    const totalEl = byId('artex-stat-total');
    const turnsEl = byId('artex-stat-turns');

    const tState = currentTask && (currentTask.status || currentTask.state);
    const model = (currentUsage && currentUsage.model) || (currentTask && currentTask.model) || '';
    if (taskEl) {
      const parts = [tState, model].filter(Boolean);
      taskEl.textContent = parts.length ? parts.join(' · ') : '—';
      taskEl.title = taskEl.textContent;
    }

    const u = currentUsage;
    if (inEl) inEl.textContent = u ? formatInt(u.inputTokens) : '0';
    if (outEl) outEl.textContent = u ? formatInt(u.outputTokens) : '0';
    if (totalEl) {
      if (!u) {
        totalEl.textContent = '0';
      } else {
        const parts = [formatInt(u.totalTokens)];
        if (u.budgetTokens) parts[0] = `${parts[0]} / ${formatInt(u.budgetTokens)}`;
        const cached = (u.cacheReadTokens || 0) + (u.cacheWriteTokens || 0);
        if (cached > 0) parts.push(`${formatInt(cached)} cache`);
        totalEl.textContent = parts.join(' · ');
        totalEl.title = totalEl.textContent;
      }
    }
    if (turnsEl) {
      if (!u) {
        turnsEl.textContent = '0';
      } else {
        const turnStr = u.budgetTurns ? `${formatInt(u.turns)} / ${formatInt(u.budgetTurns)}` : formatInt(u.turns);
        const costStr = u.costUsd !== null && u.costUsd !== undefined ? `$${Number(u.costUsd).toFixed(4)}` : '';
        turnsEl.textContent = costStr ? `${turnStr} · ${costStr}` : turnStr;
        turnsEl.title = turnsEl.textContent;
      }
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

  function isNearBottom(el) {
    if (!el) return true;
    return (el.scrollHeight - el.scrollTop - el.clientHeight) < 48;
  }

  function createLogRow(msg, entryKey) {
    const row = document.createElement('div');
    row.className = `artex-chat-msg artex-chat-msg--${msg.role || 'agent'}`;
    if (entryKey) row.dataset.entryKey = entryKey;

    const head = document.createElement('div');
    head.className = 'artex-chat-msg-head';
    const roleEl = document.createElement('b');
    const tag = msg.tool
      ? `${msg.role || 'tool'} · ${msg.tool}`
      : (msg.kind && msg.kind !== 'activity' ? `${msg.role || 'agent'} · ${msg.kind}` : (msg.role || 'agent'));
    roleEl.textContent = tag;
    head.appendChild(roleEl);

    if (msg.status) {
      const st = document.createElement('span');
      st.textContent = String(msg.status);
      head.appendChild(st);
    }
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

    const built = createLogRow(msg, entryKey);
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
      const built = createLogRow({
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
      ...(Array.isArray(activity) ? activity.map((a, i) => ({ key: `act:${a.id || i}`, item: a })) : []),
    ];

    if (!combined.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No messages or activity in this ARTEX task yet. Send a prompt below or wait for live events.';
      log.appendChild(empty);
      return;
    }

    /* Preserve server order when timestamps are missing; sort chronologically when both have timestamps. */
    const indexed = combined.map((entry, idx) => ({ ...entry, idx }));
    indexed.sort((a, b) => {
      if (a.item.at && b.item.at) {
        const ta = Date.parse(a.item.at);
        const tb = Date.parse(b.item.at);
        if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb;
      }
      return a.idx - b.idx;
    });

    for (const entry of indexed) {
      upsertEntry(entry.key, entry.item, { forceScroll: true });
    }
  }

  function appendLocalMessage(msg) {
    upsertEntry(null, msg, { forceScroll: true });
  }

  function renderApprovals(approvals = []) {
    currentApprovals = Array.isArray(approvals) ? approvals : [];
    const host = byId('artex-chat-approvals');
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
      approveBtn.className = 'btn primary sm';
      approveBtn.textContent = 'Approve';
      approveBtn.addEventListener('click', () => decideApproval(item.id, 'approve', approveBtn, denyBtn));

      const denyBtn = document.createElement('button');
      denyBtn.type = 'button';
      denyBtn.className = 'btn ghost sm';
      denyBtn.textContent = 'Deny';
      denyBtn.addEventListener('click', () => decideApproval(item.id, 'deny', approveBtn, denyBtn));

      actions.appendChild(approveBtn);
      actions.appendChild(denyBtn);
      row.appendChild(meta);
      row.appendChild(actions);
      host.appendChild(row);
    }
  }

  function stopStream({ quiet = false } = {}) {
    if (activeSource) {
      try { activeSource.close(); } catch (_) {}
      activeSource = null;
    }
    streamingTaskId = '';
    setStreamIndicator('standby');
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
      setStatus('Enter a task id first (or create one via Send to ARTEX below).', true);
      return;
    }
    if (typeof EventSource !== 'function') {
      setStatus('EventSource unavailable in this browser; loading snapshot instead.', true);
      loadChat();
      return;
    }

    stopStream({ quiet: true });
    streamingTaskId = taskId;
    setBadge(badge, 'connecting', 'neutral');
    setStatus(`Opening live stream for ARTEX task #${taskId}…`);

    const url = `/api/artex/tasks/${encodeURIComponent(taskId)}/stream`;
    const es = new EventSource(url);
    activeSource = es;
    setStreamIndicator('connecting');

    const safeParse = (raw) => {
      try { return JSON.parse(raw); } catch (_) { return null; }
    };

    es.addEventListener('snapshot', (ev) => {
      const body = safeParse(ev.data);
      if (!body) return;
      if (openLink && body.openUrl) openLink.href = body.openUrl;
      renderTelemetry(body.task || null, body.usage || null);
      renderApprovals(body.approvals || []);
      renderEntries(body.messages || [], body.activity || []);
      setStreamIndicator(body.mode === 'sse' ? 'sse' : 'poll');

      if (routeEl) {
        const taskState = body.task && body.task.status ? `task ${body.task.status}` : `task #${taskId}`;
        const via = body.mode === 'sse'
          ? `SSE ${body.sseRoute || ''}`.trim()
          : `live poll (${body.chatRoute || 'ARTEX REST'})`;
        routeEl.textContent = `${taskState} · ${via}`;
      }

      const count = (body.messages || []).length + (body.activity || []).length;
      setBadge(badge, body.mode === 'sse' ? 'live SSE' : 'live poll', 'ok');
      setStatus(`Streaming ARTEX task #${taskId} (${count} entry/entries, ${(body.approvals || []).length} pending approval(s)).`);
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
      upsertEntry(`act:${act.id || Date.now()}`, act);
    });

    es.addEventListener('usage', (ev) => {
      const usage = safeParse(ev.data);
      if (usage) renderTelemetry(undefined, usage);
    });

    es.addEventListener('task', (ev) => {
      const task = safeParse(ev.data);
      if (task) renderTelemetry(task, undefined);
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
      if (!activeSource) await loadChat({ quiet: true });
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
      if (!quiet) setStatus('Enter a task id first (or create one via Send to ARTEX below).', true);
      return;
    }
    setBadge(badge, 'loading', 'neutral');
    if (!quiet) setStatus(`Loading ARTEX task #${taskId}…`);
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/chat`, {
        headers: nexusTokenHeader(),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setBadge(badge, `HTTP ${res.status}`, 'warn');
        setStatus(`${body.error || 'ERROR'}: ${body.detail || `HTTP ${res.status}`}`, true);
        if (openLink && body.openUrl) openLink.href = body.openUrl;
        return;
      }
      if (openLink && body.openUrl) openLink.href = body.openUrl;
      if (routeEl) {
        const taskState = body.task && body.task.status ? `task ${body.task.status}` : `task #${taskId}`;
        routeEl.textContent = body.chatUnsupported
          ? `${taskState} · chat route unavailable on this ARTEX build`
          : `${taskState} · via ${body.chatRoute || 'ARTEX REST'}`;
      }
      renderTelemetry(body.task || null, body.usage || null);
      renderApprovals(body.approvals || []);
      renderEntries(body.messages || [], body.activity || []);

      if (body.chatUnsupported && !(body.activity || []).length) {
        setBadge(badge, 'route unsupported', 'warn');
        const detail = body.errors && body.errors.chat ? body.errors.chat.detail : 'HTTP 404';
        setStatus(`ARTEX task loaded, but chat route returned unsupported (${detail}). Use Copy prompt or Open in ARTEX.`, true);
      } else {
        const count = (body.messages || []).length + (body.activity || []).length;
        setBadge(badge, `${count} entry`, 'ok');
        setStatus(`Loaded ARTEX task #${taskId} (${count} entry/entries, ${(body.approvals || []).length} pending approval(s)).`);
      }
    } catch (err) {
      setBadge(badge, 'error', 'warn');
      setStatus(`Failed to load ARTEX chat: ${err.message}`, true);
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
    appendLocalMessage({ role: 'operator', content: text, at: new Date().toISOString() });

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
        appendLocalMessage({ role: 'system', content: msg, at: new Date().toISOString() });
        setStatus(msg, true);
        return;
      }
      if (input) input.value = '';
      if (Array.isArray(body.messages) && body.messages.length) {
        for (const m of body.messages) upsertEntry(`msg:${m.id || Date.now()}`, m, { forceScroll: true });
      } else if (!activeSource) {
        appendLocalMessage({ role: 'system', content: `Prompt accepted by ARTEX (${body.ms || 0} ms). Click Live stream to watch live output.`, at: new Date().toISOString() });
      }
      setBadge(badge, activeSource ? 'live' : 'sent', 'ok');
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

  async function copyPrompt() {
    const input = byId('artex-chat-input');
    const text = input ? String(input.value || '').trim() : '';
    if (!text) return setStatus('Nothing to copy — compose a prompt or click a + context button first.', true);
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        setStatus(`Copied prompt (${text.length} chars) to clipboard.`);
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
    renderTelemetry(null, null);
    renderApprovals([]);
    renderEntries([], []);
    setBadge(byId('artex-chat-badge'), 'standby', 'neutral');
    setStatus('Cleared local transcript view.');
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
    const input = byId('artex-chat-input');
    const recTask = byId('artex-task-id');
    const chatTask = byId('artex-chat-task');

    if (streamBtn) streamBtn.addEventListener('click', () => toggleStream());
    if (loadBtn) loadBtn.addEventListener('click', () => loadChat());
    if (sendBtn) sendBtn.addEventListener('click', () => sendPrompt());
    if (clearBtn) clearBtn.addEventListener('click', () => clearChat());
    if (copyBtn) copyBtn.addEventListener('click', () => copyPrompt());
    if (gapsBtn) gapsBtn.addEventListener('click', () => insertContext('gaps'));
    if (surfaceBtn) surfaceBtn.addEventListener('click', () => insertContext('surface'));
    if (conflictsBtn) conflictsBtn.addEventListener('click', () => insertContext('conflicts'));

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
