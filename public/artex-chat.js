'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX chat terminal frontend module
 * ---------------------------------------------------------------------------
 * Kept separate from public/app.js so the ARTEX terminal stays modular and
 * does not grow the main console file. Uses DOM builders + textContent only
 * (no raw innerHTML with upstream agent output).
 */
(() => {
  const byId = (id) => document.getElementById(id);

  function nexusTokenHeader() {
    try {
      const token = localStorage.getItem('nexus_api_token') || '';
      return token ? { 'X-Nexus-Token': token } : {};
    } catch (_) {
      return {};
    }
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

  function renderMessages(messages = []) {
    const log = byId('artex-chat-log');
    if (!log) return;
    log.textContent = '';
    if (!messages.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No messages in this ARTEX task yet. Send a prompt below or insert Nexus scan context.';
      log.appendChild(empty);
      return;
    }
    for (const msg of messages) {
      const row = document.createElement('div');
      row.className = `artex-chat-msg artex-chat-msg--${msg.role || 'agent'}`;

      const head = document.createElement('div');
      head.className = 'artex-chat-msg-head';
      const roleEl = document.createElement('b');
      roleEl.textContent = msg.tool ? `${msg.role || 'tool'} · ${msg.tool}` : (msg.role || 'agent');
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
      log.appendChild(row);
    }
    log.scrollTop = log.scrollHeight;
  }

  function appendLocalMessage(msg) {
    const log = byId('artex-chat-log');
    if (!log) return;
    const empty = log.querySelector('.artex-chat-empty');
    if (empty) empty.remove();
    const row = document.createElement('div');
    row.className = `artex-chat-msg artex-chat-msg--${msg.role || 'system'}`;
    const head = document.createElement('div');
    head.className = 'artex-chat-msg-head';
    const roleEl = document.createElement('b');
    roleEl.textContent = msg.tool ? `${msg.role || 'tool'} · ${msg.tool}` : (msg.role || 'system');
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
    log.appendChild(row);
    log.scrollTop = log.scrollHeight;
  }

  function renderApprovals(approvals = []) {
    const host = byId('artex-chat-approvals');
    if (!host) return;
    host.textContent = '';
    for (const item of approvals) {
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
      await loadChat({ quiet: true });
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
      if (!quiet) setStatus('Enter a task id first (or create one via Send to ARTEX above).', true);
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
      renderApprovals(body.approvals || []);
      renderMessages(body.messages || []);

      if (body.chatUnsupported) {
        setBadge(badge, 'route unsupported', 'warn');
        const detail = body.errors && body.errors.chat ? body.errors.chat.detail : 'HTTP 404';
        setStatus(`ARTEX task loaded, but chat route returned unsupported (${detail}). Use Copy prompt or Open in ARTEX.`, true);
      } else {
        const count = (body.messages || []).length;
        setBadge(badge, `${count} msg`, 'ok');
        setStatus(`Connected to ARTEX task #${taskId} (${count} message(s), ${(body.approvals || []).length} pending approval(s)).`);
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
        for (const m of body.messages) appendLocalMessage(m);
      } else {
        appendLocalMessage({ role: 'system', content: `Prompt accepted by ARTEX (${body.ms || 0} ms). Click Load chat to refresh transcript.`, at: new Date().toISOString() });
      }
      setBadge(badge, 'sent', 'ok');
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
      return setStatus('Pick a scan in Coverage preview above to attach its context.', true);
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
    const input = byId('artex-chat-input');
    if (input) input.value = '';
    renderApprovals([]);
    renderMessages([]);
    setBadge(byId('artex-chat-badge'), 'standby', 'neutral');
    setStatus('Cleared local transcript view.');
  }

  function init() {
    if (!byId('artex-chat-card')) return;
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

    if (loadBtn) loadBtn.addEventListener('click', () => loadChat());
    if (sendBtn) sendBtn.addEventListener('click', () => sendPrompt());
    if (clearBtn) clearBtn.addEventListener('click', () => clearChat());
    if (copyBtn) copyBtn.addEventListener('click', () => copyPrompt());
    if (gapsBtn) gapsBtn.addEventListener('click', () => insertContext('gaps'));
    if (surfaceBtn) surfaceBtn.addEventListener('click', () => insertContext('surface'));
    if (conflictsBtn) conflictsBtn.addEventListener('click', () => insertContext('conflicts'));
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
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
