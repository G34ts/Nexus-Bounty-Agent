'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX Results Tabs (Overview, Findings + Proof Lab Promote,
 * Coverage, Approvals, Report)
 * Extracted from public/artex-chat.js (Phase 3D).
 */
(() => {
  window.NexusArtex = window.NexusArtex || {};

  window.NexusArtex.createResultsModule = function createResultsModule(ctx) {
    const {
      byId,
      st,
      activeTaskId,
      nexusTokenHeader,
      formatInt,
      formatDuration,
      formatCompact,
      setStatus,
      decideApproval,
      batchDecideApprovals,
      switchTab,
    } = ctx;

  /* ---------------------------------------------- Results tabs renderers */

  function renderOverview() {
    const host = byId('artex-overview-body');
    if (!host) return;
    host.textContent = '';

    if (!st.currentTask && !st.currentOutcome) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'Load or stream a task to inspect outcome metrics, active LLM role routing, and task goals.';
      host.appendChild(empty);
      return;
    }

    const kpis = document.createElement('div');
    kpis.className = 'artex-ws-kpis';
    const o = st.currentOutcome || {};
    const f = o.findings || {};
    const u = st.currentUsage || {};
    const cachePct = u.inputTokens > 0 ? `${Math.round(((u.cacheReadTokens || 0) / u.inputTokens) * 100)}%` : '0%';
    const cards = [
      ['Status', (o.status || (st.currentTask && st.currentTask.status) || '—')],
      ['Findings', `${f.total ?? st.currentFindings.length} (${f.confirmed ?? 0} confirmed)`],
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

    if (st.currentAgents.length) {
      const box = document.createElement('div');
      box.className = 'artex-ws-box';
      const h3 = document.createElement('h3');
      h3.textContent = 'Active multi-model role routing';
      box.appendChild(h3);

      const profById = new Map(st.currentProfiles.map((p) => [String(p.id), p.model || p.name]));
      const defProf = defaultProfile();
      const defLabel = defProf ? `default (${defProf.model || defProf.name})` : 'default';
      const grid = document.createElement('div');
      grid.className = 'artex-role-grid';
      for (const a of st.currentAgents) {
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

    if (st.currentModelBreakdown.length) {
      const box = document.createElement('div');
      box.className = 'artex-ws-box';
      const h3 = document.createElement('h3');
      h3.textContent = 'Token spend by model';
      box.appendChild(h3);
      const grid = document.createElement('div');
      grid.className = 'artex-role-grid';
      for (const m of st.currentModelBreakdown) {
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

    if (st.currentTask && (st.currentTask.description || st.currentTask.goal)) {
      const box = document.createElement('div');
      box.className = 'artex-ws-box';
      const h3 = document.createElement('h3');
      h3.textContent = st.currentTask.name || 'Task brief';
      box.appendChild(h3);
      const pre = document.createElement('pre');
      pre.className = 'artex-chat-msg-body';
      pre.textContent = [st.currentTask.description, st.currentTask.goal].filter(Boolean).join('\n\n');
      box.appendChild(pre);
      host.appendChild(box);
    }
  }

  function renderFindings(findings = []) {
    st.currentFindings = Array.isArray(findings) ? findings : [];
    const host = byId('artex-findings-body');
    if (!host) return;
    host.textContent = '';

    const badge = byId('artex-tab-findings-n');
    if (badge) badge.textContent = String(st.currentFindings.length);

    if (!st.currentFindings.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No findings recorded by ARTEX for this task yet.';
      host.appendChild(empty);
      return;
    }

    for (const f of st.currentFindings) {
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

      const retestBtn = document.createElement('button');
      retestBtn.type = 'button';
      retestBtn.className = 'artex-pill-btn artex-pill-btn--always';
      retestBtn.title = 'Launch ARTEX Retester (Gemini 4 Neon) to replay via proxy and bind verified traffic';
      retestBtn.textContent = 'Retest & bind traffic';
      retestBtn.addEventListener('click', () => {
        void retestArtexFinding(f, retestBtn);
      });

      const trafficPill = document.createElement('span');
      trafficPill.className = 'artex-session-pill';
      trafficPill.textContent = f.poeLevel >= 3 ? 'POE L3 bound' : 'Check traffic';
      trafficPill.style.cursor = 'pointer';
      trafficPill.title = 'Click to check bound proxy traffic count in ARTEX';
      trafficPill.addEventListener('click', () => {
        void checkFindingTraffic(f, trafficPill);
      });

      const draftBtn = document.createElement('button');
      draftBtn.type = 'button';
      draftBtn.className = 'artex-pill-btn';
      draftBtn.title = 'Generate a copy-ready HackerOne / Bugcrowd / Intigriti Markdown submission with bound traffic & scope checks';
      draftBtn.textContent = 'Draft report (.md)';
      const draftSlot = document.createElement('div');
      draftBtn.addEventListener('click', () => {
        void loadSubmissionDraft(f, draftBtn, draftSlot);
      });

      actionsRow.appendChild(promoteBtn);
      actionsRow.appendChild(retestBtn);
      actionsRow.appendChild(draftBtn);
      actionsRow.appendChild(trafficPill);
      card.appendChild(actionsRow);
      card.appendChild(conflictSlot);
      card.appendChild(draftSlot);

      host.appendChild(card);
    }
  }

  async function loadSubmissionDraft(finding, btn, slot, platform = 'hackerone') {
    const fid = finding && (finding.findingId || finding.id);
    if (!fid || !slot) return;
    const orig = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Drafting…'; }
    try {
      const res = await fetch(
        `/api/artex/findings/${encodeURIComponent(fid)}/submission?platform=${encodeURIComponent(platform)}`,
        { headers: nexusTokenHeader() },
      );
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Submission draft failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        return;
      }
      slot.textContent = '';
      const box = document.createElement('div');
      box.className = 'artex-ws-box';
      box.style.marginTop = '8px';

      const bar = document.createElement('div');
      bar.className = 'artex-finding-top';
      bar.style.marginBottom = '6px';
      const lbl = document.createElement('strong');
      lbl.textContent = `${body.platform} submission draft`;
      bar.appendChild(lbl);

      for (const p of ['hackerone', 'bugcrowd', 'intigriti', 'yeswehack']) {
        const pb = document.createElement('button');
        pb.type = 'button';
        pb.className = `artex-pill-btn${p === platform ? ' is-active' : ''}`;
        pb.textContent = p;
        pb.addEventListener('click', () => { void loadSubmissionDraft(finding, null, slot, p); });
        bar.appendChild(pb);
      }

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'artex-pill-btn artex-pill-btn--primary';
      copyBtn.textContent = 'Copy Markdown';
      copyBtn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(body.markdown || '');
          copyBtn.textContent = 'Copied ✓';
          setStatus(`Copied ${body.platform} draft for finding #${fid}.`);
          setTimeout(() => { copyBtn.textContent = 'Copy Markdown'; }, 1500);
        } catch (_) {
          setStatus('Clipboard blocked — copy manually from the box below.', true);
        }
      });
      bar.appendChild(copyBtn);

      const pre = document.createElement('pre');
      pre.className = 'artex-approval-cmd';
      pre.style.maxHeight = '260px';
      pre.textContent = body.markdown || '';

      box.appendChild(bar);
      box.appendChild(pre);
      slot.appendChild(box);
      setStatus(`Generated ${body.platform} draft for finding #${fid} (${body.boundTrafficCount} bound traffic).`);
    } catch (err) {
      setStatus(`Submission draft error: ${err.message}`, true);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = orig; }
    }
  }

  async function checkFindingTraffic(finding, pillEl) {
    const fid = finding && (finding.findingId || finding.id);
    if (!fid || !pillEl) return;
    pillEl.textContent = 'Checking…';
    try {
      const res = await fetch(`/api/artex/findings/${encodeURIComponent(fid)}/traffic`, { headers: nexusTokenHeader() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        pillEl.textContent = 'Traffic unavailable';
        return;
      }
      const n = Number(body.count) || 0;
      pillEl.textContent = n > 0 ? `Bound traffic (${n})` : 'Unbound (0)';
      pillEl.style.color = n > 0 ? '#86efac' : '#fde047';
    } catch (_) {
      pillEl.textContent = 'Traffic check failed';
    }
  }

  async function retestArtexFinding(finding, btn) {
    const fid = finding && (finding.findingId || finding.id);
    if (!fid) return setStatus('Missing ARTEX finding id for retest.', true);
    const orig = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Launching retest…'; }
    setStatus(`Launching ARTEX Retester for finding #${fid}…`);
    try {
      const res = await fetch(`/api/artex/findings/${encodeURIComponent(fid)}/retest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...nexusTokenHeader() },
        body: JSON.stringify({}),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        setStatus(`Retest failed (HTTP ${res.status}): ${body.detail || body.error || 'error'}`, true);
        if (btn) { btn.disabled = false; btn.textContent = orig; }
        return;
      }
      setStatus(`ARTEX Retester started for finding #${fid} — watch live terminal / Findings tab for bound traffic.`);
      if (btn) { btn.textContent = 'Retest queued ✓'; btn.disabled = false; }
    } catch (err) {
      setStatus(`Retest error: ${err.message}`, true);
      if (btn) { btn.disabled = false; btn.textContent = orig; }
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
    st.currentCoverage = cov || null;
    const host = byId('artex-coverage-body');
    if (!host) return;
    host.textContent = '';

    if (!st.currentCoverage) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No ARTEX asset coverage reported for this task.';
      host.appendChild(empty);
      return;
    }

    const pct = Math.round((Number(st.currentCoverage.pct) || 0) * 100);
    const box = document.createElement('div');
    box.className = 'artex-ws-box';
    const h3 = document.createElement('h3');
    h3.textContent = `Asset coverage · ${st.currentCoverage.tested ?? 0} / ${st.currentCoverage.denominator ?? 0} (${pct}%)`;
    box.appendChild(h3);

    const barWrap = document.createElement('div');
    barWrap.className = 'artex-cov-bar-wrap';
    const barFill = document.createElement('div');
    barFill.className = 'artex-cov-bar-fill';
    barFill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
    barWrap.appendChild(barFill);
    box.appendChild(barWrap);

    if (Array.isArray(st.currentCoverage.by_type) && st.currentCoverage.by_type.length) {
      const row = document.createElement('div');
      row.className = 'artex-role-grid';
      for (const bt of st.currentCoverage.by_type) {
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

    const entries = Array.isArray(st.currentCoverage.entries) ? st.currentCoverage.entries : [];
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
      if (String(e.outcome || '').toLowerCase() === 'needs_follow_up' && e.surface) {
        const sniperBtn = document.createElement('button');
        sniperBtn.type = 'button';
        sniperBtn.className = 'artex-pill-btn';
        sniperBtn.textContent = 'Sniper 60m';
        sniperBtn.title = 'Spawn a focused 60-minute single-goal Sniper task targeting only this lead';
        sniperBtn.addEventListener('click', async () => {
          const tid = activeTaskId();
          if (!tid) return;
          const orig = sniperBtn.textContent;
          sniperBtn.disabled = true;
          sniperBtn.textContent = 'Launching…';
          try {
            const res = await fetch(`/api/artex/tasks/${encodeURIComponent(tid)}/continue`, {
              method: 'POST',
              headers: authHeaders(true),
              body: JSON.stringify({
                asFollowUp: true,
                timeoutSeconds: 3600,
                subsystemPin: String(e.surface || '').slice(0, 320),
                riskArea: String(e.risk_area || '').slice(0, 64),
              }),
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok || !data.ok) {
              setStatus(`Sniper launch failed: ${data.detail || data.error || res.status}`, true);
              sniperBtn.textContent = orig;
              sniperBtn.disabled = false;
              return;
            }
            setStatus(`Sniper 60m task #${data.continuedTaskId} launched for "${String(e.surface).slice(0, 60)}"`);
            sniperBtn.textContent = `Task #${data.continuedTaskId} ✓`;
            if (typeof window.nexusArtexSelectTask === 'function' && data.continuedTaskId) {
              window.nexusArtexSelectTask(String(data.continuedTaskId));
            }
          } catch (err) {
            setStatus(`Sniper error: ${err.message}`, true);
            sniperBtn.textContent = orig;
            sniperBtn.disabled = false;
          }
        });
        top.appendChild(sniperBtn);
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

  function buildApprovalRow(item) {
    const row = document.createElement('div');
    row.className = 'artex-approval-row';
    row.dataset.approvalId = String(item.id || '');

    const meta = document.createElement('div');
    meta.className = 'artex-approval-meta';

    const headLine = document.createElement('div');
    headLine.className = 'artex-approval-head-line';
    const title = document.createElement('b');
    title.textContent = `Approval #${item.id}`;
    headLine.appendChild(title);

    const tool = document.createElement('code');
    tool.textContent = item.tool || 'action';
    headLine.appendChild(tool);

    if (item.agent) {
      const ag = document.createElement('span');
      ag.className = 'artex-approval-agent';
      ag.textContent = item.agent;
      headLine.appendChild(ag);
    }
    meta.appendChild(headLine);

    const summary = document.createElement('span');
    summary.textContent = item.summary || 'Operator decision required in ARTEX.';
    meta.appendChild(summary);

    if (item.command) {
      const pre = document.createElement('pre');
      pre.className = 'artex-approval-cmd';
      pre.textContent = item.command;
      meta.appendChild(pre);
    }

    const actions = document.createElement('div');
    actions.className = 'artex-actions';
    actions.style.marginTop = '0';

    const allowBtn = document.createElement('button');
    allowBtn.type = 'button';
    allowBtn.className = 'artex-pill-btn artex-pill-btn--allow';
    allowBtn.textContent = 'Allow once';

    const alwaysBtn = document.createElement('button');
    alwaysBtn.type = 'button';
    alwaysBtn.className = 'artex-pill-btn artex-pill-btn--always';
    alwaysBtn.title = 'Allow and pin this target/host for the rest of this task';
    alwaysBtn.textContent = 'Always allow';

    const denyBtn = document.createElement('button');
    denyBtn.type = 'button';
    denyBtn.className = 'artex-pill-btn artex-pill-btn--deny';
    denyBtn.textContent = 'Deny';

    const btns = [allowBtn, alwaysBtn, denyBtn];
    allowBtn.addEventListener('click', () => decideApproval(item.id, 'approve', btns));
    alwaysBtn.addEventListener('click', () => decideApproval(item.id, 'always-allow', btns));
    denyBtn.addEventListener('click', () => decideApproval(item.id, 'deny', btns));

    actions.appendChild(allowBtn);
    actions.appendChild(alwaysBtn);
    actions.appendChild(denyBtn);
    row.appendChild(meta);
    row.appendChild(actions);
    return row;
  }

  function renderApprovals(approvals = []) {
    st.currentApprovals = Array.isArray(approvals) ? approvals : [];
    const count = st.currentApprovals.length;
    const host = byId('artex-chat-approvals');
    const empty = byId('artex-approvals-empty');
    const tabBadge = byId('artex-tab-approvals-n');
    const tabBtn = document.querySelector('#artex-ws-tabs [data-artex-tab="approvals"]');
    const banner = byId('artex-approval-banner');

    if (tabBadge) tabBadge.textContent = String(count);
    if (tabBtn) tabBtn.classList.toggle('is-alert', count > 0);
    if (empty) empty.hidden = count > 0;

    /* Yellow top alert banner (visible on every tab, matching ARTEX's yellow approval sign) */
    if (banner) {
      banner.textContent = '';
      if (count === 0) {
        banner.hidden = true;
      } else {
        banner.hidden = false;
        const bHead = document.createElement('div');
        bHead.className = 'artex-approval-banner-head';

        const bTitle = document.createElement('div');
        bTitle.className = 'artex-approval-banner-title';
        const sign = document.createElement('span');
        sign.className = 'artex-approval-sign';
        sign.textContent = '⚠';
        sign.setAttribute('aria-hidden', 'true');
        const txt = document.createElement('span');
        txt.textContent = `${count} Approval Request${count === 1 ? '' : 's'} Pending — Worker paused until decided`;
        bTitle.appendChild(sign);
        bTitle.appendChild(txt);

        const bActs = document.createElement('div');
        bActs.className = 'artex-actions';
        bActs.style.marginTop = '0';

        if (count > 1 && typeof batchDecideApprovals === 'function') {
          const ids = st.currentApprovals.map((a) => a.id);
          const allowAllBtn = document.createElement('button');
          allowAllBtn.type = 'button';
          allowAllBtn.className = 'artex-pill-btn artex-pill-btn--allow';
          allowAllBtn.textContent = `Allow all (${count})`;
          const denyAllBtn = document.createElement('button');
          denyAllBtn.type = 'button';
          denyAllBtn.className = 'artex-pill-btn artex-pill-btn--deny';
          denyAllBtn.textContent = 'Deny all';
          allowAllBtn.addEventListener('click', () => batchDecideApprovals(ids, 'approve', [allowAllBtn, denyAllBtn]));
          denyAllBtn.addEventListener('click', () => batchDecideApprovals(ids, 'deny', [allowAllBtn, denyAllBtn]));
          bActs.appendChild(allowAllBtn);
          bActs.appendChild(denyAllBtn);
        }

        if (typeof switchTab === 'function') {
          const openTabBtn = document.createElement('button');
          openTabBtn.type = 'button';
          openTabBtn.className = 'artex-pill-btn';
          openTabBtn.textContent = 'Approvals tab';
          openTabBtn.addEventListener('click', () => switchTab('approvals'));
          bActs.appendChild(openTabBtn);
        }

        bHead.appendChild(bTitle);
        bHead.appendChild(bActs);
        banner.appendChild(bHead);

        const bList = document.createElement('div');
        bList.className = 'artex-approval-banner-list';
        for (const item of st.currentApprovals.slice(0, 5)) {
          bList.appendChild(buildApprovalRow(item));
        }
        banner.appendChild(bList);
      }
    }

    if (!host) return;
    host.textContent = '';
    for (const item of st.currentApprovals) {
      host.appendChild(buildApprovalRow(item));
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
      st.currentReportMd = body.markdown || '';
      if (pre) pre.textContent = st.currentReportMd || 'Report is empty for this task.';
      if (st) st.textContent = `Loaded report for task #${taskId} (${st.currentReportMd.length.toLocaleString()} chars).`;
    } catch (err) {
      if (st) st.textContent = `Report fetch failed: ${err.message}`;
    }
  }

    return {
      renderOverview,
      renderFindings,
      promoteArtexFinding,
      renderCoverage,
      renderApprovals,
      loadReport,
    };
  };
})();
