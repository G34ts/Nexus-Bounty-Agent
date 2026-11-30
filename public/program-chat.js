/* ========================================================================== *
 * NEXUS-BOUNTY :: ARTEX LLM Program Intake Chat (All Bug Bounty Platforms)
 * -------------------------------------------------------------------------- *
 * Attaches an interactive ARTEX-backed LLM chat inside the "Program
 * conditions" modal on Scope Intake:
 *   - Drop or paste a program URL from any bug bounty platform (HackerOne,
 *     Bugcrowd, Intigriti, YesWeHack, Immunefi, Federacy, HackenProof,
 *     Yogosha, OpenBugBounty, Cantina, Huntr, security.txt, or custom policy)
 *   - ARTEX LLM analyzes the scope & rules and produces structured scan +
 *     ARTEX settings with strict out-of-scope exclusions
 *   - Auto-applies (or 1-click applies) to the Scan form, config/scope.json
 *     outOfScope, config/scope-targets.json enforcement, and ARTEX handoff.
 *
 * Security: zero innerHTML with untrusted text; DOM builders + textContent only.
 * ========================================================================== */
(() => {
  'use strict';

  const byId = (id) => document.getElementById(id);

  let conversationId = null;
  let currentRecommendation = null;
  let currentProfile = null;
  let modelsLoaded = false;
  let busy = false;

  async function callApi(url, opts = {}) {
    if (window.NexusProgramBridge && typeof window.NexusProgramBridge.api === 'function') {
      return window.NexusProgramBridge.api(url, opts);
    }
    const headers = { ...(opts.headers || {}) };
    if (opts.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const tok = localStorage.getItem('nexus.token') || '';
    if (tok) headers['X-Nexus-Token'] = tok;
    const res = await fetch(url, { ...opts, headers });
    const data = await res.json().catch(() => ({ ok: false, error: `HTTP_${res.status}` }));
    if (!res.ok || data.ok === false) {
      throw new Error(data.detail || data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function showToast(msg, isErr = false) {
    if (window.NexusProgramBridge && typeof window.NexusProgramBridge.toast === 'function') {
      window.NexusProgramBridge.toast(msg, isErr);
    }
  }

  function clearEmptyState() {
    const log = byId('program-chat-log');
    if (!log) return;
    const empty = log.querySelector('.program-chat-empty');
    if (empty) empty.remove();
  }

  function appendChatMessage(role, text, { label = '', badge = '', thinking = false } = {}) {
    const log = byId('program-chat-log');
    if (!log) return null;
    clearEmptyState();

    const el = document.createElement('div');
    el.className = `program-msg program-msg--${role}${thinking ? ' program-msg--thinking' : ''}`;

    const head = document.createElement('div');
    head.className = 'program-msg-head';
    const who = document.createElement('b');
    who.textContent = label || (role === 'user' ? 'Operator' : role === 'system' ? 'Nexus' : 'ARTEX Advisor');
    head.appendChild(who);
    if (badge) {
      const b = document.createElement('span');
      b.className = 'badge neutral';
      b.textContent = badge;
      head.appendChild(b);
    }
    el.appendChild(head);

    const body = document.createElement('div');
    body.className = 'program-msg-body';
    body.textContent = String(text || '');
    el.appendChild(body);

    log.appendChild(el);
    log.scrollTop = log.scrollHeight;
    return el;
  }

  function makePillList(items, variant = '') {
    const wrap = document.createElement('div');
    wrap.className = 'program-pill-wrap';
    if (!items || !items.length) {
      const none = document.createElement('span');
      none.className = 'hint';
      none.textContent = 'none';
      wrap.appendChild(none);
      return wrap;
    }
    for (const item of items.slice(0, 24)) {
      const pill = document.createElement('span');
      pill.className = `program-pill${variant ? ` program-pill--${variant}` : ''}`;
      pill.textContent = String(item);
      wrap.appendChild(pill);
    }
    if (items.length > 24) {
      const more = document.createElement('span');
      more.className = 'program-pill';
      more.textContent = `+${items.length - 24} more`;
      wrap.appendChild(more);
    }
    return wrap;
  }

  function makeKv(pairs) {
    const dl = document.createElement('div');
    dl.className = 'program-kv';
    for (const [k, v] of pairs) {
      if (v === undefined || v === null || v === '') continue;
      const ks = document.createElement('span');
      ks.textContent = k;
      const vs = document.createElement('b');
      vs.textContent = String(v);
      dl.appendChild(ks);
      dl.appendChild(vs);
    }
    return dl;
  }

  function renderRecommendation(rec, appliedInfo = null) {
    const section = byId('program-rec-section');
    const grid = byId('program-rec-grid');
    const title = byId('program-rec-title');
    const sub = byId('program-rec-sub');
    if (!section || !grid) return;

    if (!rec) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    if (title) title.textContent = `${rec.programName || 'Program'} (${rec.platform || 'custom'})`;
    if (sub) {
      if (appliedInfo) {
        sub.textContent = `Applied: ${appliedInfo.inScopeCount || 0} in-scope enforced · ${appliedInfo.outOfScopeAdded?.length || 0} new out-of-scope host(s) added to config/scope.json · ARTEX focus=${rec.artexSettings?.focus || 'gaps'}`;
      } else {
        sub.textContent = 'Review below and click Apply to Scan, Scope & ARTEX (or refine in chat).';
      }
    }

    grid.textContent = '';

    /* 1. In-Scope Assets */
    const b1 = document.createElement('div');
    b1.className = 'program-block';
    const h1 = document.createElement('h4');
    h1.textContent = `In-Scope Assets (${(rec.inScope?.assets || []).length})`;
    b1.appendChild(h1);
    b1.appendChild(makeKv([
      ['Primary target', rec.scanSettings?.target || rec.inScope?.primaryTarget || '—'],
      ['Wildcard (*.apex)', rec.scanSettings?.wildcard ? 'enabled' : 'off'],
      ['Exact host only', rec.scanSettings?.scopeExact ? 'yes' : 'no'],
    ]));
    b1.appendChild(makePillList((rec.inScope?.assets || []).map((a) => a.identifier), 'in'));
    grid.appendChild(b1);

    /* 2. Out-of-Scope Exclusions */
    const b2 = document.createElement('div');
    b2.className = 'program-block';
    const h2 = document.createElement('h4');
    const oosHosts = rec.outOfScope?.hosts || [];
    const oosPaths = rec.outOfScope?.paths || [];
    const oosClasses = rec.outOfScope?.classes || [];
    const shadowed = rec.outOfScope?.shadowedWildcards || [];
    h2.textContent = `Out-of-Scope Excluded (${oosHosts.length} hosts · ${oosPaths.length} paths)`;
    b2.appendChild(h2);
    b2.appendChild(makePillList([...oosHosts, ...oosPaths, ...(rec.outOfScope?.cidrs || [])], 'out'));
    if (shadowed.length) {
      const shNote = document.createElement('p');
      shNote.className = 'hint';
      shNote.textContent = `Wildcard allowlist precedence: ${shadowed.join(', ')} is excluded for other subdomains via exact-host enforcement (named in-scope hosts remain scannable).`;
      b2.appendChild(shNote);
    }
    if (oosClasses.length) {
      const clLabel = document.createElement('p');
      clLabel.className = 'hint';
      clLabel.textContent = 'Excluded vulnerability classes:';
      b2.appendChild(clLabel);
      b2.appendChild(makePillList(oosClasses, 'warn'));
    }
    grid.appendChild(b2);

    /* 3. Nexus Scan, Script & CVE/KEV Settings */
    const s = rec.scanSettings || {};
    const b3 = document.createElement('div');
    b3.className = 'program-block';
    const h3 = document.createElement('h4');
    h3.textContent = 'Recommended Scan, Script & CVE/KEV Settings';
    b3.appendChild(h3);
    const cveFamCount = s.cveFamily ? String(s.cveFamily).split(',').filter(Boolean).length : 0;
    b3.appendChild(makeKv([
      ['Rate limit', `${s.rateLimit || 10} req/s`],
      ['Max endpoints', s.maxEndpoints || 60],
      ['Budget', `${s.timeoutMinutes || 45} min`],
      ['Severity', s.severity || 'critical,high'],
      ['Include / Exclude tags', `${s.includeTags || '(all safe)'} / ${s.excludeTags || 'intrusive,dos'}`],
      ['Library classes', (s.libraryClasses || []).join(', ') || '(filtered ids only)'],
      ['Library scripts', `${(s.libraryScripts || []).length} kept · ${(s.blockedScripts || []).length} filtered out`],
      ['CVE / KEV band', s.cveYears ? `${s.cveYears} · ${s.cveKevOnly ? 'KEV only' : 'all CVEs'} · ${cveFamCount} families (max ${s.cveMaxFamilies || 6})` : 'off'],
      ['Intrusive / Active', `${s.libraryIntrusive ? 'on' : 'off'} / ${s.activeProbe ? 'on' : 'off'}`],
      ['Custom headers', (s.customHeaders || []).join('; ') || 'none'],
    ]));
    if (Array.isArray(s.blockedScripts) && s.blockedScripts.length) {
      const blkLabel = document.createElement('p');
      blkLabel.className = 'hint';
      blkLabel.textContent = 'Filtered-out scripts (excluded by program):';
      b3.appendChild(blkLabel);
      b3.appendChild(makePillList(s.blockedScripts, 'out'));
    }
    grid.appendChild(b3);

    /* 4. ARTEX Follow-up Settings */
    const a = rec.artexSettings || {};
    const b4 = document.createElement('div');
    b4.className = 'program-block';
    const h4 = document.createElement('h4');
    h4.textContent = 'Recommended ARTEX Follow-up Settings';
    b4.appendChild(h4);
    b4.appendChild(makeKv([
      ['Investigation focus', a.focus || 'gaps'],
      ['Task timeout', `${Math.round((Number(a.timeoutSeconds) || 7200) / 3600)}h (${a.timeoutSeconds || 7200}s)`],
    ]));
    if (Array.isArray(a.constraints) && a.constraints.length) {
      const ul = document.createElement('ul');
      ul.className = 'program-list';
      for (const line of a.constraints.slice(0, 6)) {
        const li = document.createElement('li');
        li.textContent = String(line);
        ul.appendChild(li);
      }
      b4.appendChild(ul);
    }
    grid.appendChild(b4);
  }

  async function loadModels() {
    const sel = byId('program-llm-profile');
    const badge = byId('program-llm-badge');
    try {
      const data = await callApi('/api/program-intake/models');
      modelsLoaded = true;
      if (sel) {
        const prev = sel.value;
        sel.textContent = '';
        const profiles = Array.isArray(data.profiles) ? data.profiles : [];
        if (!profiles.length) {
          const opt = document.createElement('option');
          opt.value = '';
          opt.textContent = 'Fallback parser (ARTEX offline)';
          sel.appendChild(opt);
        } else {
          let defaultId = '';
          for (const p of profiles) {
            const opt = document.createElement('option');
            opt.value = String(p.id);
            opt.textContent = `${p.model || p.name}${p.isDefault ? ' (default)' : ''}`;
            sel.appendChild(opt);
            if (p.isDefault) defaultId = String(p.id);
          }
          if (prev && [...sel.options].some((o) => o.value === prev)) sel.value = prev;
          else if (defaultId) sel.value = defaultId;
        }
      }
      if (badge) {
        if (data.artexConnected) {
          badge.className = 'badge ok';
          badge.textContent = `ARTEX LLM ready · ${(data.profiles || []).length} model(s)`;
        } else {
          badge.className = 'badge neutral';
          badge.textContent = 'ARTEX offline · local fallback';
        }
      }
    } catch (_) {
      if (badge) {
        badge.className = 'badge neutral';
        badge.textContent = 'local fallback';
      }
    }
  }

  async function applyCurrentRecommendation({ silent = false } = {}) {
    if (!currentRecommendation) {
      if (!silent) showToast('Analyze a bug bounty program URL or policy first.', true);
      return null;
    }
    const btn = byId('btn-program-apply-all');
    if (btn) { btn.disabled = true; btn.textContent = 'Applying…'; }
    try {
      const enforceImportedScope = byId('program-enforce-scope') ? byId('program-enforce-scope').checked : true;
      const result = await callApi('/api/program-intake/apply', {
        method: 'POST',
        body: JSON.stringify({
          recommendation: currentRecommendation,
          profile: currentProfile,
          enforceImportedScope,
          persistOutOfScope: true,
          saveProgram: true,
        }),
      });
      currentRecommendation = result.recommendation || currentRecommendation;
      renderRecommendation(currentRecommendation, result.applied);

      if (window.NexusProgramBridge && typeof window.NexusProgramBridge.applyRecommendationToUI === 'function') {
        window.NexusProgramBridge.applyRecommendationToUI(result);
      }

      const oosAdded = result.applied?.outOfScopeAdded || [];
      const summaryLine = `Applied "${currentRecommendation.programName}": target=${result.scanFormPatch?.target || '—'}, ${result.scanFormPatch?.rateLimit} req/s, ${result.applied?.inScopeCount || 0} in-scope enforced, ${oosAdded.length} new out-of-scope host(s) excluded in config/scope.json, ARTEX focus=${result.artexPatch?.focus}.`;
      appendChatMessage('system', summaryLine, { label: 'Applied', badge: 'active' });
      showToast(`Applied ${currentRecommendation.programName} to scan, scope & ARTEX.`);
      return result;
    } catch (err) {
      appendChatMessage('system', `Apply failed: ${err.message}`, { label: 'Error' });
      showToast(err.message || 'Could not apply configuration', true);
      return null;
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Apply to Scan, Scope & ARTEX'; }
    }
  }

  function setBusy(nextBusy) {
    busy = nextBusy;
    const bUrl = byId('btn-program-analyze-url');
    const bSend = byId('btn-program-chat-send');
    if (bUrl) {
      bUrl.disabled = nextBusy;
      bUrl.textContent = nextBusy ? 'Analyzing…' : 'Analyze with ARTEX';
    }
    if (bSend) {
      bSend.disabled = nextBusy;
      bSend.textContent = nextBusy ? 'Thinking…' : 'Send';
    }
  }

  async function sendIntakeTurn({ url = '', message = '', text = '' } = {}) {
    if (busy) return;
    const cleanUrl = String(url || '').trim();
    const cleanMsg = String(message || '').trim();
    const cleanText = String(text || '').trim();
    if (!cleanUrl && !cleanMsg && !cleanText) {
      showToast('Drop a bug bounty program URL or type a message first.', true);
      return;
    }

    const userDisplay = cleanUrl && cleanMsg
      ? `${cleanUrl}\n${cleanMsg}`
      : (cleanUrl || cleanMsg || `(Pasted policy text · ${cleanText.length} chars)`);
    appendChatMessage('user', userDisplay);

    const sel = byId('program-llm-profile');
    const llmProfileId = sel && sel.value ? Number(sel.value) : null;
    const selectedLabel = sel && sel.selectedOptions && sel.selectedOptions[0] ? sel.selectedOptions[0].textContent : 'ARTEX LLM';
    const thinkingEl = appendChatMessage(
      'assistant',
      cleanUrl ? `Fetching ${cleanUrl} and consulting ${selectedLabel}…` : `Consulting ${selectedLabel}…`,
      { label: 'ARTEX Advisor', badge: 'working', thinking: true },
    );

    setBusy(true);
    try {
      const payload = {
        url: cleanUrl || undefined,
        message: cleanMsg || undefined,
        text: cleanText || undefined,
        conversationId: conversationId || undefined,
        llmProfileId: llmProfileId || undefined,
        previousRecommendation: (!cleanUrl && !cleanText && currentRecommendation) ? currentRecommendation : undefined,
      };
      const data = await callApi('/api/program-intake/chat', {
        method: 'POST',
        body: JSON.stringify(payload),
      });

      if (thinkingEl) thinkingEl.remove();

      if (data.conversationId) conversationId = data.conversationId;
      if (data.fetched && data.fetched.ok && data.fetched.note) {
        appendChatMessage('system', data.fetched.note, { label: 'Fetched', badge: data.fetched.platform || 'url' });
      }

      const modeBadge = data.mode === 'artex-llm'
        ? (data.model || 'ARTEX LLM')
        : data.mode === 'needs-paste'
          ? 'paste required'
          : 'fallback parser';
      appendChatMessage('assistant', data.reply || 'Done.', { label: 'ARTEX Advisor', badge: modeBadge });

      if (data.policyText && window.NexusProgramBridge) {
        window.NexusProgramBridge.setPolicyText(data.policyText, data.recommendation?.programName);
      }

      if (data.recommendation) {
        currentRecommendation = data.recommendation;
        currentProfile = data.profile || currentProfile;
        renderRecommendation(currentRecommendation);
        if (currentProfile && window.NexusProgramBridge) {
          window.NexusProgramBridge.renderProfile(currentProfile);
        }

        const autoApply = byId('program-auto-apply') ? byId('program-auto-apply').checked : true;
        if (autoApply) {
          await applyCurrentRecommendation({ silent: true });
        }
      }
    } catch (err) {
      if (thinkingEl) thinkingEl.remove();
      appendChatMessage('system', `Intake error: ${err.message}`, { label: 'Error' });
      showToast(err.message || 'Program intake failed', true);
    } finally {
      setBusy(false);
    }
  }

  function resetChat() {
    conversationId = null;
    currentRecommendation = null;
    currentProfile = null;
    const log = byId('program-chat-log');
    if (log) {
      log.textContent = '';
      const empty = document.createElement('div');
      empty.className = 'program-chat-empty';
      empty.textContent = 'Chat cleared. Drop any bug bounty program URL above (HackerOne, Bugcrowd, Intigriti, YesWeHack, Immunefi, etc.) or paste private scope/rules below.';
      log.appendChild(empty);
    }
    renderRecommendation(null);
  }

  function wireDragAndDrop() {
    const zone = byId('program-intake-drop');
    const urlInput = byId('program-url');
    if (!zone || !urlInput) return;

    const extractDroppedText = (dt) => {
      if (!dt) return '';
      return (dt.getData('text/uri-list') || dt.getData('text/plain') || '').trim().split(/\r?\n/)[0].trim();
    };

    zone.addEventListener('dragover', (e) => {
      e.preventDefault();
      zone.classList.add('is-dragover');
    });
    zone.addEventListener('dragleave', () => zone.classList.remove('is-dragover'));
    zone.addEventListener('drop', (e) => {
      e.preventDefault();
      zone.classList.remove('is-dragover');
      const dropped = extractDroppedText(e.dataTransfer);
      if (!dropped) return;
      if (/^https?:\/\//i.test(dropped)) {
        urlInput.value = dropped;
        sendIntakeTurn({ url: dropped });
      } else {
        const input = byId('program-chat-input');
        if (input) input.value = dropped;
      }
    });

    /* Auto-analyze when user presses Enter inside the URL input */
    urlInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        sendIntakeTurn({ url: urlInput.value });
      }
    });

    /* When user pastes any recognized bug bounty program URL into the URL field, trigger immediately */
    const AUTO_ANALYZE_URL_RE = /^https:\/\/(?:(?:www|api|app|audits|platform|bugbounty)\.)?(?:yeswehack\.com\/programs\/|hackerone\.com\/[a-z0-9][a-z0-9._-]+|bugcrowd\.com\/(?:engagements\/)?[a-z0-9][a-z0-9._-]+|intigriti\.com\/(?:researcher\/)?programs\/|immunefi\.com\/(?:bug-bounty|bounty)\/|federacy\.com\/[a-z0-9][a-z0-9._-]+|hackenproof\.com\/|yogosha\.com\/|openbugbounty\.org\/bugbounty\/|cantina\.xyz\/(?:bounties|competitions)\/|huntr\.(?:com|dev)\/|bugrap\.io\/|bugbase\.ai\/|code4rena\.com\/|sherlock\.xyz\/|patchstack\.com\/|synack\.com\/|cobalt\.io\/|inspectiv\.com\/|standoff365\.com\/)/i;
    const SECURITY_TXT_RE = /^https:\/\/[^/\s]+\/(?:\.well-known\/)?security\.txt$/i;
    urlInput.addEventListener('paste', () => {
      setTimeout(() => {
        const val = urlInput.value.trim();
        if (AUTO_ANALYZE_URL_RE.test(val) || SECURITY_TXT_RE.test(val)) {
          sendIntakeTurn({ url: val });
        }
      }, 30);
    });
  }

  function init() {
    const analyzeBtn = byId('btn-program-analyze-url');
    const sendBtn = byId('btn-program-chat-send');
    const resetBtn = byId('btn-program-chat-reset');
    const applyAllBtn = byId('btn-program-apply-all');
    const chatInput = byId('program-chat-input');

    if (analyzeBtn) {
      analyzeBtn.addEventListener('click', () => {
        const url = (byId('program-url')?.value || '').trim();
        const extra = (chatInput?.value || '').trim();
        if (extra && chatInput) chatInput.value = '';
        sendIntakeTurn({ url, message: extra });
      });
    }

    if (sendBtn) {
      sendBtn.addEventListener('click', () => {
        const msg = (chatInput?.value || '').trim();
        if (!msg) return;
        chatInput.value = '';
        /* Treat large pasted text (> 300 chars without a single URL) as pasted policy text */
        const isLargePaste = msg.length > 300 && !/^https:\/\//i.test(msg);
        sendIntakeTurn(isLargePaste ? { text: msg, message: 'Analyze this pasted program scope & rules, pick scan + ARTEX settings, and exclude out-of-scope assets.' } : { message: msg });
      });
    }

    if (chatInput) {
      chatInput.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          sendBtn?.click();
        }
      });
    }

    if (resetBtn) resetBtn.addEventListener('click', () => resetChat());
    if (applyAllBtn) applyAllBtn.addEventListener('click', () => applyCurrentRecommendation());

    document.querySelectorAll('[data-program-chip]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const prompt = chip.getAttribute('data-program-chip') || '';
        if (!prompt) return;
        sendIntakeTurn({ message: prompt });
      });
    });

    wireDragAndDrop();

    window.NexusProgramChat = {
      onModalOpen: () => {
        if (!modelsLoaded) loadModels();
      },
      refreshModels: () => loadModels(),
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
