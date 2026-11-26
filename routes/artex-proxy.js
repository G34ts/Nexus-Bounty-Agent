'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX Egress Proxy Sync & Safe Auto-Rotation Routes
 * Extracted from routes/artex-chat.js (Phase 3C).
 */

function registerArtexProxyRoutes(app, {
  artexUpstream,
  proxyPool = null,
  egressProfiles = null,
  store,
  asyncRoute,
}) {
  /* -------------------------------------------- Automated ARTEX egress proxy */
  const ALLOWED_NOISE = new Set(['off', 'quiet', 'balanced', 'aggressive']);
  function displayProxySafe(raw) {
    const s = String(raw || '').trim();
    if (!s) return '';
    try {
      const u = new URL(s);
      return `${u.protocol}//${u.hostname}${u.port ? `:${u.port}` : ''}`;
    } catch (_) {
      return s.replace(/\/\/[^/@\s]+@/, '//');
    }
  }
  const proxySyncState = {
    autoRotate: false,
    nonInterrupting: true,
    intervalMin: 15,
    timer: null,
    deferTimer: null,
    nextRotateAt: null,
    deferredReason: null,
    lastSyncedAt: null,
    lastMode: 'off',
    egressClass: 'direct',
    profileId: null,
    profileName: null,
    lastProxy: '',
    lastIp: '',
    lastMs: null,
    lastError: null,
    cursor: 0,
  };

  function stopAutoRotate() {
    if (proxySyncState.timer) {
      clearInterval(proxySyncState.timer);
      proxySyncState.timer = null;
    }
    if (proxySyncState.deferTimer) {
      clearTimeout(proxySyncState.deferTimer);
      proxySyncState.deferTimer = null;
    }
    proxySyncState.autoRotate = false;
    proxySyncState.nextRotateAt = null;
    proxySyncState.deferredReason = null;
  }

  async function detectActiveArtexWorkers() {
    if (!artexUpstream || !artexUpstream.configured() || typeof artexUpstream.listTasks !== 'function') {
      return { busy: false, activeWorkers: 0, taskId: null };
    }
    try {
      const tRes = await artexUpstream.listTasks();
      const tasks = (tRes.ok && Array.isArray(tRes.data?.tasks || tRes.data))
        ? (tRes.data.tasks || tRes.data)
        : [];
      const running = tasks.filter((t) => {
        const st = String(t && t.status || '').toLowerCase();
        return st === 'running' || st === 'active' || st === 'in_progress' || st === 'settling';
      });
      if (!running.length) return { busy: false, activeWorkers: 0, taskId: null };
      let activeWorkers = 0;
      let busyTaskId = null;
      for (const t of running.slice(0, 4)) {
        const tid = t.id || t.task_id;
        if (!tid || typeof artexUpstream.taskIntents !== 'function') continue;
        const iRes = await artexUpstream.taskIntents(tid);
        const list = (iRes.ok && Array.isArray(iRes.data?.intents || iRes.data))
          ? (iRes.data.intents || iRes.data)
          : [];
        const liveIntents = list.filter((it) => {
          const st = String(it && it.state || '').toLowerCase();
          return st === 'running' || st === 'in_progress' || st === 'claimed';
        });
        if (liveIntents.length) {
          activeWorkers += liveIntents.length;
          if (!busyTaskId) busyTaskId = String(tid);
        }
      }
      return { busy: activeWorkers > 0, activeWorkers, taskId: busyTaskId };
    } catch (_) {
      return { busy: false, activeWorkers: 0, taskId: null };
    }
  }

  async function runScheduledSafeRotate() {
    if (!proxySyncState.autoRotate) return;
    if (proxySyncState.nonInterrupting) {
      const check = await detectActiveArtexWorkers();
      if (check.busy) {
        proxySyncState.deferredReason = `Waiting for ${check.activeWorkers} active worker(s) on task #${check.taskId} to finish turn (non-interrupting)`;
        proxySyncState.nextRotateAt = new Date(Date.now() + 30_000).toISOString();
        if (proxySyncState.deferTimer) clearTimeout(proxySyncState.deferTimer);
        proxySyncState.deferTimer = setTimeout(() => {
          proxySyncState.deferTimer = null;
          runScheduledSafeRotate().catch(() => {});
        }, 30_000);
        if (proxySyncState.deferTimer.unref) proxySyncState.deferTimer.unref();
        return;
      }
    }
    proxySyncState.deferredReason = null;
    try {
      await syncArtexProxy({ mode: 'auto', rotate: true });
    } catch (err) {
      proxySyncState.lastError = String(err && err.message ? err.message : err).slice(0, 200);
    }
    if (proxySyncState.autoRotate) {
      proxySyncState.nextRotateAt = new Date(Date.now() + proxySyncState.intervalMin * 60 * 1000).toISOString();
    }
  }

  function startAutoRotateTimer(mins, nonInterrupting = true) {
    const clamped = Math.max(5, Math.min(120, Number(mins) || proxySyncState.intervalMin || 15));
    stopAutoRotate();
    proxySyncState.autoRotate = true;
    proxySyncState.nonInterrupting = nonInterrupting !== false;
    proxySyncState.intervalMin = clamped;
    proxySyncState.deferredReason = null;
    proxySyncState.nextRotateAt = new Date(Date.now() + clamped * 60 * 1000).toISOString();
    proxySyncState.timer = setInterval(() => {
      runScheduledSafeRotate().catch((err) => {
        proxySyncState.lastError = String(err && err.message ? err.message : err).slice(0, 200);
      });
    }, clamped * 60 * 1000);
    if (proxySyncState.timer.unref) proxySyncState.timer.unref();
  }

  function proxyStateSummary() {
    return {
      autoRotate: proxySyncState.autoRotate,
      nonInterrupting: proxySyncState.nonInterrupting,
      intervalMin: proxySyncState.intervalMin,
      nextRotateAt: proxySyncState.nextRotateAt,
      deferredReason: proxySyncState.deferredReason,
      lastSyncedAt: proxySyncState.lastSyncedAt,
      lastMode: proxySyncState.lastMode,
      egressClass: proxySyncState.egressClass || 'direct',
      profileId: proxySyncState.profileId || null,
      profileName: proxySyncState.profileName || null,
      lastProxy: proxySyncState.lastProxy || null,
      lastIp: proxySyncState.lastIp || null,
      lastMs: proxySyncState.lastMs,
      lastError: proxySyncState.lastError,
    };
  }

  async function syncArtexProxy({
    mode = 'auto',
    proxy = '',
    profileId = '',
    ip = '',
    ms = null,
    refresh = false,
    rotate = false,
    skipCheck = false,
    want = 6,
    timeoutMs = 6000,
    noiseProfile = null,
    autoRotate = undefined,
    intervalMin = undefined,
    nonInterrupting = undefined,
    timerOnly = false,
  } = {}) {
    if (!artexUpstream.configured()) {
      return { ok: false, status: 409, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' };
    }
    const normMode = String(mode || 'auto').toLowerCase();
    const noise = noiseProfile !== null && noiseProfile !== undefined && ALLOWED_NOISE.has(String(noiseProfile).toLowerCase())
      ? String(noiseProfile).toLowerCase()
      : null;

    /* Allow adjusting the auto-rotate timer without disturbing an active proxy or running workers */
    if (timerOnly) {
      if (autoRotate === false) {
        stopAutoRotate();
      } else if (autoRotate === true || intervalMin !== undefined) {
        startAutoRotateTimer(intervalMin || proxySyncState.intervalMin, nonInterrupting !== undefined ? nonInterrupting : proxySyncState.nonInterrupting);
      }
      return {
        ok: true,
        mode: proxySyncState.lastMode,
        egressClass: proxySyncState.egressClass,
        proxy: proxySyncState.lastProxy,
        ip: proxySyncState.lastIp,
        ms: proxySyncState.lastMs,
        state: proxyStateSummary(),
      };
    }

    if (normMode === 'off') {
      stopAutoRotate();
      const patch = { global_proxy: '' };
      if (noise) patch.noise_profile = noise;
      const upd = await artexUpstream.updateSettings(patch);
      if (!upd.ok) {
        proxySyncState.lastError = upd.detail || upd.error;
        return { ok: false, status: upd.status >= 400 ? upd.status : 502, error: upd.error, detail: upd.detail };
      }
      proxySyncState.lastMode = 'off';
      proxySyncState.egressClass = 'direct';
      proxySyncState.profileId = null;
      proxySyncState.profileName = null;
      proxySyncState.lastProxy = '';
      proxySyncState.lastIp = '';
      proxySyncState.lastMs = null;
      proxySyncState.lastError = null;
      proxySyncState.lastSyncedAt = new Date().toISOString();
      try { store.audit('artex.proxy.clear', { ok: true }); } catch (_) {}
      return { ok: true, mode: 'off', egressClass: 'direct', proxy: '', ip: '', ms: null, state: proxyStateSummary() };
    }

    let chosenProxy = '';
    let chosenDisplay = '';
    let chosenIp = String(ip || '');
    let chosenMs = ms !== null && ms !== undefined ? Number(ms) : null;
    let poolLive = 0;
    let egressClass = 'public';
    let chosenProfileId = null;
    let chosenProfileName = null;

    if (normMode === 'profile') {
      if (!egressProfiles) {
        return { ok: false, status: 500, error: 'EGRESS_PROFILES_UNAVAILABLE', detail: 'egressProfiles module is not attached' };
      }
      const pid = String(profileId || '').trim();
      if (!pid) {
        return { ok: false, status: 400, error: 'PROFILE_ID_REQUIRED', detail: 'profileId is required when mode=profile' };
      }
      const resolved = egressProfiles.resolveProxyUrl(pid);
      if (!resolved.ok) {
        const code = resolved.error === 'PROFILE_NOT_FOUND' ? 404 : 400;
        proxySyncState.lastError = resolved.detail || resolved.error;
        return { ok: false, status: code, error: resolved.error, detail: resolved.detail };
      }
      if (!skipCheck && proxyPool) {
        const chk = await proxyPool.check(resolved.proxyUrl, { timeoutMs: Math.min(Number(timeoutMs) || 8000, 15000) });
        try { egressProfiles.recordCheck(resolved.profile.id, chk); } catch (_) {}
        if (!chk.ok) {
          proxySyncState.lastError = chk.error || 'private profile check failed';
          return {
            ok: false,
            status: 502,
            error: 'PROXY_CHECK_FAILED',
            detail: chk.error || 'Private egress profile did not pass connectivity check; ARTEX was NOT switched to direct.',
          };
        }
        chosenIp = chk.ip || chosenIp;
        chosenMs = chk.ms ?? chosenMs;
      } else if (!chosenIp && resolved.profile.lastCheck && resolved.profile.lastCheck.ok) {
        chosenIp = resolved.profile.lastCheck.ip || '';
        chosenMs = resolved.profile.lastCheck.ms ?? chosenMs;
      }
      chosenProxy = resolved.proxyUrl;
      chosenDisplay = resolved.displayUrl || displayProxySafe(resolved.proxyUrl);
      egressClass = 'private';
      chosenProfileId = resolved.profile.id;
      chosenProfileName = resolved.profile.name;
      /* Private tunnels never run public pool auto-rotation */
      stopAutoRotate();
    } else if (normMode === 'manual') {
      const trimmed = String(proxy || '').trim();
      if (!trimmed) {
        return { ok: false, status: 400, error: 'NO_PROXY', detail: 'proxy is required in manual mode' };
      }
      if (!/^(?:https?|socks5h?):\/\/[^/\s]+:\d{2,5}$/i.test(trimmed)) {
        return { ok: false, status: 400, error: 'BAD_PROXY', detail: 'proxy must be http(s):// or socks5://host:port' };
      }
      if (!skipCheck && proxyPool) {
        const chk = await proxyPool.check(trimmed, { timeoutMs: Math.min(Number(timeoutMs) || 6000, 15000) });
        if (!chk.ok) {
          proxySyncState.lastError = chk.error || 'proxy check failed';
          return { ok: false, status: 502, error: 'PROXY_CHECK_FAILED', detail: chk.error || 'proxy did not pass control check' };
        }
        chosenIp = chk.ip || chosenIp;
        chosenMs = chk.ms ?? chosenMs;
      }
      chosenProxy = trimmed;
      chosenDisplay = displayProxySafe(trimmed);
      egressClass = 'manual';
      poolLive = proxyPool ? proxyPool.summary().live : 1;
    } else if (normMode === 'auto') {
      if (!proxyPool) {
        return { ok: false, status: 500, error: 'PROXY_POOL_UNAVAILABLE', detail: 'proxy pool is not attached' };
      }
      const sum = proxyPool.summary();
      if (refresh || sum.live === 0 || !sum.fresh) {
        await proxyPool.fetchAll({ force: Boolean(refresh) });
        await proxyPool.verify({
          want: Math.max(1, Math.min(Number(want) || 6, 25)),
          timeoutMs: Math.max(2000, Math.min(Number(timeoutMs) || 6000, 15000)),
        });
      }
      const liveList = proxyPool.createPool().all();
      poolLive = liveList.length;
      if (!liveList.length) {
        proxySyncState.lastError = 'no verified live proxy in pool';
        return {
          ok: false,
          status: 502,
          error: 'POOL_EMPTY',
          detail: 'No verified proxy passed the control check; ARTEX was NOT switched to direct.',
        };
      }

      /* Pick fastest (or next on rotate), re-checking cached candidates so ARTEX never gets a dead exit */
      const startIdx = rotate ? ((proxySyncState.cursor + 1) % liveList.length) : 0;
      let picked = null;
      for (let step = 0; step < Math.min(liveList.length, 5); step += 1) {
        const idx = (startIdx + step) % liveList.length;
        const cand = liveList[idx];
        if (!refresh && !skipCheck) {
          const chk = await proxyPool.check(cand.proxy, { timeoutMs: Math.min(Number(timeoutMs) || 6000, 10000) });
          if (!chk.ok) continue;
          picked = { proxy: cand.proxy, ip: chk.ip || cand.ip, ms: chk.ms ?? cand.ms, idx };
          break;
        }
        picked = { proxy: cand.proxy, ip: cand.ip, ms: cand.ms, idx };
        break;
      }
      if (!picked) {
        /* Pool went stale — do one fresh re-scrape + verify before failing closed */
        await proxyPool.fetchAll({ force: true });
        const fresh = await proxyPool.verify({
          want: Math.max(1, Math.min(Number(want) || 6, 25)),
          timeoutMs: Math.max(2000, Math.min(Number(timeoutMs) || 6000, 15000)),
        });
        if (!fresh.ok || !fresh.live || !fresh.live.length) {
          proxySyncState.lastError = 'cached proxies died and re-scrape found no live exit';
          return {
            ok: false,
            status: 502,
            error: 'POOL_EMPTY',
            detail: 'Cached proxies died and re-scrape found no working exit; ARTEX was NOT switched to direct.',
          };
        }
        picked = { proxy: fresh.live[0].proxy, ip: fresh.live[0].ip, ms: fresh.live[0].ms, idx: 0 };
        poolLive = fresh.live.length;
      }

      proxySyncState.cursor = picked.idx;
      chosenProxy = picked.proxy;
      chosenDisplay = displayProxySafe(picked.proxy);
      chosenIp = picked.ip || '';
      chosenMs = picked.ms ?? null;
      egressClass = 'public';
    } else {
      return { ok: false, status: 400, error: 'BAD_MODE', detail: 'mode must be auto, profile, manual, or off' };
    }

    const patch = { global_proxy: chosenProxy };
    if (noise) patch.noise_profile = noise;
    const upd = await artexUpstream.updateSettings(patch);
    if (!upd.ok) {
      proxySyncState.lastError = upd.detail || upd.error;
      return { ok: false, status: upd.status >= 400 ? upd.status : 502, error: upd.error, detail: upd.detail };
    }

    proxySyncState.lastMode = normMode;
    proxySyncState.egressClass = egressClass;
    proxySyncState.profileId = chosenProfileId;
    proxySyncState.profileName = chosenProfileName;
    proxySyncState.lastProxy = chosenDisplay || displayProxySafe(chosenProxy);
    proxySyncState.lastIp = chosenIp;
    proxySyncState.lastMs = chosenMs;
    proxySyncState.lastError = null;
    proxySyncState.lastSyncedAt = new Date().toISOString();

    if (normMode === 'profile') {
      stopAutoRotate();
    } else if (autoRotate !== undefined) {
      if (autoRotate) {
        startAutoRotateTimer(intervalMin, nonInterrupting !== undefined ? nonInterrupting : proxySyncState.nonInterrupting);
      } else {
        stopAutoRotate();
      }
    } else if (proxySyncState.autoRotate) {
      proxySyncState.nextRotateAt = new Date(Date.now() + proxySyncState.intervalMin * 60 * 1000).toISOString();
      proxySyncState.deferredReason = null;
    }

    try {
      store.audit('artex.proxy.sync', {
        mode: normMode,
        egressClass,
        profileId: chosenProfileId,
        profileName: chosenProfileName,
        proxy: proxySyncState.lastProxy,
        ip: chosenIp,
        ms: chosenMs,
        autoRotate: proxySyncState.autoRotate,
      });
    } catch (_) {}

    return {
      ok: true,
      mode: normMode,
      egressClass,
      profileId: chosenProfileId,
      profileName: chosenProfileName,
      proxy: proxySyncState.lastProxy,
      ip: chosenIp,
      ms: chosenMs,
      poolLive,
      warning: egressClass === 'private'
        ? null
        : 'a public proxy sees every request and response through it — keep off for sensitive authenticated sessions',
      state: proxyStateSummary(),
    };
  }

  app.locals.syncArtexProxy = syncArtexProxy;

  app.get('/api/artex/proxy', asyncRoute(async (req, res) => {
    const pool = proxyPool ? proxyPool.summary() : { candidates: 0, live: 0, fresh: false };
    const profiles = egressProfiles ? egressProfiles.list() : [];
    let artex = null;
    if (artexUpstream.configured()) {
      const s = await artexUpstream.getSettings();
      if (s.ok && s.data) {
        artex = {
          globalProxySet: Boolean(s.data.global_proxy_set),
          noiseProfile: s.data.noise_profile || 'off',
        };
      }
    }
    return res.json({
      ok: true,
      configured: artexUpstream.configured(),
      egressClass: proxySyncState.egressClass || 'direct',
      pool,
      profiles,
      artex,
      state: proxyStateSummary(),
    });
  }));

  app.post('/api/artex/proxy/sync', asyncRoute(async (req, res) => {
    const body = req.body || {};
    const result = await syncArtexProxy({
      mode: body.mode || 'auto',
      proxy: body.proxy || '',
      profileId: body.profileId || '',
      ip: body.ip || '',
      ms: body.ms,
      refresh: body.refresh === true,
      rotate: body.rotate === true,
      skipCheck: body.skipCheck === true,
      want: body.want,
      timeoutMs: body.timeoutMs,
      noiseProfile: body.noiseProfile,
      autoRotate: body.autoRotate,
      intervalMin: body.intervalMin,
      nonInterrupting: body.nonInterrupting,
      timerOnly: body.timerOnly === true,
    });
    if (!result.ok) {
      return res.status(result.status || 502).json(result);
    }
    return res.json(result);
  }));
}

module.exports = { registerArtexProxyRoutes };
