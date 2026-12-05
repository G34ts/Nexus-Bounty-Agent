'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.2 ARTEX Burn-Rate & Stall Watchdog
 * ---------------------------------------------------------------------------
 * Tracks rolling token burn rate (`tokensPerMin`) from sequential usage
 * snapshots and detects looping workers that execute many consecutive
 * `tool_use` calls without producing a new finding, fact, or final result.
 */

const DEFAULT_STALL_THRESHOLD = 15;
const DEFAULT_OVERBUDGET_CALLS = 30;
const DEFAULT_AUTH_401_THRESHOLD = 5;
const DEFAULT_PROXY_502_THRESHOLD = 2;
const DEFAULT_WINDOW_MS = 5 * 60_000;
const DEFAULT_CONCLUDE_GRACE_MS = 90_000;
const AUTH_EXPIRED_RE = /\b(?:HTTP\/[\d.]+\s+401\b|401\s+Unauthorized|UNAUTHENTICATED|Authentication\s+required|You\s+need\s+to\s+login\s+first|token[\s_-]*expired|jwt[\s_-]*expired|session[\s_-]*expired|invalid[\s_-]*token|expired[\s_-]*token|authentication[\s_-]*expired)\b/i;
const PROXY_502_RE = /(?:proxyconnect|Received\s+HTTP\s+code\s+502\s+from\s+proxy|502\s+Bad\s+Gateway.{0,120}(?:proxy|8788)|(?:proxy|8788).{0,120}502\b|PROXY_502_UPSTREAM_DEAD|CONNECT\s+tunnel\s+failed,\s+response\s+502)/i;

function buildConcludePrompt({ stalledWorkers = [], reason = 'operator_conclude', graceSeconds = 90 } = {}) {
  const workers = Array.isArray(stalledWorkers) && stalledWorkers.length
    ? stalledWorkers.map((w) => `${w.session} (${w.toolCalls} tool calls)`).join(', ')
    : 'active workers';
  const grace = Math.max(10, Math.min(300, Math.round(Number(graceSeconds) || 90)));
  return [
    `[CONCLUDE / FLUSH PHASE — ${grace}s GRACE WINDOW]`,
    `Reason: ${String(reason || 'graceful_wrap_up').slice(0, 120)} (${workers}).`,
    'Stop opening new exploratory probes immediately.',
    'Using ONLY evidence you already observed in this session:',
    '1. Flush any confirmed security findings that passed the 3-pass verification gate (with baseline/test/control traffic).',
    '2. Record concise `fact` nodes for key confirmed surfaces, dead-ends, and auth boundaries so nothing is lost on pause.',
    '3. Close your active intent cleanly before the grace window ends.',
  ].join('\n');
}

function totalTokensOf(usage) {
  if (!usage || typeof usage !== 'object') return 0;
  const total = Number(usage.totalTokens ?? usage.total_tokens);
  if (Number.isFinite(total) && total > 0) return total;
  const inp = Number(usage.inputTokens ?? usage.input_tokens ?? usage.prompt_tokens) || 0;
  const out = Number(usage.outputTokens ?? usage.output_tokens ?? usage.completion_tokens) || 0;
  return inp + out;
}

function createWatchdog({
  stallThreshold = Number(process.env.ARTEX_STALL_THRESHOLD) || DEFAULT_STALL_THRESHOLD,
  overbudgetCalls = Number(process.env.ARTEX_WORKER_CALL_CAP) || DEFAULT_OVERBUDGET_CALLS,
  auth401Threshold = Number(process.env.ARTEX_AUTH_401_THRESHOLD) || DEFAULT_AUTH_401_THRESHOLD,
  proxy502Threshold = Number(process.env.ARTEX_PROXY_502_THRESHOLD) || DEFAULT_PROXY_502_THRESHOLD,
  windowMs = DEFAULT_WINDOW_MS,
  budgetTokens = Number(process.env.ARTEX_TOKEN_BUDGET) || 0,
  concludeGraceMs = Number(process.env.ARTEX_CONCLUDE_GRACE_MS) || DEFAULT_CONCLUDE_GRACE_MS,
} = {}) {
  const threshold = Math.max(3, Math.min(200, Math.round(Number(stallThreshold) || DEFAULT_STALL_THRESHOLD)));
  const callCap = Math.max(10, Math.min(300, Math.round(Number(overbudgetCalls) || DEFAULT_OVERBUDGET_CALLS)));
  const authThreshold = Math.max(2, Math.min(50, Math.round(Number(auth401Threshold) || DEFAULT_AUTH_401_THRESHOLD)));
  const proxyThreshold = Math.max(1, Math.min(20, Math.round(Number(proxy502Threshold) || DEFAULT_PROXY_502_THRESHOLD)));
  const winMs = Math.max(10_000, Math.min(30 * 60_000, Math.round(Number(windowMs) || DEFAULT_WINDOW_MS)));
  const graceMs = Math.max(10_000, Math.min(300_000, Math.round(Number(concludeGraceMs) || DEFAULT_CONCLUDE_GRACE_MS)));
  const samples = [];
  const workerStreaks = new Map();
  let lastTotal = 0;
  let concludingUntil = 0;
  let auth401Count = 0;
  let lastAuth401Session = null;
  let proxy502Count = 0;
  let lastProxy502Session = null;

  function markConcluding(now = Date.now(), customGraceMs = graceMs) {
    const g = Math.max(5_000, Math.min(300_000, Math.round(Number(customGraceMs) || graceMs)));
    concludingUntil = now + g;
    return snapshot(now);
  }

  function clearConcluding() {
    concludingUntil = 0;
    return snapshot();
  }

  function clearAuthAlert() {
    auth401Count = 0;
    lastAuth401Session = null;
    return snapshot();
  }

  function clearProxyAlert() {
    proxy502Count = 0;
    lastProxy502Session = null;
    return snapshot();
  }

  function recordUsage(usage, now = Date.now()) {
    const total = totalTokensOf(usage);
    if (total <= 0) return snapshot();
    if (total < lastTotal && samples.length > 0) {
      /* Reset if a new task or counter reset occurred */
      samples.length = 0;
    }
    lastTotal = total;
    samples.push({ ts: now, total });
    const cutoff = now - winMs;
    while (samples.length > 2 && samples[0].ts < cutoff) {
      samples.shift();
    }
    return snapshot();
  }

  function recordUsageDelta(deltaUsage, now = Date.now()) {
    const delta = totalTokensOf(deltaUsage);
    if (delta <= 0) return snapshot();
    return recordUsage({ totalTokens: lastTotal + delta }, now);
  }

  function recordActivity(item) {
    if (!item || typeof item !== 'object') return snapshot();
    const session = String(item.session || item.worker || 'plan').trim() || 'plan';
    const kind = String(item.kind || '').toLowerCase();
    const tool = String(item.tool || '').toLowerCase();
    const cur = workerStreaks.get(session) || { toolCalls: 0, totalCalls: 0, closed: false, lastTool: null };

    if (kind === 'result') {
      cur.toolCalls = 0;
      cur.closed = true;
      cur.lastTool = item.tool || null;
      workerStreaks.set(session, cur);
    } else if (kind === 'finding' || /finding|publish_fact|record_fact|report/.test(tool)) {
      cur.toolCalls = 0;
      cur.lastTool = item.tool || null;
      workerStreaks.set(session, cur);
    } else if (kind === 'tool_use' || kind === 'tool') {
      cur.toolCalls += 1;
      cur.totalCalls += 1;
      cur.closed = false;
      cur.lastTool = item.tool || null;
      workerStreaks.set(session, cur);
    } else if (kind === 'tool_result' || kind === 'text' || kind === 'error') {
      const txt = String(item.content || '');
      if (txt && AUTH_EXPIRED_RE.test(txt)) {
        auth401Count += 1;
        lastAuth401Session = session;
      }
      if (txt && PROXY_502_RE.test(txt)) {
        proxy502Count += 1;
        lastProxy502Session = session;
      }
    }
    return snapshot();
  }

  function computeTokensPerMin() {
    if (samples.length < 2) return 0;
    const first = samples[0];
    const last = samples[samples.length - 1];
    const dtMs = Math.max(1000, last.ts - first.ts);
    const dTok = Math.max(0, last.total - first.total);
    return Math.round((dTok / dtMs) * 60_000);
  }

  function snapshot(now = Date.now()) {
    const tokensPerMin = computeTokensPerMin();
    const stalledWorkers = [];
    const overbudgetWorkers = [];
    for (const [session, st] of workerStreaks.entries()) {
      if (st.toolCalls >= threshold) {
        stalledWorkers.push({
          session,
          toolCalls: st.toolCalls,
          totalCalls: st.totalCalls || st.toolCalls,
          lastTool: st.lastTool || null,
        });
      }
      if (!st.closed && /^intent:\d+$/i.test(session) && (st.totalCalls || 0) >= callCap) {
        overbudgetWorkers.push({
          session,
          totalCalls: st.totalCalls,
          lastTool: st.lastTool || null,
        });
      }
    }
    const budgetPct = budgetTokens > 0 && lastTotal > 0
      ? Math.min(999, Math.round((lastTotal / budgetTokens) * 100))
      : null;
    const concluding = concludingUntil > now;
    const concludeRemainingSec = concluding ? Math.max(1, Math.ceil((concludingUntil - now) / 1000)) : 0;
    const authExpired = auth401Count >= authThreshold;
    const proxyDead = proxy502Count >= proxyThreshold;
    const recommendedAction = concluding
      ? 'wait-conclude'
      : (proxyDead
        ? 'drop_proxy'
        : (stalledWorkers.length || overbudgetWorkers.length || (budgetPct !== null && budgetPct >= 90)
          ? 'conclude'
          : (authExpired ? 'refresh_token' : null)));

    return {
      tokensPerMin,
      totalTokens: lastTotal,
      budgetPct,
      stallThreshold: threshold,
      overbudgetCalls: callCap,
      stalledWorkers,
      overbudgetWorkers,
      auth401Count,
      authExpired,
      lastAuth401Session,
      proxy502Count,
      proxyDead,
      lastProxy502Session,
      concluding,
      concludeGraceMs: graceMs,
      concludeRemainingSec,
      recommendedAction,
      status: concluding
        ? 'concluding'
        : (proxyDead
          ? 'proxy_dead'
          : (stalledWorkers.length
            ? 'stalled'
            : (overbudgetWorkers.length ? 'overbudget' : (authExpired ? 'auth_expired' : 'ok')))),
    };
  }

  return {
    recordUsage,
    recordUsageDelta,
    recordActivity,
    markConcluding,
    clearConcluding,
    clearAuthAlert,
    clearProxyAlert,
    snapshot,
  };
}

module.exports = {
  createWatchdog,
  totalTokensOf,
  buildConcludePrompt,
  DEFAULT_STALL_THRESHOLD,
  DEFAULT_AUTH_401_THRESHOLD,
  DEFAULT_PROXY_502_THRESHOLD,
  DEFAULT_CONCLUDE_GRACE_MS,
};
