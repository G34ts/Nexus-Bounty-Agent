'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.2 ARTEX Burn-Rate & Stall Watchdog
 * ---------------------------------------------------------------------------
 * Tracks rolling token burn rate (`tokensPerMin`) from sequential usage
 * snapshots and detects looping workers that execute many consecutive
 * `tool_use` calls without producing a new finding, fact, or final result.
 */

const DEFAULT_STALL_THRESHOLD = 15;
const DEFAULT_WINDOW_MS = 5 * 60_000;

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
  windowMs = DEFAULT_WINDOW_MS,
  budgetTokens = Number(process.env.ARTEX_TOKEN_BUDGET) || 0,
} = {}) {
  const threshold = Math.max(3, Math.min(200, Math.round(Number(stallThreshold) || DEFAULT_STALL_THRESHOLD)));
  const winMs = Math.max(10_000, Math.min(30 * 60_000, Math.round(Number(windowMs) || DEFAULT_WINDOW_MS)));
  const samples = [];
  const workerStreaks = new Map();
  let lastTotal = 0;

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
    const cur = workerStreaks.get(session) || { toolCalls: 0, lastTool: null };

    if (kind === 'result' || kind === 'finding' || /finding|publish_fact|record_fact|report/.test(tool)) {
      cur.toolCalls = 0;
      cur.lastTool = item.tool || null;
      workerStreaks.set(session, cur);
    } else if (kind === 'tool_use' || kind === 'tool') {
      cur.toolCalls += 1;
      cur.lastTool = item.tool || null;
      workerStreaks.set(session, cur);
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

  function snapshot() {
    const tokensPerMin = computeTokensPerMin();
    const stalledWorkers = [];
    for (const [session, st] of workerStreaks.entries()) {
      if (st.toolCalls >= threshold) {
        stalledWorkers.push({
          session,
          toolCalls: st.toolCalls,
          lastTool: st.lastTool || null,
        });
      }
    }
    const budgetPct = budgetTokens > 0 && lastTotal > 0
      ? Math.min(999, Math.round((lastTotal / budgetTokens) * 100))
      : null;

    return {
      tokensPerMin,
      totalTokens: lastTotal,
      budgetPct,
      stallThreshold: threshold,
      stalledWorkers,
      status: stalledWorkers.length ? 'stalled' : 'ok',
    };
  }

  return {
    recordUsage,
    recordUsageDelta,
    recordActivity,
    snapshot,
  };
}

module.exports = {
  createWatchdog,
  totalTokensOf,
  DEFAULT_STALL_THRESHOLD,
};
