'use strict';

/**
 * NEXUS-BOUNTY :: host pacer
 * ---------------------------------------------------------------------------
 * The script engine already honours Retry-After for its own retry. The gap is
 * between detectors: template A gets a 429, template B starts immediately and
 * earns a second one. This keeps bounded cooldown state per host (and optional
 * access context) so every participating stage sees the same pause.
 *
 * Rules:
 *   - only retryable answers (429/502/503/504) open a window; a 403 does not,
 *     because waiting does not unlock an authorisation decision.
 *   - the window is capped (default 15 s) so a hostile Retry-After cannot park
 *     the scan, and the scan deadline still wins.
 *   - a transport error is recorded as a class, not as a silent retry.
 *   - internal detectors share this object; external CLI processes are reported
 *     separately and are not claimed to be paced here.
 */

const backoff = require('./backoff');

class HostPacer {
  constructor({
    now = () => Date.now(),
    sleep = (ms) => new Promise((resolve) => setTimeout(resolve, Math.max(0, ms))),
    capMs = 15_000,
    maxEntries = 500,
  } = {}) {
    this.now = now;
    this.sleep = sleep;
    this.capMs = Math.max(0, Number(capMs) || 15_000);
    this.maxEntries = Math.max(10, Number(maxEntries) || 500);
    this.state = new Map();
  }

  key(host, context = '') {
    return `${String(host || 'unknown').toLowerCase()}|${String(context || '')}`;
  }

  entry(key) {
    if (!this.state.has(key)) {
      this.state.set(key, {
        key,
        cooldownUntil: 0,
        notes: 0,
        throttles: 0,
        waitMs: 0,
        lastClass: null,
        lastStatus: null,
      });
      if (this.state.size > this.maxEntries) {
        const oldest = this.state.keys().next().value;
        if (oldest && oldest !== key) this.state.delete(oldest);
      }
    }
    return this.state.get(key);
  }

  cooldownMs(host, context = '') {
    const row = this.entry(this.key(host, context));
    return Math.max(0, row.cooldownUntil - this.now());
  }

  /** Await any active cooldown. Returns the milliseconds waited. */
  async before(host, context = '') {
    const waitMs = this.cooldownMs(host, context);
    if (waitMs > 0) {
      await this.sleep(waitMs);
      const row = this.entry(this.key(host, context));
      row.waitMs += waitMs;
    }
    return waitMs;
  }

  /** Record one response. Returns the classification and any window opened. */
  note(host, { status = 0, headers = null, body = '', context = '' } = {}) {
    const key = this.key(host, context);
    const row = this.entry(key);
    const klass = backoff.classify(status, headers, body);
    row.notes += 1;
    row.lastClass = klass;
    row.lastStatus = Number(status) || 0;
    if (!backoff.isRetryable(status)) return { klass, waitMs: 0, cooldownMs: this.cooldownMs(host, context) };
    const waitMs = backoff.retryAfterMs(headers, this.capMs);
    row.throttles += 1;
    row.cooldownUntil = Math.max(row.cooldownUntil, this.now() + waitMs);
    return { klass, waitMs, cooldownMs: this.cooldownMs(host, context) };
  }

  snapshot() {
    return [...this.state.values()].map((row) => ({
      ...row,
      remainingMs: Math.max(0, row.cooldownUntil - this.now()),
    }));
  }
}

module.exports = { HostPacer };