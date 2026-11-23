'use strict';

/**
 * NEXUS-BOUNTY :: scan budget
 * ---------------------------------------------------------------------------
 * Counting after a request is accounting, not a budget. This object is
 * consulted BEFORE dispatch and refuses the request when the allowance is gone,
 * so a stage can stop on purpose and record why.
 *
 * Three independent limits:
 *   requests  attempts, including retries, redirects, baselines and controls
 *   bytes     response bytes, checked as they are read
 *   deadline  wall-clock epoch ms; a stage that is past it sends nothing
 *
 * External scanner processes (httpx/katana/nuclei) cannot be intercepted
 * request-by-request from here. Their own counters are recorded separately and
 * the report must not claim per-request enforcement for them.
 */

class Budget {
  constructor({ requests = Infinity, bytes = Infinity, deadline = null, label = 'scan' } = {}) {
    this.label = String(label);
    this.limitRequests = Number.isFinite(requests) ? Math.max(0, requests) : Infinity;
    this.limitBytes = Number.isFinite(bytes) ? Math.max(0, bytes) : Infinity;
    this.deadline = Number.isFinite(deadline) ? deadline : null;
    this.usedRequests = 0;
    this.usedBytes = 0;
    this.exhausted = false;
    this.reason = null;
  }

  expired(now = Date.now()) {
    return this.deadline !== null && now >= this.deadline;
  }

  remainingRequests() {
    return this.limitRequests === Infinity ? Infinity : Math.max(0, this.limitRequests - this.usedRequests);
  }

  remainingBytes() {
    return this.limitBytes === Infinity ? Infinity : Math.max(0, this.limitBytes - this.usedBytes);
  }

  /** Stop the budget for a reason that is not a reservation (bytes, operator). */
  exhaust(reason = 'exhausted') {
    this.exhausted = true;
    this.reason = this.reason || String(reason);
    return { ok: false, reason: this.reason };
  }

  /** Reserve one request before dispatch. Never over-commits. */
  take(requests = 1) {
    const n = Math.max(0, Number(requests) || 0);
    if (this.exhausted) return { ok: false, reason: this.reason || 'exhausted' };
    if (this.expired()) {
      this.exhausted = true;
      this.reason = 'deadline';
      return { ok: false, reason: 'deadline' };
    }
    if (this.usedRequests + n > this.limitRequests) {
      this.exhausted = true;
      this.reason = 'requests';
      return { ok: false, reason: 'requests' };
    }
    this.usedRequests += n;
    return { ok: true, used: this.usedRequests, remaining: this.remainingRequests() };
  }

  /** Charge requests an external transport already sent, then clamp the rest. */
  spendRequests(requests = 1) {
    const n = Math.max(0, Number(requests) || 0);
    this.usedRequests += n;
    if (this.usedRequests > this.limitRequests) {
      this.exhausted = true;
      this.reason = this.reason || 'requests';
      return false;
    }
    return true;
  }

  /** Charge bytes already read. Returns false once the byte allowance is gone. */
  spendBytes(bytes = 0) {
    const n = Math.max(0, Number(bytes) || 0);
    this.usedBytes += n;
    if (this.usedBytes > this.limitBytes) {
      this.exhausted = true;
      this.reason = this.reason || 'bytes';
      return false;
    }
    return true;
  }

  snapshot() {
    return {
      label: this.label,
      requests: this.usedRequests,
      bytes: this.usedBytes,
      limitRequests: this.limitRequests === Infinity ? null : this.limitRequests,
      limitBytes: this.limitBytes === Infinity ? null : this.limitBytes,
      remainingRequests: this.remainingRequests() === Infinity ? null : this.remainingRequests(),
      remainingBytes: this.remainingBytes() === Infinity ? null : this.remainingBytes(),
      exhausted: this.exhausted,
      reason: this.reason,
    };
  }
}

module.exports = { Budget };