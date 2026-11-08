'use strict';

/**
 * Burp hand-off.
 *
 * A scan finds something; the next thing an operator wants is that exact request
 * sitting in Burp, editable, without retyping it. This module turns a finding
 * into a Repeater tab so a candidate is one click from a human.
 *
 * Design rules, all of them about not making a scan worse:
 *
 *   - Fail open and fail quiet. Burp not running, not configured, mid-restart,
 *     slow, or advertising a different tool name are all normal states, not scan
 *     errors. Every path here swallows its own failure and reports it as a
 *     status line.
 *   - Never block the scan. The hand-off runs on a bounded queue drained
 *     outside the stage that produced the finding, so a 10 second MCP timeout
 *     cannot stall nuclei.
 *   - Bounded. One scan pushes at most MAX_PUSH tabs; a template that matches 400
 *     vhosts would otherwise open 400 tabs and take Burp down with it.
 *   - Opt-in. Off unless NEXUS_BURP_AUTOPUSH=1, because driving a second tool is
 *     a decision the operator makes, not a default we assume.
 */

const { bridge, TOOLS } = require('./burp');

const MAX_PUSH = Number(process.env.NEXUS_BURP_AUTOPUSH_MAX || 25);
const PUSH_TIMEOUT_MS = Number(process.env.NEXUS_BURP_AUTOPUSH_TIMEOUT_MS || 8000);

function enabled() {
  return process.env.NEXUS_BURP_AUTOPUSH === '1';
}

/**
 * Build the raw HTTP request Burp's create_repeater_tab wants.
 *
 * Burp takes a request verbatim - request line, headers, blank line, body - so
 * this reconstructs one from the finding's URL rather than inventing a client
 * library call. A GET with no body is what a matched URL actually was.
 */
function rawRequestFor(endpoint, headers = {}) {
  let url;
  try {
    url = new URL(String(endpoint));
  } catch (_) {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;

  const lines = [`GET ${url.pathname}${url.search} HTTP/1.1`, `Host: ${url.host}`];
  const seen = new Set(['host']);
  for (const [name, value] of Object.entries(headers || {})) {
    if (!name || seen.has(String(name).toLowerCase())) continue;
    if (/[\r\n]/.test(String(value))) continue;
    lines.push(`${name}: ${value}`);
    seen.add(String(name).toLowerCase());
  }
  lines.push('Connection: close', '', '');
  return {
    content: lines.join('\r\n'),
    targetHostname: url.hostname,
    targetPort: Number(url.port) || (url.protocol === 'https:' ? 443 : 80),
    usesHttps: url.protocol === 'https:',
  };
}

/**
 * A stable, readable tab name. Burp shows tabs left to right, so the severity
 * and host come first: the operator scanning the tab bar sees the worst thing
 * first without opening anything.
 */
function tabNameFor(finding) {
  const sev = String(finding.severity || 'info').toUpperCase().slice(0, 8);
  const host = (() => {
    try { return new URL(String(finding.endpoint)).host; } catch (_) { return 'target'; }
  })();
  const title = String(finding.title || finding.template_id || 'finding').slice(0, 48);
  return `${sev} ${host} · ${title}`.slice(0, 120);
}

/**
 * Per-scan mirror. One instance per scan keeps the counter and the reported
 * failures attributable to the run that caused them.
 */
class BurpMirror {
  constructor({ onStatus } = {}) {
    this.onStatus = typeof onStatus === 'function' ? onStatus : () => {};
    this.queued = 0;
    this.opened = 0;
    this.failed = 0;
    this.skipped = 0;
    this.exhausted = false;
    this.closed = false;
    this.chain = Promise.resolve();
  }

  /** Queue one finding. Returns immediately; never throws. */
  push(finding) {
    if (this.closed || !enabled()) return;
    if (!finding || !finding.endpoint) { this.skipped += 1; return; }
    if (this.queued >= MAX_PUSH) {
      if (!this.exhausted) {
        this.exhausted = true;
        this.onStatus('warn', `burp hand-off stopped at ${MAX_PUSH} tab(s) - raise NEXUS_BURP_AUTOPUSH_MAX to push more`);
      }
      this.skipped += 1;
      return;
    }
    this.queued += 1;
    /* Serialise: Burp's MCP server is one editor, and parallel create_repeater_tab
       calls race on tab focus. A chain also bounds concurrency to one in flight. */
    this.chain = this.chain
      .then(() => this._open(finding))
      .catch(() => { /* _open already accounted for it */ });
  }

  async _open(finding) {
    const request = rawRequestFor(finding.endpoint);
    if (!request) { this.skipped += 1; return; }

    const timer = new Promise((_, reject) =>
      setTimeout(() => reject(new Error('burp hand-off timed out')), PUSH_TIMEOUT_MS));

    try {
      /* Race the MCP call against a local timeout: the bridge has its own 20s
         timeout, which is longer than a scan should ever wait on a side channel. */
      await Promise.race([
        bridge().callTool(TOOLS.repeater.http1, {
          content: request.content,
          targetHostname: request.targetHostname,
          targetPort: request.targetPort,
          usesHttps: request.usesHttps,
          tabName: tabNameFor(finding),
        }),
        timer,
      ]);
      this.opened += 1;
    } catch (err) {
      this.failed += 1;
      /* Report the first failure only: a burst of 25 identical "Burp is not
         running" lines is noise, and one line already tells the operator. */
      if (this.failed === 1) {
        this.onStatus('warn', `burp hand-off unavailable: ${String(err.message || err).slice(0, 160)}`);
      }
    }
  }

  /** Close the queue and report the tally. Never rejects. */
  async finish() {
    this.closed = true;
    try { await this.chain; } catch (_) { /* already accounted */ }
    if (!enabled()) return { enabled: false };
    return {
      enabled: true,
      queued: this.queued,
      opened: this.opened,
      failed: this.failed,
      skipped: this.skipped,
      capped: this.exhausted,
    };
  }
}

module.exports = { BurpMirror, rawRequestFor, tabNameFor, enabled, MAX_PUSH };
