'use strict';

/**
 * Single-packet race over HTTP/2.
 *
 * Distinct from `race-condition`, and deliberately not a rename of it:
 * `race-condition` sends N HTTP/1.1 requests over N sockets with a last-byte
 * sync. That is a tight burst, but the requests still travel on separate
 * connections, so a server that serialises per connection can legitimately
 * order them, and a burst of 2xx responses proves nothing about a window.
 *
 * This template uses one HTTP/2 connection and one synchronous release of every
 * stream's final frames. When HTTP/2 is unavailable it says so and stops - it
 * does not silently degrade to the HTTP/1.1 burst and keep the "single packet"
 * name.
 *
 * Proof is the committed state, never the response count:
 *   - a sequential control must commit exactly once (else the token is not
 *     one-use and concurrency measures nothing);
 *   - the readback must show MORE THAN ONE commit.
 * Without a readback the finding is a lead (`likely`), not a confirmed race.
 */

const { singlePacket, countSuccesses } = require('../h2');

function isHttp2Target(url) {
  return String(url || '').startsWith('https:');
}

module.exports = {
  id: 'race-single-packet',
  name: 'Single-packet race over HTTP/2 (one-use action)',
  category: 'Logic',
  severity: 'High',
  description: 'Releases the final frames of N HTTP/2 streams in one synchronous pass against a one-use action, then reads the committed state. Proves a TOCTOU only when the sequential control consumes the token exactly once and the concurrent release consumes it more than once.',
  tags: ['race', 'toctou', 'http2', 'single-packet', 'logic', 'intrusive'],
  intrusive: true,
  params: [
    { name: 'path', label: 'Action endpoint', default: '/redeem-h2', placeholder: '/api/coupon/redeem' },
    { name: 'body', label: 'JSON body', type: 'textarea', default: '{"code":"NEXUS-H2"}', help: 'A field the endpoint treats as one-use (coupon, invite, withdrawal, vote).' },
    { name: 'readback', label: 'State readback URL', default: '', placeholder: '/api/coupon/{code}/status', help: 'REQUIRED for a confirmed finding. {code} is replaced with the run value. Must report how many times the action was consumed.' },
    { name: 'countField', label: 'Readback field holding the use count', default: 'commits', help: 'JSON path (dot notation) into the readback body.' },
    { name: 'concurrency', label: 'Concurrent streams', type: 'number', default: 20 },
    { name: 'method', label: 'HTTP method', default: 'POST' },
    { name: 'insecure', label: 'Accept self-signed TLS (lab only)', default: 'false' },
  ],

  async run(ctx) {
    const target = String(ctx.target || '');
    if (!isHttp2Target(target)) {
      ctx.log('HTTP/2 is negotiated over TLS here; an http:// target has no h2 path. Not falling back to a labelled burst.');
      return;
    }

    const path_ = String(ctx.params.path || '/redeem-h2');
    const method = String(ctx.params.method || 'POST').toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      ctx.log(`${method} is a read; a race cannot exist on it`);
      return;
    }

    let body;
    try { body = JSON.parse(String(ctx.params.body || '{}')); } catch (_) { ctx.log('body is not valid JSON'); return; }
    const bodyKeys = body && typeof body === 'object' ? Object.keys(body).filter((k) => k !== 'code') : [];
    if (!bodyKeys.length) {
      ctx.log('no body fields beyond the marker - the request would create nothing, so releasing N streams measures nothing');
      return;
    }

    const insecure = String(ctx.params.insecure || '').toLowerCase() === 'true';
    const concurrency = Math.max(2, Math.min(50, Number(ctx.params.concurrency) || 20));
    const url = new URL(path_, target).toString();
    const base = new URL(target).origin;

    const code = `${body.code || 'NEXUS-H2'}-${ctx.marker('')}`;

    /* ---- control 1: a one-use value commits exactly once ---------------- */
    const controlCode = `${code}-ctl`;
    let control;
    try {
      control = await singlePacket(
        [{ url, method, body: { ...body, code: controlCode } }],
        { base, insecure, timeoutMs: 10_000 },
      );
    } catch (err) {
      ctx.log(`HTTP/2 connect failed (${err.message}); this target does not offer h2 to this client - no finding, no fallback claim`);
      return;
    }
    if (!control[0]?.ok) { ctx.log(`control failed: ${control[0]?.error}`); return; }
    ctx.log(`control ${method} ${path_} -> ${control[0].status}`);
    if (control[0].status < 200 || control[0].status >= 300) {
      ctx.log(`control did not succeed (${control[0].status}); the endpoint rejects the request shape`);
      return;
    }
    if (typeof ctx.control === 'function') ctx.control('control:one-use-value-h2');

    /* ---- control 2: the same value twice, sequentially ------------------ */
    const seqBody = { ...body, code: `${code}-seq` };
    const seqFirst = await singlePacket([{ url, method, body: seqBody }], { base, insecure });
    const seqSecond = await singlePacket([{ url, method, body: seqBody }], { base, insecure });
    const okStatus = (r) => r && r.ok && r.status >= 200 && r.status < 300;
    if (!seqFirst[0]?.ok || !seqSecond[0]?.ok) {
      ctx.log('sequential control failed at the transport layer; a release would measure nothing');
      return;
    }
    if (okStatus(seqFirst[0]) && okStatus(seqSecond[0])) {
      ctx.log(`sequential use succeeded twice (${seqFirst[0].status}/${seqSecond[0].status}) - the endpoint has no one-use semantics`);
      return;
    }
    if (!okStatus(seqFirst[0])) {
      ctx.log(`first sequential use did not succeed (${seqFirst[0].status}); the action itself is rejected`);
      return;
    }
    ctx.log(`sequential control ${seqFirst[0].status}/${seqSecond[0].status} · exactly one use`);

    /* ---- readback before ------------------------------------------------ */
    const readback = String(ctx.params.readback || '').trim().replace('{code}', encodeURIComponent(code));
    const countField = String(ctx.params.countField || 'commits');
    const readCount = async () => {
      if (!readback) return null;
      const res = await singlePacket([{ url: new URL(readback, target).toString(), method: 'GET' }], { base, insecure });
      if (!res[0]?.ok) return null;
      let parsed;
      try { parsed = JSON.parse(res[0].body || ''); } catch (_) { return null; }
      const value = countField.split('.').reduce((acc, key) => (acc && acc[key] !== undefined ? acc[key] : undefined), parsed);
      return Number.isFinite(Number(value)) ? Number(value) : null;
    };
    const before = await readCount();

    /* ---- the release ---------------------------------------------------- */
    ctx.log(`releasing ${concurrency} HTTP/2 streams together with code ${code}`);
    const firedAt = Date.now();
    let results;
    try {
      results = await singlePacket(
        Array.from({ length: concurrency }, () => ({ url, method, body: { ...body, code } })),
        { base, insecure, timeoutMs: 15_000 },
      );
    } catch (err) {
      ctx.log(`the release failed (${err.message}); nothing measured`);
      return;
    }
    const elapsed = Date.now() - firedAt;

    const successes = countSuccesses(results);
    const statuses = results.reduce((acc, r) => {
      const key = r && r.ok ? r.status : (r && r.error) || 'none';
      acc[key] = (acc[key] || 0) + 1;
      return acc;
    }, {});
    ctx.log(`statuses ${JSON.stringify(statuses)}, successes=${successes}, window=${elapsed}ms`);

    if (successes < 2) {
      ctx.log('fewer than two streams succeeded; the release proved nothing (not a negative)');
      return;
    }

    const after = await readCount();
    if (readback && after === null) ctx.log(`readback ${readback} did not yield "${countField}"; reporting a lead, not a confirmed race`);

    const committedTwice = before !== null && after !== null && after > before + 1;
    if (readback && after !== null && !committedTwice) {
      ctx.log(`readback shows ${after} commit(s) from a baseline of ${before}; the 2xx count overstates what committed - not reporting a race`);
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `Single-packet race: ${successes}/${concurrency} HTTP/2 streams committed a one-use action${committedTwice ? ` (${after} commits)` : ''}`,
      endpoint: url,
      confidence: committedTwice ? 'confirmed' : 'likely',
      evidence: {
        protocol: 'h2',
        method,
        concurrency,
        successes,
        statuses,
        code,
        transport: { streams: results.length, releasedTogether: true, releaseWindowMs: elapsed },
        control: {
          oneUseStatus: control[0].status,
          sequential: { first: seqFirst[0].status, second: seqSecond[0].status, exactlyOne: true },
        },
        readback: readback ? { url: readback, field: countField, before, after } : null,
        /* The response sample is what the client saw, not proof of commit. */
        sample: String(results.find((r) => r && r.ok && r.status >= 200 && r.status < 300)?.body || '').slice(0, 300),
      },
      remediation: 'Make the check-and-commit atomic: a conditional UPDATE ... WHERE used = 0 checked by rowcount, a unique constraint on the one-use value, or SELECT ... FOR UPDATE around the read-modify-write. Serialising at the application layer is not sufficient once requests share a connection, because they arrive before any handler runs.',
    });
  },
};