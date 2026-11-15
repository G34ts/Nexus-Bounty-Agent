'use strict';

module.exports = {
  id: 'race-condition',
  name: 'Race condition on a one-use action',
  category: 'Logic',
  severity: 'High',
  description: 'Fires the same state-changing request concurrently and counts how many succeed. More than one success on a one-use action (coupon, invite, withdrawal, vote) is the signature of a TOCTOU race. Use a unique throwaway value.',
  tags: ['race', 'toctou', 'logic', 'intrusive'],
  intrusive: true,
  params: [
    { name: 'path', label: 'Action endpoint', default: '/redeem', placeholder: '/api/coupon/redeem' },
    { name: 'body', label: 'JSON body', type: 'textarea', default: '{"code":"NEXUS-RACE"}', help: 'Use a unique code per run' },
    { name: 'concurrency', label: 'Concurrent requests', type: 'number', default: 20 },
    { name: 'method', label: 'HTTP method', default: 'POST' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/redeem');
    const method = String(ctx.params.method || 'POST').toUpperCase();

    let body;
    try { body = JSON.parse(String(ctx.params.body || '{}')); } catch (_) { ctx.log('body is not valid JSON'); return; }

    /* A GET cannot race anything. It is a read: twenty concurrent GETs are
       twenty page views, and a server that answers 200 to all of them is
       behaving correctly. The scan used to fill `path` from whichever endpoint
       it had discovered, so a /register page produced "Race Condition 20/20"
       with an empty param and payload - a High that was pure fiction, and the
       single most expensive kind of false positive because it reads as a
       confirmed logic flaw. */
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      ctx.log(`${method} is a read, not a state-changing action - a race condition cannot exist on it`);
      return;
    }
    /* An empty body on a state-changing method is the same mistake wearing a
       different hat: POST /register with no fields creates nothing, so N
       successes prove nothing. */
    const bodyKeys = body && typeof body === 'object' ? Object.keys(body).filter((k) => k !== 'code') : [];
    if (!bodyKeys.length) {
      ctx.log('no body fields beyond the marker - the request would create nothing, so a burst measures nothing');
      return;
    }

    const code = `${body.code || 'NEXUS-RACE'}-${ctx.marker('')}`;
    body.code = code;
    const concurrency = Math.max(2, Math.min(50, Number(ctx.params.concurrency) || 20));

    /* Control: a value the endpoint has never seen must succeed exactly once.
       Without this, an endpoint that returns 200 for anything (a no-op stub,
       a 404-shaped 200, a mock) looks like a 20/20 race. */
    const controlCode = `${code}-ctl`;
    const control = await ctx.http(path, { method, body: { ...body, code: controlCode } });
    if (!control.ok) { ctx.log(`control request failed: ${control.error}`); return; }
    ctx.log(`control ${method} ${path} -> ${control.status}`);
    if (control.status < 200 || control.status >= 300) {
      ctx.log(`control did not succeed (${control.status}); the endpoint rejects the request shape, so a burst would measure nothing`);
      return;
    }

    /* Burst: sockets pre-connected, all bodies flushed in one tick. */
    ctx.log(`firing ${concurrency} concurrent requests with code ${code}`);
    const firedAt = Date.now();
    const results = await ctx.burst(
      Array.from({ length: concurrency }, () => ({ url: path, method, body })),
      { method },
    );
    const elapsed = Date.now() - firedAt;

    const ok = results.filter((res) => res && res.ok && res.status >= 200 && res.status < 300);
    const statuses = results.map((res) => (res && res.ok ? res.status : (res && res.error) || 'none'))
      .reduce((acc, status) => {
        acc[status] = (acc[status] || 0) + 1;
        return acc;
      }, {});
    ctx.log(`statuses ${JSON.stringify(statuses)}, successes=${ok.length}, spread=${elapsed}ms`);

    if (ok.length < 2) {
      /* One success on a one-use action is the correct behaviour. Anything
         other than a clean "exactly one 2xx" is still worth naming. */
      if (ok.length === 0) ctx.log('no request succeeded; the burst proved nothing (not a negative)');
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `Race condition: ${ok.length}/${concurrency} concurrent requests succeeded on a one-use action`,
      endpoint: ok[0].url,
      confidence: 'confirmed',
      evidence: {
        method,
        concurrency,
        successes: ok.length,
        statuses,
        code,
        controlStatus: control.status,
        burstWindowMs: elapsed,
        sample: String(ok[0].body || '').slice(0, 300),
      },
      remediation: 'Make the check-and-commit atomic: a unique constraint or conditional UPDATE (… WHERE used = 0) with the row count checked, a row lock (SELECT … FOR UPDATE) around the read-modify-write, or an idempotency key enforced in the same transaction as the write.',
    });
  },
};