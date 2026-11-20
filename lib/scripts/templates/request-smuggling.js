'use strict';

/**
 * HTTP request smuggling — CL.TE / TE.CL timing detection.
 *
 * A front-end and a back-end that disagree about message framing leave one
 * request inside the other. The low-noise detection is the timing differential:
 * send a request that is complete under the front-end's framing but incomplete
 * under the back-end's, and watch for the back-end to wait for bytes that will
 * never arrive. A fast baseline proves the endpoint is otherwise responsive.
 *
 * This is a detection, not an exploit: a timeout is strong evidence of a
 * desync window, and the report says "likely" until a poisoned follow-up
 * request proves it. Do not fire smuggling probes at a third-party target
 * without a scope that explicitly allows protocol-level testing.
 */
module.exports = {
  id: 'request-smuggling',
  name: 'HTTP request smuggling (CL.TE / TE.CL)',
  category: 'Injection',
  severity: 'Critical',
  proofVersion: 2,
  description: 'Sends a normal POST as a latency baseline, then a CL.TE probe and a TE.CL probe on a raw socket. A probe that hangs well past the baseline, while the baseline answers quickly, is a framing desync window between the edge and the origin.',
  tags: ['smuggling', 'desync', 'clte', 'tecl', 'protocol'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/', placeholder: '/api' },
    { name: 'timeoutMs', label: 'Probe timeout (ms)', type: 'number', default: 2500 },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const timeoutMs = Math.max(800, Math.min(10000, Number(ctx.params.timeoutMs) || 2500));

    const baseline = await ctx.raw(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'a=1',
      timeoutMs,
    });
    ctx.log(`baseline → ${baseline.status || baseline.error} in ${baseline.timeMs}ms`);
    if (!baseline.ok || baseline.timedOut || baseline.timeMs > timeoutMs * 0.8) {
      ctx.log('baseline is slow or failed; a timing differential would be meaningless');
      return;
    }

    /* CL.TE: the front-end honours Content-Length (4 bytes = "1\r\nZ"), the
       back-end honours chunked and waits for the rest of chunk 1's CRLF. */
    const clte = await ctx.raw(path, {
      method: 'POST',
      autoLength: false,
      headers: [
        ['Content-Type', 'application/x-www-form-urlencoded'],
        ['Content-Length', '4'],
        ['Transfer-Encoding', 'chunked'],
      ],
      body: '1\r\nZ\r\nQ',
      timeoutMs,
    });
    ctx.log(`CL.TE probe → ${clte.status || clte.error} in ${clte.timeMs}ms timedOut=${Boolean(clte.timedOut)}`);

    /* TE.CL: the front-end honours chunked (5 bytes), the back-end honours
       Content-Length 6 and waits for the sixth byte. */
    const tecl = await ctx.raw(path, {
      method: 'POST',
      autoLength: false,
      headers: [
        ['Content-Type', 'application/x-www-form-urlencoded'],
        ['Content-Length', '6'],
        ['Transfer-Encoding', 'chunked'],
      ],
      body: '0\r\n\r\nX',
      timeoutMs,
    });
    ctx.log(`TE.CL probe → ${tecl.status || tecl.error} in ${tecl.timeMs}ms timedOut=${Boolean(tecl.timedOut)}`);

    const slow = (probe) => Boolean(probe.timedOut) || (!probe.ok && /timeout/i.test(String(probe.error || ''))) || probe.timeMs > Math.max(1500, baseline.timeMs * 4);
        const clteHit = slow(clte);
        const teclHit = slow(tecl);
        if (!clteHit && !teclHit) {
          ctx.log('both probes finished at baseline speed; no framing differential observed');
          return;
        }

        /* Control: a well-framed request with the SAME body length and an unusual
           but legal header. If that is also slow, the endpoint is slow for this
           shape of request in general (a WAF inspecting the body, a handler that
           rejects unknown headers, a rate limiter) and the delay is not evidence of
           a parser disagreement. Without this, any endpoint that stalls on an
           unexpected header reads as Critical smuggling. */
        const benign = await ctx.raw(path, {
          method: 'POST',
          headers: [
            ['Content-Type', 'application/x-www-form-urlencoded'],
            ['X-Nexus-Control', 'framing-baseline'],
          ],
          body: '1\r\nZ\r\nQ',
          timeoutMs,
        });
        if (typeof ctx.control === 'function') ctx.control('control:well-framed-same-body-not-slow');
        ctx.log(`control (well-framed, same body) → ${benign.status || benign.error} in ${benign.timeMs}ms timedOut=${Boolean(benign.timedOut)}`);
        if (slow(benign)) {
          ctx.log('a well-framed request with the same body is also slow; the delay is not a framing disagreement - not reporting');
          return;
        }

        const which = [clteHit ? 'CL.TE' : null, teclHit ? 'TE.CL' : null].filter(Boolean).join(' / ');
        ctx.finding({
          severity: 'Critical',
          title: `HTTP request smuggling: ${which} desync window`,
          endpoint: baseline.url,
          payload: clteHit ? 'Content-Length: 4 + Transfer-Encoding: chunked' : 'Content-Length: 6 + Transfer-Encoding: chunked',
          confidence: 'likely',
          evidence: {
            baselineMs: baseline.timeMs,
            clteMs: clte.timeMs,
            clteTimedOut: Boolean(clte.timedOut),
            teclMs: tecl.timeMs,
            teclTimedOut: Boolean(tecl.timedOut),
            timeoutMs,
            control: { wellFramedMs: benign.timeMs, wellFramedTimedOut: Boolean(benign.timedOut), meaning: 'the same body with legal framing is fast, so the stall follows the conflicting framing headers' },
            note: 'Timing proves a framing disagreement; a follow-up request that returns the smuggled prefix would raise this to confirmed.',
          },
          remediation: 'Normalise framing at the edge: reject requests with both Content-Length and Transfer-Encoding, use HTTP/2 end-to-end, and make the front-end and back-end use the same parser (or a normalising proxy) before the origin socket.',
        });
  },
};