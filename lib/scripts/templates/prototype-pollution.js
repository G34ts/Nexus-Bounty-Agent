'use strict';

module.exports = {
  id: 'prototype-pollution',
  name: 'Server-side prototype pollution',
  category: 'Injection',
  severity: 'High',
  description: 'Posts a JSON merge body with __proto__ / constructor.prototype keys and checks whether the merge walked the prototype accessors. Server-side pollution can flip authorization flags or reach gadget chains in the framework.',
  tags: ['prototype-pollution', 'json', 'node'],
  params: [
    { name: 'path', label: 'Merge endpoint', default: '/json/merge', placeholder: '/api/settings' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/json/merge');
    const probe = { __proto__: { polluted: true, isAdmin: true }, constructor: { prototype: { polluted: true } } };
    const res = await ctx.http(path, { method: 'POST', body: probe });
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const body = String(res.body || '');

    /* The signal the server itself reports. Not the bare word "polluted": a
       benign response says `"polluted":false`, so a substring match on the word
       fires on a clean endpoint. Only `true` is an observation. */
    const reportsPollution = (text) => /"polluted"\s*:\s*true/i.test(text);
    /* The other shape: the probe's own keys come back. On its own that is a
       reflection, not a merge - it only counts once the benign body is clean. */
    const echoesProbe = (text) => /__proto__|["'\s:,{]constructor["'\s:,{]|["'\s:,{]prototype/i.test(text) && !reportsPollution(text);

    const benign = await ctx.http(path, { method: 'POST', body: { nexusBenign: 'ok' } });
    const benignBody = String(benign.body || '');
    const baseline = await ctx.http(path);
    const baselineBody = String(baseline.body || '');

    const benignMarker = reportsPollution(benignBody) || echoesProbe(benignBody);
    const baselineMarker = reportsPollution(baselineBody) || echoesProbe(baselineBody);
    const echoed = benignBody === body
      || (benignBody.length > 0 && body.includes(benignBody.slice(0, Math.min(200, benignBody.length))));
    const marker = reportsPollution(body) || echoesProbe(body);
    ctx.log(`status ${res.status}, marker=${marker}, benign-marker=${benignMarker}, baseline-marker=${baselineMarker}, echoed=${echoed}`);
    /* Recorded so a reviewer sees the claim was falsifiable, whichever way it went. */
    ctx.control('control:benign-key-carries-no-marker');
    if (benignMarker || baselineMarker) {
      ctx.log('the marker appears without our payload (echo or page furniture); not a pollution observation');
      return;
    }
    if (!marker) return;
    if (echoed) {
      ctx.log('the response mirrors our own body; a reflected marker is not a merge');
      return;
    }
    ctx.finding({
      severity: 'High',
      title: 'Prototype pollution in JSON merge',
      endpoint: res.url,
      payload: '__proto__.polluted=true',
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        benignStatus: benign.status,
        baselineStatus: baseline.status,
        benignEchoed: echoed,
        sample: body.slice(0, 500),
        control: { benignKey: 'nexusBenign', meaning: 'the same endpoint with a harmless key carried none of the markers' },
      },
      note: 'The server reported the merge as polluted for our body and not for a benign one. Confirm the polluted property is readable on a later request before rating it above the parser.',
      remediation: 'Reject __proto__, constructor and prototype as keys at the parser boundary; merge into a null-prototype object or a Map and validate against a key allowlist.',
    });
  },
};
