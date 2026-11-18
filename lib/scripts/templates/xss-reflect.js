'use strict';
const util = require('../util');

module.exports = {
  id: 'xss-reflect',
  name: 'Reflected XSS',
  category: 'Injection',
  severity: 'High',
  description: 'Injects a script payload into one parameter and checks whether it comes back unencoded. The finding records the surrounding context so you can confirm execution in a browser before reporting; a raw reflection in HTML, an attribute or a script block is the same primitive.',
  tags: ['xss', 'reflection', 'browser'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/xss', placeholder: '/search' },
    { name: 'param', label: 'Parameter', default: 'q', placeholder: 'q' },
    { name: 'payload', label: 'Payload', default: '<script>alert(1)</script>' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/xss');
    const param = String(ctx.params.param || 'q');
    const payload = String(ctx.params.payload || '<script>alert(1)</script>');
    const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`;
    const res = await ctx.http(url);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const body = String(res.body || '');
    const at = body.indexOf(payload);
    ctx.log(`status ${res.status}, raw reflection=${at >= 0}`);
    if (at < 0) {
      const encoded = body.includes(util.escapeHtml ? util.escapeHtml(payload) : '&lt;script&gt;');
      ctx.log(encoded ? 'payload is present but HTML-encoded' : 'payload not reflected');
      return;
    }
    const before = body.slice(0, at);
    const lastScriptOpen = before.toLowerCase().lastIndexOf('<script');
    const lastScriptClose = before.toLowerCase().lastIndexOf('</script>');
    const inScript = lastScriptOpen > lastScriptClose;
    const lastTagOpen = before.lastIndexOf('<');
    const lastTagClose = before.lastIndexOf('>');
    const inAttribute = lastTagOpen > lastTagClose;
    const context = inScript ? 'script' : inAttribute ? 'attribute' : 'html';

    /* The writeups corpus states the reject condition for this class: "The value
     * is HTML-encoded in the body but you only searched for the raw string.
     * Check the parsed DOM, not the wire bytes." A raw substring hit is not
     * execution - a page can echo the bytes inside a <textarea>, a comment, an
     * escaped attribute or a JSON blob and never run them.
     *
     * This parse answers the one question that matters: is the payload, as the
     * browser would build it, a live element or a live attribute value? */
    const inert = util.inertContext(body, at, payload);
    if (inert) {
      ctx.log(`raw reflection found but inert: ${inert}`);
      return;
    }

    /* Second control, also from the corpus: a payload that cannot execute must
     * not produce the same verdict. If a defanged marker is equally "live", the
     * detector is matching structure rather than execution. */
    const defanged = payload.replace(/[<>"'()=]/g, (ch) => `&#${ch.charCodeAt(0)};`);
    const defUrl = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(defanged)}`;
    const defRes = await ctx.http(defUrl);
    if (typeof ctx.control === 'function') ctx.control('control:xss-defanged-payload');
    if (defRes.ok && String(defRes.body || '').includes(defanged)
        && util.liveReflection(String(defRes.body || ''), defanged)) {
      ctx.log('control: the fully-encoded payload is also reported live; the detector is matching structure, not execution');
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `Reflected XSS in "${param}" (${context} context)`,
      endpoint: res.url,
      param,
      payload,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        context,
        parsed: 'payload sits in an executable position in the parsed markup',
        defangedControl: 'a fully-entity-encoded copy was not reported live',
        sample: util.snippet(body, payload, 160),
      },
    });
  },
};
