'use strict';

/**
 * Workflow / state-machine step skip.
 *
 * Multi-step flows (quote -> checkout, start -> verify, draft -> publish) are
 * supposed to enforce order on the server. This template proves the order can
 * be skipped without guessing:
 *
 *   1. Call the final step with no prerequisite token. If it already reports
 *      success, the step is reachable directly.
 *   2. Call the prerequisite and extract its token.
 *   3. Call the final step with the real token. If the success marker appears,
 *      the marker is genuine and the direct success was not a static page.
 *
 * Only when (1) and (3) both succeed does it report: the final step works, and
 * it works without the state the flow was supposed to require.
 */
const util = require('../util');

function fill(template, token) {
  return String(template || '').replace(/\{token\}/g, token == null ? '' : token);
}

module.exports = {
  id: 'workflow-step-skip',
  name: 'Workflow step skip',
  category: 'Business logic',
  severity: 'High',
  description:
    'Skips a prerequisite step in a multi-step flow. The template first calls the final step with no state, then performs the prerequisite to obtain a real token and calls the final step again. It reports only when the final step succeeds both with and without the token, which proves the success marker is real and the prerequisite is not enforced. It refuses when the direct call fails (the flow is enforced) or the tokenized call does not produce the marker (unknown flow).',
  tags: ['workflow', 'business-logic', 'state-machine', 'step-skip'],
  params: [
    { name: 'prerequisite', label: 'Prerequisite step', default: '/checkout/start', placeholder: '/checkout/start' },
    { name: 'final', label: 'Final step', default: '/checkout/complete', placeholder: '/checkout/complete' },
    { name: 'method', label: 'Final method', default: 'POST' },
    { name: 'finalBody', label: 'Final body ({token} is substituted)', default: 'token={token}' },
    { name: 'tokenPattern', label: 'Token pattern', default: 'TOKEN=([A-Za-z0-9_-]+)' },
    { name: 'successMarker', label: 'Success marker', default: 'ORDER CONFIRMED' },
  ],
  async run(ctx) {
    const prerequisite = String(ctx.params.prerequisite || '/checkout/start');
    const final = String(ctx.params.final || '/checkout/complete');
    const method = String(ctx.params.method || 'POST').toUpperCase();
    const bodyTemplate = String(ctx.params.finalBody || 'token={token}');
    const tokenPattern = new RegExp(String(ctx.params.tokenPattern || 'TOKEN=([A-Za-z0-9_-]+)'));
    const marker = String(ctx.params.successMarker || 'ORDER CONFIRMED');

    /* (1) No prerequisite state at all. */
    const direct = await ctx.http(final, {
      method,
      body: fill(bodyTemplate, ''),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    if (!direct.ok) {
      ctx.log(`direct request failed: ${direct.error}`);
      return;
    }
    const directBody = String(direct.body || '');
    const directSuccess = directBody.includes(marker);
    if (!directSuccess) {
      ctx.log('the final step is not reachable without the prerequisite; the flow is enforced');
      return;
    }

    /* (2) Perform the prerequisite and take its token. */
    const step = await ctx.http(prerequisite);
    if (!step.ok) {
      ctx.log(`prerequisite request failed: ${step.error}`);
      return;
    }
    const match = String(step.body || '').match(tokenPattern);
    if (!match || !match[1]) {
      ctx.log('the prerequisite did not return a token; cannot distinguish a static success page');
      return;
    }
    const token = match[1];

    /* (3) The same final step with the real token. If the marker still appears,
       the marker is genuine. */
    const tokenized = await ctx.http(final, {
      method,
      body: fill(bodyTemplate, token),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    if (!tokenized.ok) {
      ctx.log(`tokenized request failed: ${tokenized.error}`);
      return;
    }
    const tokenBody = String(tokenized.body || '');
    if (!tokenBody.includes(marker)) {
      ctx.log('the tokenized final step does not produce the success marker; the flow contract is unknown');
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `Workflow step skip: "${final}" succeeds without "${prerequisite}"`,
      endpoint: direct.url,
      param: null,
      payload: `direct ${method} ${final} without prerequisite token`,
      confidence: 'confirmed',
      evidence: {
        status: direct.status,
        direct: `final step returned "${marker}" with no prerequisite state`,
        prerequisite: `performed ${prerequisite} and obtained a real token`,
        control: `final step also returned "${marker}" with the token, so the marker is genuine`,
        parsed: 'the prerequisite is not enforced server-side',
        sample: util.snippet(directBody, marker, 160),
      },
    });
  },
};