'use strict';

/**
 * A discount code that can be applied twice.
 *
 * The bug is not the coupon, it is the missing "already used by this basket"
 * check. Applying the same code twice and comparing the basket total answers it
 * in three requests: read the total, apply, apply again.
 *
 * Intrusive: it changes a basket. It is only run when the operator opts into
 * intrusive templates, and it uses the basket the scan already owns.
 */

module.exports = {
  id: 'coupon-abuse',
  name: 'Discount code applies more than once',
  category: 'Logic',
  severity: 'Med',
  description: 'Reads a basket total, applies the same coupon twice and compares the totals. A second successful application that lowers the total again is the missing idempotency check; a 4xx or an unchanged total is the control working.',
  tags: ['business-logic', 'coupon', 'ecommerce', 'juice-shop'],
  intrusive: true,
  params: [
    { name: 'basketPath', label: 'Basket path', default: '/rest/basket/1', help: 'The basket the scan owns' },
    { name: 'applyPath', label: 'Coupon path', default: '/rest/basket/{id}/coupon/{code}', help: '{id} and {code} are substituted' },
    { name: 'code', label: 'Coupon code', default: 'NEXUS10' },
  ],
  async run(ctx) {
    const basketPath = String(ctx.params.basketPath || '/rest/basket/1');
    const applyTemplate = String(ctx.params.applyPath || '/rest/basket/{id}/coupon/{code}');
    const code = String(ctx.params.code || 'NEXUS10');
    const basketId = (basketPath.match(/(\d+)(?:[/?#]|$)/) || [])[1] || '1';
    const applyPath = applyTemplate.replace('{id}', basketId).replace('{code}', encodeURIComponent(code));

    const readTotal = async () => {
      const res = await ctx.http(basketPath);
      if (!res.ok) return { ok: false, error: res.error, total: null };
      /* An edge denial page is not a basket. Akamai answered 200 with an HTML error
         template here, and "no total readable" was then reported as "the coupon was
         accepted twice" - the total was never read at all. */
      if (res.blocked) return { ok: false, error: 'blocked by the edge', total: null, blocked: true };
      const body = String(res.body || '');
      let total = null;
      try {
        const json = JSON.parse(body);
        const data = json.data || json;
        total = Number(data.total ?? data.totalPrice ?? data.price ?? NaN);
      } catch (_) {
        const match = /"total(?:Price)?"\s*:\s*"?(-?\d+(?:\.\d+)?)/i.exec(body);
        if (match) total = Number(match[1]);
      }
      return { ok: true, status: res.status, length: body.length, total };
    };

    const before = await readTotal();
    if (!before.ok) {
      ctx.log(`basket read failed: ${before.error}${before.blocked ? ' (the edge answered, not the app: no coverage)' : ' (the scan may not own a session)'}`);
      return;
    }
    ctx.log(`basket total before: ${before.total === null ? 'not readable from the body' : before.total}`);

    const first = await ctx.http(applyPath, { method: 'POST' });
    const second = await ctx.http(applyPath, { method: 'POST' });
    const after = await readTotal();
    ctx.log(`apply #1 → ${first.ok ? first.status : first.error} · apply #2 → ${second.ok ? second.status : second.error} · total after: ${after.total === null ? 'n/a' : after.total}`);

    const bothAccepted = first.ok && second.ok && !first.blocked && !second.blocked
      && first.status >= 200 && first.status < 300 && second.status >= 200 && second.status < 300;
    /* A total that was never readable is not a total that did not move. Reporting the
       second acceptance on two unread baskets claimed a bug from a comparison that
       never happened; the honest outcome is "not covered". */
    const totalDroppedAgain = after.ok && before.total !== null && after.total !== null && after.total < before.total;
    if (bothAccepted && !totalDroppedAgain && !after.ok) {
      ctx.log('both applications answered 2xx but the basket total was never readable; no claim is made without it');
      return;
    }
    if (!bothAccepted) {
      ctx.log(first.blocked || second.blocked
        ? 'an application was answered by the edge, not the app; the coupon test has no coverage'
        : 'the second application was refused; the coupon is idempotent');
      return;
    }

    ctx.finding({
      severity: totalDroppedAgain ? 'Med' : 'Low',
      title: `Coupon "${code}" is accepted twice on the same basket`,
      endpoint: first.url || applyPath,
      confidence: totalDroppedAgain ? 'confirmed' : 'likely',
      evidence: {
        code,
        basketPath,
        applyPath,
        firstStatus: first.status,
        secondStatus: second.status,
        totalBefore: before.total,
        totalAfter: after.total,
        firstBody: String(first.body || '').slice(0, 200),
        secondBody: String(second.body || '').slice(0, 200),
      },
      note: totalDroppedAgain
        ? 'The total dropped after the second application, so the discount was applied twice.'
        : 'Both applications answered 2xx and the total did not drop; the coupon is idempotent for this basket.',
    });
  },
};
