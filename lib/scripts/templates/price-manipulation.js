'use strict';

/**
 * Business-logic price / quantity manipulation.
 *
 * The cart trusts a client-supplied quantity. A negative quantity is the
 * cleanest proof: it is a value the UI cannot produce, it is accepted, and the
 * server total goes below zero. No payment is needed to demonstrate the flaw.
 */
module.exports = {
  id: 'price-manipulation',
  name: 'Cart quantity / price manipulation',
  category: 'Logic',
  severity: 'High',
  description: 'Adds one unit at the normal price, then repeats the request with a negative quantity and reads the cart back. A negative or below-baseline total means the server trusts client-side quantity/price arithmetic.',
  tags: ['logic', 'business-logic', 'ecommerce', 'price'],
  params: [
    { name: 'path', label: 'Cart endpoint', default: '/api/cart', placeholder: '/api/v1/cart' },
    { name: 'sku', label: 'SKU', default: 'lab-1' },
    { name: 'baselineQty', label: 'Baseline quantity', default: '1' },
    { name: 'attackQty', label: 'Attack quantity', default: '-5' },
    { name: 'totalField', label: 'Total field', default: 'total' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/api/cart');
    const sku = String(ctx.params.sku || 'lab-1');
    const baselineQty = Number(ctx.params.baselineQty || 1);
    const attackQty = Number(ctx.params.attackQty || -5);
    const totalField = String(ctx.params.totalField || 'total');

    const seed = await ctx.http(path, { method: 'POST', body: { sku, qty: baselineQty } });
    if (!seed.ok) { ctx.log(`baseline add failed: ${seed.error}`); return; }
    const before = await ctx.http(path);
    if (!before.ok) { ctx.log(`baseline read failed: ${before.error}`); return; }
    const beforeTotal = totalFrom(before.body, totalField);
    ctx.log(`baseline qty=${baselineQty} ${totalField}=${beforeTotal}`);
    if (beforeTotal === null) { ctx.log('baseline response has no numeric total'); return; }

    const attack = await ctx.http(path, { method: 'POST', body: { sku, qty: attackQty } });
    if (!attack.ok) { ctx.log(`attack add failed: ${attack.error}`); return; }
    const after = await ctx.http(path);
    if (!after.ok) { ctx.log(`after read failed: ${after.error}`); return; }
    const afterTotal = totalFrom(after.body, totalField);
    ctx.log(`attack qty=${attackQty} ${totalField}=${afterTotal}`);
    if (afterTotal === null) return;

    const accepted = attack.status >= 200 && attack.status < 300;
    if (!accepted || afterTotal >= beforeTotal || afterTotal > 0) return;

    ctx.finding({
      severity: 'High',
      title: `Negative quantity accepted: cart ${totalField}=${afterTotal}`,
      endpoint: after.url,
      param: 'qty',
      payload: JSON.stringify({ sku, qty: attackQty }),
      confidence: 'confirmed',
      evidence: {
        sku,
        baselineQty,
        baselineTotal: beforeTotal,
        attackQty,
        attackTotal: afterTotal,
        attackStatus: attack.status,
        sample: String(after.body || '').slice(0, 400),
      },
      remediation: 'Recompute price and total server-side from the SKU and a positive integer quantity; reject values <= 0 and cap quantity; never accept a client-supplied price or total.',
    });
  },
};

function totalFrom(body, field) {
  try {
    const json = JSON.parse(String(body || ''));
    const cart = json.cart || json.data || json;
    const value = Number(cart[field]);
    return Number.isFinite(value) ? value : null;
  } catch (_) {
    return null;
  }
}