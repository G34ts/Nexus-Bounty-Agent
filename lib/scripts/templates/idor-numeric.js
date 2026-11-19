'use strict';
const util = require('../util');

module.exports = {
  id: 'idor-numeric',
  name: 'IDOR on numeric object IDs',
  category: 'Access control',
  severity: 'High',
  description: 'Requests your own object and a neighbouring ID with the same token. If the second object is returned with someone else data, the endpoint is missing an ownership check. This is a two-account test in production; the template uses one token and a guessed ID.',
  tags: ['idor', 'access-control', 'api'],
  params: [
    { name: 'path', label: 'Object path', default: '/api/reports/', placeholder: '/api/invoices/' },
    { name: 'id', label: 'Your ID', default: '1' },
    { name: 'otherId', label: 'Other ID', default: '3' },
    { name: 'auth', label: 'Authorization header', default: 'Bearer alice-lab', help: 'Token for the first account' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/api/reports/');
    const id = String(ctx.params.id || '1');
    const otherId = String(ctx.params.otherId || '3');
    const auth = String(ctx.params.auth || '');
    const headers = auth ? { Authorization: auth } : {};
    /* The writeups corpus states the reject condition for this class: "A
     * catch-all router that answers 200 to a fabricated id with the same
     * generic page. Test id 999999999 with the attacker identity first; if it
     * returns the same body, the route proves nothing." Without that control
     * the old version reported any endpoint that answers 200 to two different
     * ids as IDOR, which is most SPA routers. */
    const fabricatedId = String(ctx.params.fabricatedId || '999999999');
    const fabricated = await ctx.http(`${path}${fabricatedId}`, { headers });
    if (!fabricated.ok || fabricated.status === 200) {
      ctx.log(`control: fabricated id ${fabricatedId} → ${fabricated.ok ? fabricated.status : fabricated.error}; this route answers any id, nothing to separate`);
      return;
    }
    ctx.log(`control: fabricated id ${fabricatedId} → ${fabricated.status} (rejected)`);
    if (typeof ctx.control === 'function') ctx.control('control:fabricated-id-rejected');

    const own = await ctx.http(`${path}${id}`, { headers });
    const other = await ctx.http(`${path}${otherId}`, { headers });
    if (!own.ok || !other.ok) { ctx.log('one of the requests failed'); return; }
    ctx.log(`own ${id} → ${own.status}, other ${otherId} → ${other.status}`);
    if (own.status !== 200 || other.status !== 200) return;
    const ownBody = String(own.body || '');
    const otherBody = String(other.body || '');
    if (ownBody === otherBody) {
      ctx.log('responses are identical; no object separation to prove');
      return;
    }
    /* Two more controls the corpus names, both cheap and both decisive:
     *  - the fabricated id was rejected, so a 200 here means the object
     *    exists rather than the router answering everything;
     *  - the foreign body must carry a value that is not in our own object,
     *    which is what "a marker that exists only in account A" means in
     *    practice. If the foreign body is just our own data with a different
     *    id, there is no cross-account read. */
    const novel = util.novelValues(ownBody, otherBody);
    if (!novel.length) {
      ctx.log('the foreign body adds no value our own object lacks - same record, different id');
      return;
    }
    const reach = require('../../waf-detect').classify(other);
    if (!reach.reached) { ctx.log(`${reach.detail}`); return; }

    ctx.finding({
      severity: 'High',
      title: `IDOR: object ${otherId} readable with the ${id} token`,
      endpoint: other.url,
      confidence: 'confirmed',
      evidence: {
        ownStatus: own.status,
        otherStatus: other.status,
        fabricatedStatus: fabricated.status,
        novelValues: novel.slice(0, 5),
        ownSample: ownBody.slice(0, 250),
        otherSample: otherBody.slice(0, 250),
        note: 'fabricated id was rejected, and the foreign body carries values our own object does not',
      },
    });
  },
};
