'use strict';

/**
 * NEXUS-BOUNTY :: cross-account object access (true BOLA / IDOR)
 * ---------------------------------------------------------------------------
 * `idor-numeric` can only guess: it asks for object 3 with the token that owns
 * object 1 and hopes the bodies differ. That is a heuristic — it cannot tell
 * "the app returned a different object" from "the app returned an error page",
 * and it never proves the missing ownership check a triager wants.
 *
 * This template uses two real identities (`--roles-file`, or `options.roles`
 * through the API). It reads the victim's object as the victim, then reads the
 * *same* object as the attacker. The proof is not that the two responses
 * differ — it is that the attacker's response carries the victim's distinctive
 * values, i.e. tokens that appear in the victim's object and nowhere in the
 * attacker's own object.
 *
 * Three controls keep it from inventing findings:
 *   1. the attacker must also read their own object, so "distinctive" is
 *      measured against something real, not against an empty page;
 *   2. a non-existent id is requested with the attacker's identity — a
 *      catch-all that answers 200 to everything is a routing artefact, not
 *      broken access control;
 *   3. a 401/403/404 to the attacker is reported as enforced ownership and
 *      produces no finding.
 */

/** Words too common in any JSON/HTML response to prove anything. */
const BOILER = new Set([
  'json', 'html', 'html5', 'http', 'https', 'content', 'contenttype', 'application',
  'charset', 'utf', 'true', 'false', 'null', 'none', 'div', 'span', 'class', 'href',
  'type', 'name', 'value', 'data', 'error', 'errors', 'message', 'messages', 'status',
  'title', 'body', 'head', 'script', 'style', 'width', 'height', 'block', 'inline',
  'text', 'page', 'meta', 'link', 'rel', 'stylesheet', 'javascript', 'unknown',
  'string', 'number', 'object', 'array', 'items', 'results', 'response', 'request',
]);

function tokens(text) {
  const set = new Set();
  for (const word of String(text || '').toLowerCase().match(/[a-z0-9_@.+-]{4,}/g) || []) {
    if (!BOILER.has(word)) set.add(word);
  }
  return set;
}

/** Share of `needle` that appears in `haystack`. */
function containment(needle, haystack) {
  if (!needle.size) return 0;
  let hit = 0;
  for (const token of needle) if (haystack.has(token)) hit += 1;
  return hit / needle.size;
}

function objectUrl(basePath, id) {
  const base = String(basePath || '/api/reports/');
  return base.endsWith('/') ? `${base}${id}` : `${base}/${id}`;
}

module.exports = {
  id: 'idor-cross-account',
  name: 'Cross-account object read (true BOLA)',
  category: 'Access control',
  severity: 'High',
  description:
    'Reads one object as its owner and then as a second, unrelated account. A finding means the attacker identity received the victim\'s distinct values — not merely a 200. Needs a roles file with at least two identities (' +
    'node scripts/run-script.js idor-cross-account --target https://target.example --roles-file roles.json).',
  tags: ['idor', 'bola', 'access-control', 'api', 'authorization'],
  requires: ['roles:2'],
  params: [
    { name: 'path', label: 'Object path prefix', default: '/api/reports/', placeholder: '/api/invoices/' },
    { name: 'victimId', label: 'Victim object id', default: '1' },
    { name: 'attackerId', label: "Attacker's own object id", default: '2', help: 'Used as the baseline that decides which values are distinctive' },
    { name: 'victimRole', label: 'Victim role', default: '', placeholder: '(first role in the file)', help: 'Role name that owns victimId' },
    { name: 'attackerRole', label: 'Attacker role', default: '', placeholder: '(second role in the file)' },
  ],

  async run(ctx) {
    const names = (ctx.roles || []).filter((name) => name && name !== 'default');
    const victimRole = String(ctx.params.victimRole || '').trim() || names[0];
    const attackerRole = String(ctx.params.attackerRole || '').trim() || names[1];

    if (!victimRole || !attackerRole) {
      ctx.log('needs two identities: pass a roles file with victim and attacker (--roles-file)');
      return;
    }
    if (victimRole === attackerRole) {
      ctx.log(`victimRole and attackerRole both resolve to "${victimRole}"; refusing to compare an identity with itself`);
      return;
    }

    const path = String(ctx.params.path || '/api/reports/');
    const victimId = String(ctx.params.victimId || '1');
    const attackerId = String(ctx.params.attackerId || '2');

    const victimRes = await ctx.http(objectUrl(path, victimId), { as: victimRole });
    if (!victimRes.ok || victimRes.status !== 200) {
      ctx.log(`victim ${victimRole} could not read object ${victimId} (${victimRes.status || victimRes.error}) - nothing to compare`);
      return;
    }

    const crossRes = await ctx.http(objectUrl(path, victimId), { as: attackerRole });
    ctx.log(`${victimRole} → ${victimRes.status} on ${victimId}, ${attackerRole} → ${crossRes.status || crossRes.error} on the same object`);

    if (!crossRes.ok || crossRes.status === 0) {
      ctx.log(`attacker request failed: ${crossRes.error}`);
      return;
    }
    if ([401, 403, 404].includes(crossRes.status)) {
      ctx.log(`ownership enforced: ${attackerRole} got ${crossRes.status} on ${victimRole}'s object`);
      return;
    }
    if (crossRes.status !== 200) {
      ctx.log(`attacker got ${crossRes.status}; that is not a read`);
      return;
    }

    /* Control 1 — the attacker's own object. */
    let ownRes = null;
    if (attackerId && attackerId !== victimId) {
      ownRes = await ctx.http(objectUrl(path, attackerId), { as: attackerRole });
    }

    /* Control 2 — an id that cannot exist. A 200 with an identical body means
       the route answers everything with the same page. */
    const ghostId = /^\d+$/.test(victimId) ? String(Number(victimId) + 987654) : `${victimId}-nx-${ctx.marker('g')}`;
    const ghostRes = await ctx.http(objectUrl(path, ghostId), { as: attackerRole });
    const crossTokens = tokens(crossRes.body);
    if (ghostRes.ok && ghostRes.status === 200) {
      const ghostTokens = tokens(ghostRes.body);
      if (containment(crossTokens, ghostTokens) > 0.9 && containment(ghostTokens, crossTokens) > 0.9) {
        ctx.log(`control: a non-existent id (${ghostId}) returns the same body; this route is a catch-all, not a BOLA`);
        return;
      }
    }

    /* Distinctive values = what the victim's object has and the attacker's own
       object does not. Those are the only tokens that prove whose data came back. */
    const victimTokens = tokens(victimRes.body);
    const ownTokens = ownRes && ownRes.ok && ownRes.status === 200 ? tokens(ownRes.body) : new Set();
    const distinctive = new Set([...victimTokens].filter((token) => !ownTokens.has(token)));
    const leaked = [...distinctive].filter((token) => crossTokens.has(token));

    let confidence = null;
    let ratio = 0;
    if (distinctive.size >= 3) {
      ratio = leaked.length / distinctive.size;
      if (ratio >= 0.6) confidence = ratio >= 0.85 ? 'confirmed' : 'likely';
    } else {
      /* Tiny objects: fall back to containment of the whole victim body. */
      ratio = containment(victimTokens, crossTokens);
      if (ratio >= 0.9) confidence = 'likely';
    }

    if (!confidence) {
      ctx.log(
        `no leak: ${leaked.length}/${distinctive.size || victimTokens.size} distinctive value(s) appeared ` +
        `in ${attackerRole}'s response (ratio ${ratio.toFixed(2)})`,
      );
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `BOLA: ${attackerRole} reads ${victimRole}'s object ${victimId}`,
      endpoint: crossRes.url,
      confidence,
      evidence: {
        victimRole,
        attackerRole,
        objectId: victimId,
        statuses: { victim: victimRes.status, attacker: crossRes.status, attackerOwnObject: ownRes ? ownRes.status : null, ghostId: ghostRes.status || 0 },
        distinctiveValues: distinctive.size,
        leakedValues: leaked.length,
        ratio: Math.round(ratio * 100) / 100,
        leakedSample: leaked.slice(0, 8),
        attackerSample: String(crossRes.body || '').slice(0, 240),
      },
      note:
        'Two authenticated identities, one object. Reproduce with both sessions in a proxy (Burp Repeater): ' +
        'the victim request returns the object, the attacker request returns the same object with a different session.',
    });
  },
};