'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX -> Nexus feedback parser & learning loop
 * ---------------------------------------------------------------------------
 * Parses structured outputs from a completed (or running) ARTEX task back into
 * Nexus's deterministic memory so future Nexus scans AND future ARTEX handoffs
 * start smarter and waste far fewer tokens:
 *
 *   1. Discovered in-scope endpoints -> `assets` table (strictly scope-checked
 *      through Nexus's scope guard; out-of-scope URLs are never ingested as
 *      scan assets, only noted as `api.external_origins` metadata).
 *   2. Confirmed tech stack, architecture & WAF traits -> `target_traits`
 *      table with TTL + provenance (`confidence: 'artex-observed'`).
 *   3. ARTEX coverage verdicts (`not_applicable`, `no_issue_found`) ->
 *      advisory `artex.not_applicable` / `artex.covered` traits (14d TTL)
 *      that `lib/traits.js` uses for probe ordering only.
 *
 * Hard boundaries:
 *   - Never writes to `findings` or `finding_reviews` (Nexus owns reportability).
 *   - Never weakens or bypasses Nexus's scope guard.
 *   - Never persists credentials or secrets (everything passes through redactor).
 */

const redactor = require('./redact');
const traits = require('./traits');

const TECH_PATTERNS = [
  ['Nuxt 2 SSR', /\bnuxt(?:\.js)?\s*2\b|\/_nuxt\//i],
  ['Nuxt 3', /\bnuxt(?:\.js)?\s*3\b|\bnitro\b/i],
  ['Next.js', /\bnext\.js\b|__NEXT_DATA__|\/_next\//i],
  ['Vue', /\bvue(?:\.js)?\b/i],
  ['React', /\breact(?:\.js)?\b/i],
  ['Angular', /\bangular\b|ng-version/i],
  ['GraphQL', /\bgraphql\b/i],
  ['FeathersJS', /\bfeathers(?:js)?\b/i],
  ['Cloudflare', /\bcloudflare\b/i],
  ['AWS ALB', /\baws\s*alb\b|\bawselb\b/i],
  ['Akamai', /\bakamai\b/i],
  ['Imperva', /\bimperva\b|\bincapsula\b/i],
  ['F5 BIG-IP', /\bf5\s+big-?ip\b|\bbig-?ip\b/i],
];

function parseAssetLabel(rawLabel) {
  const s = String(rawLabel || '').trim();
  if (!s) return null;
  const m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?:\/\/\S+)$/i.exec(s);
  if (m) return { method: m[1].toUpperCase(), url: m[2] };
  if (/^https?:\/\/\S+$/i.test(s)) return { method: 'GET', url: s };
  return null;
}

function collectFactsText(nodesData) {
  const texts = [];
  const rawNodes = Array.isArray(nodesData)
    ? nodesData
    : (nodesData && (nodesData.nodes || nodesData.items || nodesData.facts)) || [];
  for (const n of rawNodes) {
    if (!n || typeof n !== 'object') continue;
    const kind = String(n.kind || '').toLowerCase();
    if (kind && kind !== 'fact') continue;
    let payload = n.payload;
    if (typeof payload === 'string') {
      try { payload = JSON.parse(payload); } catch (_) { payload = { summary: payload }; }
    }
    const summary = (payload && (payload.summary || payload.detail || payload.text)) || n.summary || '';
    if (summary) texts.push(redactor.scrub(String(summary)).slice(0, 2000));
  }
  return texts;
}

function extractFeedback({
  taskId = '',
  targetHost = '',
  nodesData = null,
  coverageData = null,
  allowUrl = null,
} = {}) {
  const host = traits.hostOf(targetHost);
  const gate = typeof allowUrl === 'function' ? allowUrl : () => false;
  const scanRef = taskId ? `artex-task:${String(taskId)}` : null;

  const seenUrls = new Set();
  const inScopeAssets = [];
  const externalOrigins = new Set();
  let outOfScopeSkipped = 0;

  /* 1. Extract discovered endpoints from ARTEX exploration asset map */
  const assetGroups = (nodesData && nodesData.assets && typeof nodesData.assets === 'object')
    ? Object.values(nodesData.assets)
    : [];
  for (const grp of assetGroups) {
    if (!Array.isArray(grp)) continue;
    for (const item of grp) {
      if (!item || typeof item !== 'object') continue;
      const type = String(item.type || '').toLowerCase();
      if (type !== 'endpoint' && type !== 'url' && type !== 'service') continue;
      const parsed = parseAssetLabel(item.label || item.value || item.url);
      if (!parsed) continue;
      let u;
      try { u = new URL(parsed.url); } catch (_) { continue; }
      const cleanUrl = `${u.origin}${u.pathname}${u.search}`;
      if (seenUrls.has(cleanUrl)) continue;
      seenUrls.add(cleanUrl);
      if (gate(cleanUrl)) {
        inScopeAssets.push({ method: parsed.method, url: cleanUrl, type });
      } else {
        outOfScopeSkipped += 1;
        const h = u.hostname.toLowerCase();
        if (h && host && h !== host && !h.endsWith(`.${host}`)) {
          externalOrigins.add(u.origin);
        }
      }
    }
  }

  /* 2. Extract stack, architecture, WAF, and external API origins from confirmed facts */
  const factTexts = collectFactsText(nodesData);
  const coverageEntries = (coverageData && Array.isArray(coverageData.entries)) ? coverageData.entries : [];
  const allText = [
    ...factTexts,
    ...coverageEntries.map((e) => `${e.surface || ''} ${e.reason || ''}`),
  ].join('\n');

  const techFound = new Set();
  for (const [label, re] of TECH_PATTERNS) {
    if (re.test(allText)) techFound.add(label);
  }

  /* Detect external API hostnames explicitly mentioned in facts (e.g. ex_api_url host on ...) */
  for (const m of allText.matchAll(/\b(?:external(?:\s+api)?|ex_api_url|api\s+host|backend\s+host)[^\r\n]{0,60}?\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b/gi)) {
    const cand = m[1].toLowerCase();
    if (cand && cand !== host && !cand.endsWith(`.${host}`) && !/^(?:example|localhost|cloudflare)\./i.test(cand) && /\.[a-z]{2,}$/.test(cand)) {
      if (!/\.(?:js|css|map|json|xml|txt|html|png|jpg|svg)$/i.test(cand)) {
        externalOrigins.add(`https://${cand}`);
      }
    }
  }

  let architecture = null;
  if (/frontend-only|no\s+(?:nuxt\s+)?server\s+api\s+route|static\s+nuxt|serves\s+no\s+.*api\s+route/i.test(allText)) {
    architecture = 'frontend-only-ssr (external API backend)';
  }

  /* 3. Extract coverage verdicts (not_applicable vs no_issue_found) */
  const notApplicable = new Set();
  const covered = new Set();
  for (const entry of coverageEntries) {
    if (!entry || typeof entry !== 'object') continue;
    const risk = String(entry.risk_area || '').trim().toLowerCase().slice(0, 64);
    const outcome = String(entry.outcome || '').trim().toLowerCase();
    if (!risk) continue;
    if (outcome === 'not_applicable' || outcome === 'not-applicable') {
      notApplicable.add(risk);
    } else if (outcome === 'no_issue_found' || outcome === 'clean' || outcome === 'tested') {
      covered.add(risk);
    }
  }

  /* 4. Assemble trait rows compatible with lib/traits.js */
  const traitRows = [];
  const pushTrait = (trait, value) => {
    if (!host || !value) return;
    traitRows.push({
      host,
      trait,
      value: String(value).slice(0, 800),
      confidence: 'artex-observed',
      scanId: scanRef,
      ttlDays: traits.TTL_DAYS[trait] ?? 14,
    });
  };

  if (techFound.size) pushTrait(traits.TRAITS.TECH_STACK, [...techFound].sort().join(', '));
  if (architecture) pushTrait(traits.TRAITS.APP_ARCHITECTURE, architecture);
  if (externalOrigins.size) pushTrait(traits.TRAITS.API_EXTERNAL_ORIGINS, [...externalOrigins].slice(0, 12).join(', '));
  if (notApplicable.size) pushTrait(traits.TRAITS.ARTEX_NOT_APPLICABLE, [...notApplicable].sort().join(', '));
  if (covered.size) pushTrait(traits.TRAITS.ARTEX_COVERED, [...covered].sort().join(', '));

  const wafMatches = [...techFound].filter((t) => /^(Cloudflare|Akamai|Imperva|F5 BIG-IP)$/i.test(t));
  if (wafMatches.length) pushTrait(traits.TRAITS.WAF_VENDOR, wafMatches.join(', '));

  return {
    taskId: String(taskId || ''),
    host,
    factsParsed: factTexts.length,
    coverageParsed: coverageEntries.length,
    inScopeAssets: inScopeAssets.slice(0, 150),
    outOfScopeSkipped,
    techStack: [...techFound].sort(),
    architecture,
    externalOrigins: [...externalOrigins].slice(0, 12),
    notApplicable: [...notApplicable].sort(),
    covered: [...covered].sort(),
    traits: traitRows,
  };
}

function persistFeedback(store, feedback, { targetId = null } = {}) {
  let assetsAdded = 0;
  let assetErrors = 0;
  if (store && typeof store.addAsset === 'function' && targetId) {
    for (const a of feedback.inScopeAssets || []) {
      try {
        store.addAsset({
          targetId,
          kind: 'endpoint',
          value: a.url,
          scanId: feedback.taskId ? `artex-task:${feedback.taskId}` : null,
          meta: { source: 'artex', taskId: feedback.taskId || null, method: a.method || 'GET' },
        });
        assetsAdded += 1;
      } catch (_) {
        assetErrors += 1;
      }
    }
  }

  const traitResult = (store && typeof store.addTrait === 'function')
    ? traits.persist(store, feedback.traits || [], { targetId })
    : { written: 0, errors: [] };

  try {
    if (store && typeof store.audit === 'function') {
      store.audit('artex.learn', {
        taskId: feedback.taskId,
        host: feedback.host,
        assetsAdded,
        outOfScopeSkipped: feedback.outOfScopeSkipped,
        traitsWritten: traitResult.written,
        notApplicable: feedback.notApplicable,
        covered: feedback.covered,
      });
    }
  } catch (_) {}

  return {
    assetsAdded,
    assetErrors,
    traitsWritten: traitResult.written,
    traitErrors: traitResult.errors,
  };
}

module.exports = {
  extractFeedback,
  persistFeedback,
  parseAssetLabel,
};
