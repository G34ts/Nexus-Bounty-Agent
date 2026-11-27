'use strict';

/**
 * NEXUS-BOUNTY :: Zero-Token Attack Playbook & A->B Chain Hypothesis Generator
 * ---------------------------------------------------------------------------
 * Deterministically inspects a scan's mined surface (endpoints, injectable
 * points, live hosts), coverage gaps, and active program exclusions to produce
 * concrete, step-by-step exploit hypotheses that low-cost worker models
 * (e.g. DeepSeek Flash/Pro) can execute immediately via ARTEX Hints — at $0
 * LLM token cost.
 */

const redactor = require('./redact');

function unique(arr) {
  return [...new Set((Array.isArray(arr) ? arr : []).filter(Boolean))];
}

function normClassSet(classes = []) {
  const out = new Set();
  for (const c of Array.isArray(classes) ? classes : []) {
    const s = String(c || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
    if (s) out.add(s);
  }
  return out;
}

function safeParseUrl(raw) {
  try {
    const u = new URL(String(raw || ''));
    if (u.protocol === 'http:' || u.protocol === 'https:') return u;
  } catch (_) { /* ignore */ }
  return null;
}

function shortUrls(urls, max = 4) {
  return unique(urls.map((u) => redactor.scrub(String(u || '')).slice(0, 140))).slice(0, max);
}

/**
 * Generate ranked, program-compliant concrete attack playbooks and A->B chain
 * hypotheses from a Nexus handoff bundle (zero LLM tokens).
 */
function generatePlaybooks(bundle = {}) {
  const scan = bundle.scan || {};
  const target = String(scan.target || 'target');
  const surface = bundle.surface || {};
  const endpoints = Array.isArray(surface.endpoints) ? surface.endpoints : [];
  const points = Array.isArray(surface.points) ? surface.points : [];
  const liveHosts = Array.isArray(surface.liveHosts) ? surface.liveHosts : [];
  const gaps = bundle.gaps || {};
  const excluded = normClassSet(bundle.program && bundle.program.excludedClasses);

  const parsedUrls = endpoints.map((raw) => ({ raw, u: safeParseUrl(raw) })).filter((x) => x.u);

  const idEndpoints = [];
  const privEndpoints = [];
  const txEndpoints = [];
  const profileEndpoints = [];
  const tokenOrRoomEndpoints = [];
  const uploadOrExportEndpoints = [];
  const graphqlEndpoints = [];
  const apiEndpoints = [];

  const ID_PATH_RE = /\/(?:users?|patients?|doctors?|appointments?|bookings?|orders?|carts?|invoices?|tickets?|accounts?|orgs?|organizations?|projects?|files?|documents?|transfers?|messages?|rooms?|sessions?|members?|profiles?)\/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[a-z0-9_-]{6,})/i;
  const ID_PARAM_RE = /(?:^|_|-)(?:id|uid|uuid|user_?id|account_?id|patient_?id|doctor_?id|order_?id|booking_?id|cart_?id|invoice_?id|room_?id|file_?id|doc_?id|org_?id|member_?id|token|key|code)$/i;
  const PRIV_RE = /(?:^|\.)(?:pro|admin|staff|manager|internal|backoffice|console|ops|partner|clinician|doctor)\.|\/(?:admin|pro|staff|internal|manager|backoffice|billing|roles?|permissions?|proxy|manage)(?:\/|$)/i;
  const TX_RE = /\/(?:book|booking|checkout|pay|payment|coupon|promo|voucher|redeem|cancel|reschedule|refund|transfer|withdraw|claim|invite|accept|confirm|verify|apply)(?:\/|$)/i;
  const PROFILE_RE = /\/(?:profile|account|settings|preferences|user|me|register|signup|patient|member|update|edit)(?:\/|$)/i;
  const TOKEN_ROOM_RE = /\/(?:telehealth|video|room|call|meet|share|shared|preview|oauth|authorize|callback|sso|magic|reset|forgot|invite|join)(?:\/|$)|(?:^|\.)(?:telehealth|meet|auth|login)\./i;
  const UPLOAD_EXPORT_RE = /\/(?:upload|import|export|download|pdf|report|receipt|print|render|webhook|fetch|proxy|avatar|attachment)(?:\/|$)/i;
  const GRAPHQL_RE = /\/(?:graphql|gql)(?:\/|$)/i;
  const API_RE = /(?:^|\.)api\.|\/(?:api|v[1-9]|rest|rpc)\//i;

  for (const { raw, u } of parsedUrls) {
    const full = `${u.hostname}${u.pathname}`;
    if (ID_PATH_RE.test(u.pathname) || [...u.searchParams.keys()].some((k) => ID_PARAM_RE.test(k))) {
      idEndpoints.push(raw);
    }
    if (PRIV_RE.test(full)) privEndpoints.push(raw);
    if (TX_RE.test(u.pathname)) txEndpoints.push(raw);
    if (PROFILE_RE.test(u.pathname)) profileEndpoints.push(raw);
    if (TOKEN_ROOM_RE.test(full)) tokenOrRoomEndpoints.push(raw);
    if (UPLOAD_EXPORT_RE.test(u.pathname)) uploadOrExportEndpoints.push(raw);
    if (GRAPHQL_RE.test(u.pathname)) graphqlEndpoints.push(raw);
    if (API_RE.test(full)) apiEndpoints.push(raw);
  }

  for (const h of liveHosts) {
    if (PRIV_RE.test(h)) privEndpoints.push(h.startsWith('http') ? h : `https://${h}`);
    if (TOKEN_ROOM_RE.test(h)) tokenOrRoomEndpoints.push(h.startsWith('http') ? h : `https://${h}`);
    if (API_RE.test(h)) apiEndpoints.push(h.startsWith('http') ? h : `https://${h}`);
  }

  const idParams = unique(points.filter((p) => ID_PARAM_RE.test(String(p.param || ''))).map((p) => `${p.method || 'GET'} ${p.url} [${p.in}:${p.param}]`));
  const writePoints = unique(points.filter((p) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(p.method || '').toUpperCase())).map((p) => `${p.method} ${p.url} [${p.in}:${p.param}]`));

  const playbooks = [];
  const push = (pb) => {
    if (pb.classKey && excluded.has(pb.classKey)) return;
    playbooks.push(pb);
  };

  /* 1. Cross-Account BOLA / IDOR Swap */
  if (idEndpoints.length || idParams.length || apiEndpoints.length) {
    const sample = shortUrls(idEndpoints.length ? idEndpoints : apiEndpoints, 4);
    const paramNote = idParams.length ? ` Injectable ID params: ${idParams.slice(0, 3).join('; ')}.` : '';
    push({
      id: 'bola-cross-account-swap',
      title: 'Cross-Account BOLA / IDOR Swap + Method Override',
      category: 'Auth / BOLA',
      classKey: 'idor',
      priority: 'high',
      costTier: '$0 deterministic -> Flash execution',
      targets: sample,
      why: 'Object-level auth checks are the #1 payable bug class and require mechanical A-vs-B token swaps rather than open-ended LLM creativity.',
      hint: `Test cross-account BOLA on ${sample.join(', ') || target}.${paramNote} Using two owned sessions (A & B): (1) replay A's GET/PUT/PATCH/DELETE with B's session and with no cookie; (2) test HTTP method override (X-HTTP-Method-Override: DELETE/PUT) and batch/array wrapping (ids[]=[A_id]); (3) verify 3-pass confirmation & real PII/state impact before recording.`,
    });
  }

  /* 2. Vertical Privilege Escalation / Portal Boundary */
  if (privEndpoints.length) {
    const sample = shortUrls(privEndpoints, 4);
    push({
      id: 'vertical-bfla-portal-boundary',
      title: 'Vertical BFLA: Replay Privileged / Pro Routes with Low-Priv Token',
      category: 'Access Control',
      classKey: 'bfla',
      priority: 'high',
      costTier: '$0 deterministic -> Flash execution',
      targets: sample,
      why: 'Separate staff/pro/manager portals frequently share the same backend API and forget role checks on specific sub-endpoints.',
      hint: `Vertical privilege escalation check on ${sample.join(', ')}: extract API routes from the privileged/pro JS bundles and replay each read/write endpoint using a standard low-privilege user/patient session token (also test stripping/changing role headers and path variants /v1 vs /v2). Confirm server-side data return or state change, not just 200 HTML shell.`,
    });
  }

  /* 3. Token / Video Room / Share-Link Isolation & OAuth */
  if (tokenOrRoomEndpoints.length) {
    const sample = shortUrls(tokenOrRoomEndpoints, 4);
    const allowOAuthRedirect = !excluded.has('open_redirect');
    push({
      id: 'room-token-isolation',
      title: 'Room / Share-Link / Auth Token Isolation Check',
      category: 'Session / Auth',
      classKey: 'auth_bypass',
      priority: 'high',
      costTier: '$0 deterministic -> Flash execution',
      targets: sample,
      why: 'Video rooms, share links, and magic/invite links often authorize solely on a URL token without verifying the logged-in user matches the recipient.',
      hint: `Test isolation on ${sample.join(', ')}: (1) check whether a room/share/invite link created for owned Account A can be joined, read, or modified by Account B or an unauthenticated session; (2) test whether links/tokens stay valid after cancellation or logout; (3) check if room/share IDs leak in API responses, HTML, or Referer headers.${allowOAuthRedirect ? ' (4) Check OAuth state/PKCE enforcement.' : ''}`,
    });
  }

  /* 4. Multi-Step Business Logic & Single-Packet Race */
  if (txEndpoints.length) {
    const sample = shortUrls(txEndpoints, 4);
    push({
      id: 'bizlogic-race-state-skip',
      title: 'Business Logic: Step-Skip, Replay & Race Condition',
      category: 'Business Logic',
      classKey: 'business_logic',
      priority: 'high',
      costTier: '$0 deterministic -> Flash execution',
      targets: sample,
      why: 'Transactional workflows (booking, cancel, checkout, coupon, invite) are rarely covered by automated scanners and pay high bounties.',
      hint: `Test multi-step business logic on ${sample.join(', ')} (strictly on your own test objects and within program rate ceiling): (1) skip directly to the final confirmation/complete step without earlier validation; (2) replay a single-use token/invite/coupon twice; (3) test boundary values (quantity 0/-1, mismatched IDs across steps, cancelled object reuse).`,
    });
  }

  /* 5. Mass Assignment / Hidden Role Fields */
  if (profileEndpoints.length || writePoints.length) {
    const sample = shortUrls(profileEndpoints.length ? profileEndpoints : apiEndpoints, 4);
    const wp = writePoints.length ? ` Write points: ${writePoints.slice(0, 3).join('; ')}.` : '';
    push({
      id: 'mass-assignment-hidden-fields',
      title: 'Mass Assignment on Profile / Account Write Routes',
      category: 'API / Logic',
      classKey: 'mass_assignment',
      priority: 'medium',
      costTier: '$0 deterministic -> Flash execution',
      targets: sample,
      why: 'ORM/DTO endpoints often accept extra JSON attributes like role, is_pro, verified, account_id, or status if input allowlisting is missing.',
      hint: `Test mass assignment on ${sample.join(', ') || target}.${wp} On your own test account's PUT/PATCH/POST JSON body, append benign-testable privileged fields (role, is_admin, is_pro, verified, account_id, organization_id, status) one group at a time, then re-fetch the object (GET) to check whether any server-side field actually persisted.`,
    });
  }

  /* 6. Export / PDF / Render / Webhook SSRF & Second-Order Injection */
  if (uploadOrExportEndpoints.length) {
    const sample = shortUrls(uploadOrExportEndpoints, 4);
    push({
      id: 'export-pdf-ssrf-injection',
      title: 'Export / PDF / Proxy Endpoint: SSRF & Stored HTML Injection',
      category: 'Server-Side',
      classKey: 'ssrf',
      priority: 'medium',
      costTier: '$0 deterministic -> Flash execution',
      targets: sample,
      why: 'PDF generators, receipt printers, and proxy/export endpoints frequently render user-controlled profile fields server-side or fetch remote URLs.',
      hint: `Inspect ${sample.join(', ')}: (1) check whether user-controlled fields (name, note, callback URL) are rendered into server-side PDF/HTML exports or fetched by backend services; (2) check authorization on download/export IDs across owned Accounts A & B; (3) require concrete data-read or verified OOB proof (no unverified blind SSRF).`,
    });
  }

  /* 7. GraphQL Mutation & Authz Bypass (skipping introspection if excluded) */
  if (graphqlEndpoints.length) {
    const sample = shortUrls(graphqlEndpoints, 3);
    push({
      id: 'graphql-authz-mutations',
      title: 'GraphQL Field-Level Authz & Mutation BOLA (No Introspection Noise)',
      category: 'API / GraphQL',
      classKey: 'idor',
      priority: 'medium',
      costTier: '$0 deterministic -> Flash execution',
      targets: sample,
      why: 'Even when introspection is disabled/excluded, frontend JS bundles reveal the exact GraphQL queries and mutations to test cross-account.',
      hint: `Mine real GraphQL queries/mutations from frontend JS for ${sample.join(', ')} (do NOT report introspection). Test every object query and mutation with Account B's token targeting Account A's ID, check nested resolver leaks (e.g. parent -> sensitive child fields), and test unauthenticated mutation access.`,
    });
  }

  /* 8. A -> B Exploit Chain Hypotheses (combining two real observed surfaces) */
  if (apiEndpoints.length && (idEndpoints.length || privEndpoints.length)) {
    const aSample = shortUrls(apiEndpoints, 2);
    const bSample = shortUrls(idEndpoints.length ? idEndpoints : privEndpoints, 2);
    push({
      id: 'chain-a-to-b-id-leak-to-bola',
      title: 'A -> B Chain: Public/JS/API ID Leak -> Cross-Account Object Access',
      category: 'A->B Chain',
      classKey: 'idor',
      priority: 'high',
      costTier: '$0 chain synthesis -> Flash execution',
      targets: unique([...aSample, ...bSample]).slice(0, 4),
      why: 'Random UUID/ID endpoints that look unexploitable alone become High/Critical as soon as Step A leaks another user/object identifier.',
      hint: `A->B Exploit Chain on ${target}: Step A — inspect public/listing/search/calendar/share responses on ${aSample.join(', ')} for leaked internal IDs, UUIDs, emails, or tokens belonging to another object; Step B — feed any leaked identifier into ${bSample.join(', ')} using an independent session to prove end-to-end unauthorized read or write.`,
    });
  }

  /* Fallback playbook if surface is still minimal (e.g., before authenticated crawl) */
  if (!playbooks.length) {
    const untested = Array.isArray(gaps.untested) ? gaps.untested.slice(0, 6) : [];
    push({
      id: 'js-route-mining-plus-auth-seed',
      title: 'Mine Frontend JS Routes & Seed Authenticated API Surface',
      category: 'Surface Bootstrap',
      classKey: 'recon',
      priority: 'medium',
      costTier: '$0 deterministic -> Flash execution',
      targets: shortUrls(liveHosts.length ? liveHosts : [`https://${target}`], 3),
      why: 'Unauthenticated homepages hide most SPA API routes; extracting JS routes and replaying with an owned session unlocks real BOLA/logic bugs.',
      hint: `Extract all /api/ and GraphQL paths + parameter names from the live JS bundles on ${target}, map which endpoints accept object IDs or state transitions, and test cross-account boundaries between two owned test sessions.${untested.length ? ` Untested Nexus gaps: ${untested.join(', ')}.` : ''}`,
    });
  }

  const prioRank = { high: 0, medium: 1, low: 2 };
  playbooks.sort((a, b) => (prioRank[a.priority] ?? 2) - (prioRank[b.priority] ?? 2));

  return {
    target,
    scanId: scan.id || null,
    program: bundle.program ? bundle.program.name : null,
    excludedClassesCount: excluded.size,
    surfaceCounts: {
      liveHosts: liveHosts.length,
      endpoints: endpoints.length,
      points: points.length,
    },
    playbooks: playbooks.slice(0, 8),
  };
}

module.exports = { generatePlaybooks };
