'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — ARTEX LLM Conversation Turn & Merge
 * Extracted from lib/program-intake-llm.js (Phase 3A).
 */

const programPolicy = require('../program-policy');
const redactor = require('../redact');
const {
  VALID_ARTEX_FOCUSES,
  PLATFORM_HOSTS,
  DEFAULT_FETCH_TIMEOUT_MS,
  unique,
  clampInt,
  normHost,
  isValidHostOrWildcard,
  isValidCidr,
  resolveScopePrecedence,
  filterScriptsAndCve,
} = require('./scope-filter');
const {
  extractUrlFromText,
  alignTargetAndSeeds,
  toConcreteSeedUrl,
  extractLeadingWildcardRoot,
  hostWithinScopeHost,
  isConcreteHostname,
  extractWildcardApex,
  apexOfHost,
  extractHostsAndPathsFromItem,
  mapYesWeHackScopeType,
} = require('./yeswehack');
const { fetchProgramUrl } = require('./fetch');
const { parsePlatformProgramUrl } = require('./platforms');
const { buildDeterministicRecommendation } = require('./deterministic');

/* ------------------------------------------- LLM prompt & JSON extraction */

function buildIntakePrompt({ message = '', url = '', fetched = null, baseline = null, previousRecommendation = null } = {}) {
  const sections = [
    'You are the Nexus-Bounty Program Condition & Scope Compliance Advisor running inside ARTEX.',
    'IMPORTANT RULES:',
    '- Do NOT execute any shell commands, network probes, or tools. Respond directly from the text below.',
    '- Your job is to analyze the bug bounty program (HackerOne, YesWeHack, Bugcrowd, Intigriti, Immunefi, HackenProof, Federacy, Yogosha, OpenBugBounty, Cantina, Huntr, security.txt, or custom policy) and recommend safe, policy-compliant settings for BOTH the Nexus scanner (including script library filtering, vulnerability classes, and CVE/KEV band settings) and ARTEX follow-up investigation, with strict out-of-scope exclusions.',
    '- WILDCARD PRECEDENCE RULE: If a program lists specific in-scope hosts (e.g. m.dana.id) AND also lists a broad parent wildcard as out-of-scope (e.g. *.dana.id meaning "all other subdomains"), keep m.dana.id in inScope.assets, set exactHostOnly=true & scopeExact=true & wildcard=false, and put "*.dana.id" in outOfScope.notes — NEVER put a parent wildcard into outOfScope.hosts if it covers an in-scope host!',
    '- SCRIPT / CVE / KEV FILTERING: Filter out libraryScripts and cveFamily entries that match excluded vulnerability classes (e.g. drop clickjacking, security-headers, open-redirect, directory-listing, host-header-injection when excluded). Valid libraryClasses: Access control, API, Browser, Business logic, CVE library, Edge / WAF, Family probe, Injection, Logic, Recon. Valid cveFamily IDs: xss, sqli, ssrf, ssti, lfi, open_redirect, xxe, cmdi, crlf, nosqli, jwt, graphql, proto, cloud_meta, bypass_403, cors, host_header, deser, jndi. Prefer cveKevOnly=true and cveYears=">=2021" for high-signal KEV testing (or cveYears="" if CVE probing should be off).',
    '- Be conservative: never relax rate limits above what the program allows, never include explicitly out-of-scope hosts in inScope.',
    '',
    'Reply in TWO parts:',
    '1. A concise, friendly operator summary (4-6 bullet points: primary target, in-scope vs excluded out-of-scope assets, filtered scripts/classes & CVE/KEV settings, scan pacing/headers, and ARTEX focus/constraints).',
    '2. A single fenced ```json block with this exact schema (only include keys you want to set or refine):',
    '```json',
    JSON.stringify({
      programName: 'string',
      inScope: {
        primaryTarget: 'host or https://url',
        wildcardScope: false,
        exactHostOnly: false,
        assets: [{ identifier: 'm.example.com', type: 'DOMAIN', bounty: true, instruction: '' }],
        seedUrls: ['https://m.example.com'],
      },
      outOfScope: {
        hosts: ['staging.example.com', 'dev.example.com'],
        paths: ['/logout'],
        cidrs: [],
        classes: ['dos', 'clickjacking', 'rate_limit', 'open_redirect'],
        notes: ['short rule'],
      },
      scanSettings: {
        target: 'm.example.com',
        wildcard: false,
        scopeExact: true,
        rateLimit: 10,
        maxEndpoints: 60,
        timeoutMinutes: 45,
        depth: 2,
        severity: 'critical,high',
        includeTags: 'access-control,recon',
        excludeTags: 'intrusive,dos',
        libraryStage: true,
        libraryIntrusive: false,
        libraryBudget: 1200,
        libraryClasses: ['Access control', 'API', 'Injection', 'CVE library'],
        excludeScripts: ['clickjacking', 'security-headers', 'open-redirect'],
        cveYears: '>=2021',
        cveKevOnly: true,
        cveFamily: 'sqli,ssrf,lfi,cmdi,deser,xxe,ssti,jwt,graphql,bypass_403',
        cveMaxFamilies: 6,
        scriptStage: false,
        activeProbe: false,
        jsMine: true,
        customHeaders: [],
      },
      artexSettings: {
        focus: 'gaps | business-logic | auth-bola | verify-candidates',
        timeoutSeconds: 7200,
        constraints: ['STRICTLY OUT OF SCOPE: ...'],
        goalAddendum: 'Short instruction appended to ARTEX handoff goal',
      },
    }, null, 2),
    '```',
  ];

  if (url) sections.push('', `Dropped Program URL: ${url}`);
  if (fetched && fetched.fetchNote) sections.push(`Fetch Status: ${fetched.fetchNote}`);
  if (previousRecommendation) {
    sections.push('', 'Current active recommendation (refine based on operator follow-up):', JSON.stringify(previousRecommendation).slice(0, 6000));
  } else if (baseline) {
    sections.push('', 'Deterministic baseline parsed from program policy:', JSON.stringify(baseline).slice(0, 6000));
  }
  if (fetched && fetched.policyText) {
    sections.push('', '--- PROGRAM SCOPE & RULES TEXT (BEGIN) ---', fetched.policyText.slice(0, 14_000), '--- PROGRAM SCOPE & RULES TEXT (END) ---');
  }
  if (message) {
    sections.push('', `Operator request: ${String(message).slice(0, 4000)}`);
  }
  return sections.join('\n');
}

function extractJsonBlock(replyText) {
  const text = String(replyText || '');
  const fenced = [...text.matchAll(/```(?:json)?\s*([\s\S]*?)```/gi)];
  for (let i = fenced.length - 1; i >= 0; i -= 1) {
    const candidate = fenced[i][1].trim();
    if (!candidate.startsWith('{')) continue;
    try {
      const obj = JSON.parse(candidate);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) return obj;
    } catch (_) { /* keep trying */ }
  }
  /* Fallback: look for last balanced top-level JSON object */
  const lastBrace = text.lastIndexOf('}');
  const firstBrace = text.indexOf('{');
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    try {
      const obj = JSON.parse(text.slice(firstBrace, lastBrace + 1));
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) return obj;
    } catch (_) { /* none */ }
  }
  return null;
}

function stripJsonBlockForDisplay(replyText) {
  const cleaned = String(replyText || '').replace(/```(?:json)?\s*\{[\s\S]*?```/gi, '').trim();
  return cleaned || 'Updated the program configuration and out-of-scope guardrails based on the analysis.';
}

/**
 * Safely merge an LLM JSON recommendation patch onto the deterministic baseline.
 * Guardrails:
 *  - Out-of-scope hosts/paths/cidrs/classes are unioned (never weakened).
 *  - Explicit out-of-scope hosts are stripped from inScope assets & seedUrls.
 *  - Numeric scan/ARTEX settings are clamped to safe ranges.
 *  - `excludeTags` always keeps `intrusive,dos`.
 */
function mergeRecommendations(base, patch) {
  const merged = JSON.parse(JSON.stringify(base));
  if (!patch || typeof patch !== 'object') return merged;

  if (typeof patch.programName === 'string' && patch.programName.trim()) {
    merged.programName = patch.programName.trim().slice(0, 100);
    merged.slug = programPolicy.slugify(merged.programName);
  }

  /* 1. Merge Out-of-Scope FIRST (union, conservative) */
  if (patch.outOfScope && typeof patch.outOfScope === 'object') {
    const addHosts = (Array.isArray(patch.outOfScope.hosts) ? patch.outOfScope.hosts : [])
      .map((h) => String(h || '').trim().toLowerCase().replace(/^https?:\/\//, '').split(/[/?#\s]/)[0])
      .filter((h) => isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, '')));
    const addPaths = (Array.isArray(patch.outOfScope.paths) ? patch.outOfScope.paths : [])
      .map((p) => String(p || '').trim().slice(0, 160))
      .filter(Boolean);
    const addCidrs = (Array.isArray(patch.outOfScope.cidrs) ? patch.outOfScope.cidrs : [])
      .map((c) => String(c || '').trim())
      .filter(isValidCidr);
    const addClasses = (Array.isArray(patch.outOfScope.classes) ? patch.outOfScope.classes : [])
      .map((c) => String(c || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, ''))
      .filter(Boolean);
    const addNotes = (Array.isArray(patch.outOfScope.notes) ? patch.outOfScope.notes : [])
      .map((n) => String(n || '').trim().slice(0, 240))
      .filter(Boolean);

    merged.outOfScope.hosts = unique([...merged.outOfScope.hosts, ...addHosts]);
    merged.outOfScope.paths = unique([...merged.outOfScope.paths, ...addPaths]).slice(0, 60);
    merged.outOfScope.cidrs = unique([...merged.outOfScope.cidrs, ...addCidrs]);
    merged.outOfScope.classes = unique([...merged.outOfScope.classes, ...addClasses]);
    merged.outOfScope.notes = unique([...merged.outOfScope.notes, ...addNotes]).slice(0, 40);
  }

  /* 2. Collect candidate In-Scope assets FIRST, then resolve wildcard precedence
     so specific named in-scope hosts (e.g. m.dana.id) are NEVER wiped out by a
     broader parent wildcard in outOfScope (e.g. *.dana.id). */
  let candidateAssets = Array.isArray(merged.inScope.assets) ? merged.inScope.assets.slice() : [];
  if (patch.inScope && typeof patch.inScope === 'object' && Array.isArray(patch.inScope.assets) && patch.inScope.assets.length) {
    const normalized = [];
    const seen = new Set();
    for (const a of [...candidateAssets, ...patch.inScope.assets]) {
      const identifier = typeof a === 'string' ? a.trim() : String(a?.identifier || '').trim();
      if (!identifier || PLATFORM_HOSTS.has(normHost(identifier))) continue;
      const type = mapYesWeHackScopeType(typeof a === 'object' ? a.type : '', identifier);
      const key = `${type}|${identifier.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      normalized.push({
        identifier,
        type,
        bounty: typeof a === 'object' ? a.bounty !== false : true,
        instruction: typeof a === 'object' ? String(a.instruction || '').slice(0, 300) : '',
      });
    }
    if (normalized.length) candidateAssets = normalized;
  }

  const resolvedScope = resolveScopePrecedence(candidateAssets, merged.outOfScope.hosts);
  const { hostIsExcluded } = resolvedScope;
  merged.outOfScope.hosts = resolvedScope.effectiveOutHosts;
  merged.outOfScope.shadowedWildcards = unique([
    ...(merged.outOfScope.shadowedWildcards || []),
    ...resolvedScope.shadowedWildcards,
  ]);
  if (resolvedScope.shadowedWildcards.length) {
    const inNames = resolvedScope.keptAssets
      .filter((a) => ['DOMAIN', 'URL'].includes(a.type))
      .map((a) => normHost(a.identifier));
    const note = `${resolvedScope.shadowedWildcards.join(', ')} excluded for all OTHER subdomains — only explicitly named in-scope hosts (${unique(inNames).join(', ')}) are permitted via exact-host allowlist.`;
    if (!merged.outOfScope.notes.includes(note)) merged.outOfScope.notes = [note, ...merged.outOfScope.notes].slice(0, 40);
  }

  merged.inScope.assets = resolvedScope.keptAssets;
  if (patch.inScope && typeof patch.inScope === 'object') {
    if (typeof patch.inScope.primaryTarget === 'string' && patch.inScope.primaryTarget.trim() && !hostIsExcluded(patch.inScope.primaryTarget)) {
      const cleanPt = patch.inScope.primaryTarget.trim().includes('*')
        ? extractLeadingWildcardRoot(patch.inScope.primaryTarget)
        : (toConcreteSeedUrl(patch.inScope.primaryTarget) ? patch.inScope.primaryTarget.trim() : '');
      if (cleanPt) merged.inScope.primaryTarget = cleanPt.slice(0, 200);
    }
    if (typeof patch.inScope.wildcardScope === 'boolean') merged.inScope.wildcardScope = patch.inScope.wildcardScope;
    if (typeof patch.inScope.exactHostOnly === 'boolean') merged.inScope.exactHostOnly = patch.inScope.exactHostOnly;
    if (Array.isArray(patch.inScope.seedUrls)) {
      const cleanSeeds = patch.inScope.seedUrls
        .map((u) => toConcreteSeedUrl(u))
        .filter((u) => u && !hostIsExcluded(u));
      if (cleanSeeds.length) merged.inScope.seedUrls = unique([...merged.inScope.seedUrls, ...cleanSeeds]).slice(0, 25);
    }
  }
  if (resolvedScope.forceExactHostOnly) {
    merged.inScope.exactHostOnly = true;
    merged.inScope.wildcardScope = false;
  }
  if (!merged.inScope.primaryTarget || hostIsExcluded(merged.inScope.primaryTarget) || merged.inScope.primaryTarget.includes('*')) {
    const replacement = merged.inScope.assets.find((a) => (a.type === 'DOMAIN' || a.type === 'URL') && isConcreteHostname(a.identifier))
      || merged.inScope.assets.find((a) => a.type === 'WILDCARD' && extractLeadingWildcardRoot(a.identifier));
    merged.inScope.primaryTarget = replacement
      ? (replacement.type === 'WILDCARD'
        ? extractLeadingWildcardRoot(replacement.identifier)
        : (replacement.type === 'URL' ? (toConcreteSeedUrl(replacement.identifier) || normHost(replacement.identifier)) : normHost(replacement.identifier)))
      : '';
  }

  /* 3. Merge Scan Settings (clamped) */
  const scanPatch = (patch.scanSettings && typeof patch.scanSettings === 'object') ? patch.scanSettings : {};
  if (patch.scanSettings && typeof patch.scanSettings === 'object') {
    const s = scanPatch;
    if (typeof s.target === 'string' && s.target.trim() && !hostIsExcluded(s.target)) {
      const cleanT = s.target.trim().includes('*')
        ? extractLeadingWildcardRoot(s.target)
        : (toConcreteSeedUrl(s.target) ? s.target.trim() : '');
      if (cleanT) merged.scanSettings.target = cleanT.slice(0, 200);
    }
    if (typeof s.wildcard === 'boolean') merged.scanSettings.wildcard = s.wildcard;
    if (typeof s.scopeExact === 'boolean') merged.scanSettings.scopeExact = s.scopeExact;
    if (s.rateLimit !== undefined) merged.scanSettings.rateLimit = clampInt(s.rateLimit, merged.scanSettings.rateLimit, 1, 150);
    if (s.maxEndpoints !== undefined) merged.scanSettings.maxEndpoints = clampInt(s.maxEndpoints, merged.scanSettings.maxEndpoints, 10, 500);
    if (s.timeoutMinutes !== undefined) merged.scanSettings.timeoutMinutes = clampInt(s.timeoutMinutes, merged.scanSettings.timeoutMinutes, 5, 180);
    if (s.depth !== undefined) merged.scanSettings.depth = clampInt(s.depth, merged.scanSettings.depth, 1, 3);
    if (typeof s.severity === 'string' && /^[a-z,\s]+$/i.test(s.severity)) {
      merged.scanSettings.severity = s.severity.toLowerCase().replace(/\s+/g, '').slice(0, 60);
    }
    if (typeof s.includeTags === 'string') {
      merged.scanSettings.includeTags = s.includeTags.toLowerCase().replace(/[^a-z0-9,_-]/g, '').slice(0, 200);
    }
    if (typeof s.excludeTags === 'string') {
      const tags = unique([
        'intrusive',
        'dos',
        ...s.excludeTags.toLowerCase().split(',').map((t) => t.replace(/[^a-z0-9_-]/g, '')).filter(Boolean),
      ]);
      merged.scanSettings.excludeTags = tags.join(',');
    }
    if (typeof s.libraryStage === 'boolean') merged.scanSettings.libraryStage = s.libraryStage;
    /* Keep libraryIntrusive & activeProbe conservative unless explicitly enabled */
    if (typeof s.libraryIntrusive === 'boolean') merged.scanSettings.libraryIntrusive = s.libraryIntrusive;
    if (s.libraryBudget !== undefined) merged.scanSettings.libraryBudget = clampInt(s.libraryBudget, merged.scanSettings.libraryBudget, 50, 5000);
    if (typeof s.scriptStage === 'boolean') merged.scanSettings.scriptStage = s.scriptStage;
    if (s.scriptBudget !== undefined) merged.scanSettings.scriptBudget = clampInt(s.scriptBudget, merged.scanSettings.scriptBudget, 20, 5000);
    if (typeof s.activeProbe === 'boolean') merged.scanSettings.activeProbe = s.activeProbe;
    if (typeof s.jsMine === 'boolean') merged.scanSettings.jsMine = s.jsMine;
    if (Array.isArray(s.customHeaders)) {
      const cleanHeaders = s.customHeaders
        .map((h) => String(h || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 160))
        .filter((h) => /^[A-Za-z0-9-]{2,50}\s*:\s*.+$/.test(h));
      merged.scanSettings.customHeaders = unique([...merged.scanSettings.customHeaders, ...cleanHeaders]).slice(0, 6);
    }
  }
  if (resolvedScope.forceExactHostOnly) {
    merged.scanSettings.scopeExact = true;
    merged.scanSettings.wildcard = false;
  }
  if (!merged.scanSettings.target || hostIsExcluded(merged.scanSettings.target)) {
    merged.scanSettings.target = merged.inScope.primaryTarget;
  }
  /* Final strict alignment between scan target and seedUrls:
     - Promotes subdomain target -> leading wildcard root (e.g. *.acme.com -> acme.com)
       only when that bare wildcard is genuinely in scope and sibling seeds exist.
     - Filters seedUrls strictly to hosts under the final scanSettings.target so
       server.js validateDiscoveredHost(seedHost, targetHost) NEVER fails with SEED_OUT_OF_SCOPE. */
  const finalAligned = alignTargetAndSeeds(
    merged.scanSettings.target || merged.inScope.primaryTarget,
    merged.inScope.assets,
    merged.inScope.seedUrls,
    { forceExactHostOnly: resolvedScope.forceExactHostOnly, hostIsExcluded },
  );
  if (finalAligned.target) {
    merged.scanSettings.target = finalAligned.target;
    merged.inScope.primaryTarget = finalAligned.target;
  }
  if (finalAligned.promotedWildcard && !resolvedScope.forceExactHostOnly) {
    merged.scanSettings.wildcard = true;
    merged.scanSettings.scopeExact = false;
    merged.inScope.wildcardScope = true;
    merged.inScope.exactHostOnly = false;
  }
  merged.inScope.seedUrls = finalAligned.seedUrls;
  merged.scanSettings.seedUrls = finalAligned.seedUrls;

  /* 4. Merge ARTEX Settings */
  if (patch.artexSettings && typeof patch.artexSettings === 'object') {
    const a = patch.artexSettings;
    if (typeof a.focus === 'string' && VALID_ARTEX_FOCUSES.has(a.focus.trim())) {
      merged.artexSettings.focus = a.focus.trim();
    }
    if (a.timeoutSeconds !== undefined) {
      merged.artexSettings.timeoutSeconds = clampInt(a.timeoutSeconds, merged.artexSettings.timeoutSeconds, 1800, 21600);
    }
    if (Array.isArray(a.constraints)) {
      const clean = a.constraints.map((c) => redactor.scrub(String(c || '')).trim().slice(0, 260)).filter(Boolean);
      merged.artexSettings.constraints = unique([...merged.artexSettings.constraints, ...clean]).slice(0, 20);
    }
    if (typeof a.goalAddendum === 'string' && a.goalAddendum.trim()) {
      merged.artexSettings.goalAddendum = redactor.scrub(a.goalAddendum.trim()).slice(0, 1000);
    }
  }
  /* Re-filter library scripts, vulnerability classes, and CVE/KEV settings using the FULL merged exclusions */
  const filteredScriptsCve = filterScriptsAndCve({
    outOfScopeClasses: merged.outOfScope.classes,
    prohibitions: merged.artexSettings.constraints || [],
    artexFocus: merged.artexSettings.focus,
    scanPatch,
    baseScan: merged.scanSettings,
  });
  merged.scanSettings.libraryScripts = filteredScriptsCve.libraryScripts;
  merged.scanSettings.blockedScripts = filteredScriptsCve.blockedScripts;
  merged.scanSettings.libraryClasses = filteredScriptsCve.libraryClasses;
  merged.scanSettings.cveYears = filteredScriptsCve.cveYears;
  merged.scanSettings.cveKevOnly = filteredScriptsCve.cveKevOnly;
  merged.scanSettings.cveFamily = filteredScriptsCve.cveFamily;
  merged.scanSettings.cveMaxFamilies = filteredScriptsCve.cveMaxFamilies;
  /* Always guarantee out-of-scope hosts appear in ARTEX goalAddendum */
  if (merged.outOfScope.hosts.length && !merged.artexSettings.goalAddendum.includes(merged.outOfScope.hosts[0])) {
    merged.artexSettings.goalAddendum = `${merged.artexSettings.goalAddendum} | STRICT OUT OF SCOPE: ${merged.outOfScope.hosts.join(', ')}`.slice(0, 1200);
  }

  return merged;
}

/* ------------------------------------------- ARTEX LLM conversation turn */

async function resolveArtexAgentForProfile(artexUpstream, requestedProfileId) {
  const [profRes, agentsRes] = await Promise.all([
    typeof artexUpstream.listLlmProfiles === 'function' ? artexUpstream.listLlmProfiles() : Promise.resolve({ ok: false }),
    typeof artexUpstream.listAgents === 'function' ? artexUpstream.listAgents() : Promise.resolve({ ok: false }),
  ]);

  const profiles = (profRes.ok && Array.isArray(profRes.data?.profiles || profRes.data))
    ? (profRes.data.profiles || profRes.data)
    : [];
  const agents = (agentsRes.ok && Array.isArray(agentsRes.data?.agents || agentsRes.data))
    ? (agentsRes.data.agents || agentsRes.data)
    : [];

  const desiredId = Number(requestedProfileId) || null;
  const chosenProfile = (desiredId && profiles.find((p) => Number(p.id) === desiredId))
    || profiles.find((p) => p.is_default || p.is_active)
    || profiles[0]
    || null;
  const targetProfileId = chosenProfile ? Number(chosenProfile.id) : desiredId;

  /* ARTEX resolves agent.llm_profile_id before conversation.llm_profile_id.
     Exclude specialized single-purpose agents (retester, goals, reporter,
     worker, planner) because they refuse non-task prompts. Pick among
     general conversational agents (auto, pentest, mainagent, etc.) matching
     the user's chosen LLM profile. */
  const NON_CONVERSATIONAL_KEYS = new Set(['retester', 'goals', 'reporter', 'worker', 'planner']);
  const enabledAgents = agents.filter((a) => a && a.enabled !== false && a.key);
  const chatAgents = enabledAgents.filter((a) => !NON_CONVERSATIONAL_KEYS.has(String(a.key).toLowerCase()));
  const pool = chatAgents.length ? chatAgents : enabledAgents;

  const exactMatch = pool.find((a) => Number(a.llm_profile_id) === targetProfileId);
  const unbound = pool.find((a) => !a.llm_profile_id);
  const preferAuto = pool.find((a) => String(a.key).toLowerCase() === 'auto');
  const pickedAgent = exactMatch || unbound || preferAuto || pool[0] || { key: 'auto' };

  const effectiveProfileId = pickedAgent.llm_profile_id ? Number(pickedAgent.llm_profile_id) : targetProfileId;
  const effectiveProfile = profiles.find((p) => Number(p.id) === effectiveProfileId) || chosenProfile;

  return {
    agentKey: pickedAgent.key || 'auto',
    llmProfileId: effectiveProfileId,
    modelLabel: effectiveProfile ? (effectiveProfile.model || effectiveProfile.name || `profile #${effectiveProfile.id}`) : 'ARTEX LLM',
  };
}

async function runArtexConversationTurn({
  artexUpstream,
  conversationId = null,
  llmProfileId = null,
  title = 'Nexus Program Intake',
  prompt,
  pollIntervalMs = 600,
  pollTimeoutMs = 45_000,
}) {
  if (!artexUpstream || !artexUpstream.configured()) {
    return { ok: false, error: 'ARTEX_UNCONFIGURED', detail: 'ARTEX_URL / ARTEX_TOKEN not configured' };
  }
  if (typeof artexUpstream.createConversation !== 'function') {
    return { ok: false, error: 'ARTEX_CONVERSATION_UNSUPPORTED', detail: 'ARTEX client lacks conversation methods' };
  }

  const resolved = await resolveArtexAgentForProfile(artexUpstream, llmProfileId);
  let convId = conversationId ? String(conversationId).trim() : '';
  let cursor = 0;

  if (!convId) {
    const created = await artexUpstream.createConversation({
      agentKey: resolved.agentKey,
      title: String(title || 'Nexus Program Intake').slice(0, 160),
      llmProfileId: resolved.llmProfileId,
      targetGate: false,
    });
    if (!created.ok) {
      return { ok: false, error: created.error || 'CONV_CREATE_FAILED', detail: created.detail || 'Could not create ARTEX conversation' };
    }
    const obj = created.data && (created.data.conversation || created.data);
    convId = obj && obj.id ? String(obj.id) : '';
    if (!convId) {
      return { ok: false, error: 'CONV_NO_ID', detail: 'ARTEX conversation response had no id' };
    }
  } else {
    const existing = await artexUpstream.conversationMessages(convId, { limit: 10 });
    if (existing.ok && existing.data && Number.isFinite(Number(existing.data.cursor))) {
      cursor = Number(existing.data.cursor);
    } else if (!existing.ok && existing.status === 404) {
      /* Conversation was deleted on ARTEX; recreate transparently */
      return runArtexConversationTurn({
        artexUpstream,
        conversationId: null,
        llmProfileId,
        title,
        prompt,
        pollIntervalMs,
        pollTimeoutMs,
      });
    }
  }

  const sent = await artexUpstream.sendConversationMessage(convId, prompt);
  if (!sent.ok) {
    return { ok: false, error: sent.error || 'CONV_SEND_FAILED', detail: sent.detail || 'Could not send prompt to ARTEX', conversationId: convId };
  }

  /* Poll until the turn finishes running */
  const deadline = Date.now() + Math.max(5000, Math.min(120_000, Number(pollTimeoutMs) || 45_000));
  const collected = [];
  let sawAssistant = false;

  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, Math.max(150, Number(pollIntervalMs) || 600)));
    const polled = await artexUpstream.conversationMessages(convId, { since: cursor });
    if (!polled.ok) continue;
    const data = polled.data || {};
    const items = Array.isArray(data.items) ? data.items : [];
    for (const item of items) {
      collected.push(item);
      const kind = String(item.kind || '').toLowerCase();
      if (kind === 'text' || kind === 'result' || kind === 'assistant') sawAssistant = true;
    }
    if (Number.isFinite(Number(data.cursor)) && Number(data.cursor) > cursor) {
      cursor = Number(data.cursor);
    }
    if (data.running === false && (sawAssistant || collected.length > 0)) break;
  }

  /* Pick the last non-user assistant text/result item and hydrate its full detail */
  const assistantItems = collected.filter((it) => {
    const kind = String(it.kind || '').toLowerCase();
    return kind === 'text' || kind === 'result' || kind === 'assistant';
  });
  const lastErr = assistantItems.find((it) => it.is_error || it.isError);
  const best = [...assistantItems].reverse().find((it) => !it.is_error && !it.isError) || assistantItems[assistantItems.length - 1];

  if (!best) {
    return {
      ok: false,
      error: 'ARTEX_TIMEOUT',
      detail: 'ARTEX LLM did not return a reply before the timeout',
      conversationId: convId,
      model: resolved.modelLabel,
    };
  }

  let fullText = String(best.detail || best.content || best.summary || '').trim();
  const seq = best.seq ?? best.id;
  if (seq !== undefined && seq !== null && typeof artexUpstream.conversationMessageDetail === 'function') {
    const det = await artexUpstream.conversationMessageDetail(convId, seq);
    if (det.ok && det.data && typeof det.data.detail === 'string' && det.data.detail.trim()) {
      fullText = det.data.detail.trim();
    }
  }

  if (lastErr && !fullText) {
    return {
      ok: false,
      error: 'ARTEX_LLM_ERROR',
      detail: redactor.scrub(String(lastErr.detail || lastErr.summary || 'LLM error')).slice(0, 300),
      conversationId: convId,
      model: resolved.modelLabel,
    };
  }

  return {
    ok: true,
    conversationId: convId,
    agentKey: resolved.agentKey,
    llmProfileId: resolved.llmProfileId,
    model: resolved.modelLabel,
    replyRaw: redactor.scrub(fullText).slice(0, 24_000),
  };
}

/* ------------------------------------------- main chat orchestrator */

async function chatWithArtexIntake({
  artexUpstream = null,
  url = '',
  text = '',
  message = '',
  conversationId = null,
  llmProfileId = null,
  previousRecommendation = null,
  assertPublicHost = null,
  fetchImpl = global.fetch,
  pollIntervalMs = 600,
  pollTimeoutMs = 45_000,
} = {}) {
  const explicitUrl = String(url || '').trim();
  const rawMessage = String(message || '').trim();
  const rawText = String(text || '').trim();
  const detectedUrl = explicitUrl || extractUrlFromText(rawMessage);

  let fetched = null;
  let fetchError = null;
  if (detectedUrl) {
    const res = await fetchProgramUrl(detectedUrl, { assertPublicHost, fetchImpl });
    if (res.ok) {
      fetched = res;
    } else {
      fetchError = res;
      if (!rawText && !previousRecommendation && res.error === 'SSRF_BLOCKED') {
        return { ok: false, status: 403, error: res.error, detail: res.detail };
      }
      if (!rawText && !previousRecommendation && (res.error === 'HTTPS_REQUIRED' || res.error === 'INVALID_URL' || res.error === 'CREDENTIALS_FORBIDDEN')) {
        return { ok: false, status: 400, error: res.error, detail: res.detail };
      }
    }
  }

  const effectiveText = rawText || fetched?.policyText || '';

  /* If URL failed due to private program / CAPTCHA and operator gave no text yet,
     return a clear conversational prompt asking them to paste the scope text. */
  if (fetchError && !effectiveText && !previousRecommendation) {
    return {
      ok: true,
      mode: 'needs-paste',
      model: null,
      conversationId: conversationId || null,
      fetched: { ok: false, url: detectedUrl, error: fetchError.error, detail: fetchError.detail, needsPaste: Boolean(fetchError.needsPaste) },
      reply: fetchError.detail,
      recommendation: null,
      profile: null,
    };
  }

  if (!effectiveText && !previousRecommendation && !rawMessage) {
    return {
      ok: false,
      status: 400,
      error: 'INPUT_REQUIRED',
      detail: 'Drop any bug bounty program URL (HackerOne, YesWeHack, Bugcrowd, Intigriti, Immunefi, etc.), paste scope/policy text, or ask a question.',
    };
  }

  const detectedPlatform = parsePlatformProgramUrl(detectedUrl)?.platform || '';
  const { recommendation: baseline, profile } = previousRecommendation && !effectiveText
    ? { recommendation: previousRecommendation, profile: null }
    : buildDeterministicRecommendation({
      text: effectiveText || rawMessage,
      sourceUrl: fetched?.sourceUrl || detectedUrl || previousRecommendation?.sourceUrl || '',
      platform: fetched?.platform || (detectedPlatform && detectedPlatform !== 'custom' ? detectedPlatform : previousRecommendation?.platform || detectedPlatform || 'custom'),
      structured: fetched?.structured || null,
    });

  const prompt = buildIntakePrompt({
    message: rawMessage || (detectedUrl ? `Analyze this program scope from ${detectedUrl}, pick suitable Nexus scan & ARTEX settings, and ensure all out-of-scope assets/classes are excluded.` : 'Analyze this program policy and recommend Nexus scan & ARTEX settings with out-of-scope exclusions.'),
    url: detectedUrl,
    fetched,
    baseline,
    previousRecommendation: previousRecommendation && !effectiveText ? previousRecommendation : null,
  });

  const llmTurn = await runArtexConversationTurn({
    artexUpstream,
    conversationId,
    llmProfileId,
    title: `Intake: ${baseline.programName || 'Program'}`,
    prompt,
    pollIntervalMs,
    pollTimeoutMs,
  });

  let finalRec = baseline;
  let reply = '';
  let mode = 'fallback';
  let model = 'deterministic-parser';
  let activeConvId = conversationId || null;
  let llmNote = null;

  if (llmTurn.ok) {
    mode = 'artex-llm';
    model = llmTurn.model || 'ARTEX LLM';
    activeConvId = llmTurn.conversationId;
    const patch = extractJsonBlock(llmTurn.replyRaw);
    finalRec = mergeRecommendations(baseline, patch);
    reply = stripJsonBlockForDisplay(llmTurn.replyRaw);
  } else {
    llmNote = `${llmTurn.error}: ${llmTurn.detail}`;
    const inCount = finalRec.inScope.assets.length;
    const outCount = finalRec.outOfScope.hosts.length + finalRec.outOfScope.paths.length;
    reply = [
      `Parsed **${finalRec.programName}** (${finalRec.platform}) using Nexus deterministic parser (ARTEX LLM unavailable: ${llmTurn.detail}).`,
      `- Primary target: ${finalRec.scanSettings.target || '(none detected)'} · ${inCount} in-scope asset(s)`,
      `- Out-of-scope excluded: ${outCount} host/path rule(s)${finalRec.outOfScope.hosts.length ? ` (${finalRec.outOfScope.hosts.slice(0, 6).join(', ')})` : ''} · ${finalRec.outOfScope.classes.length} excluded class(es)`,
      `- Scan settings: ${finalRec.scanSettings.rateLimit} req/s · ${finalRec.scanSettings.maxEndpoints} max endpoints · ${finalRec.scanSettings.timeoutMinutes} min · exclude tags: ${finalRec.scanSettings.excludeTags}`,
      `- ARTEX settings: focus=${finalRec.artexSettings.focus} · timeout=${Math.round(finalRec.artexSettings.timeoutSeconds / 3600)}h`,
    ].join('\n');
  }

  /* Keep profile in sync with merged recommendation */
  const syncedProfile = profile || buildDeterministicRecommendation({
    text: effectiveText || finalRec.artexSettings.goalAddendum,
    name: finalRec.programName,
    sourceUrl: finalRec.sourceUrl,
    platform: finalRec.platform,
  }).profile;

  if (syncedProfile) {
    syncedProfile.name = finalRec.programName;
    syncedProfile.slug = finalRec.slug;
    syncedProfile.platform = finalRec.platform;
    syncedProfile.sourceUrl = finalRec.sourceUrl;
    syncedProfile.outOfScope = finalRec.outOfScope;
    syncedProfile.artexSettings = finalRec.artexSettings;
    syncedProfile.assets = syncedProfile.assets || { assets: [], references: [], primaryAsset: '' };
    syncedProfile.assets.primaryAsset = normHost(finalRec.scanSettings.target || finalRec.inScope.primaryTarget);
    syncedProfile.assets.assets = finalRec.inScope.assets.map((a) => ({ host: a.identifier, type: a.type }));
    syncedProfile.config = syncedProfile.config || {};
    syncedProfile.config.scanOptions = {
      ...(syncedProfile.config.scanOptions || {}),
      rateLimit: finalRec.scanSettings.rateLimit,
      maxEndpoints: finalRec.scanSettings.maxEndpoints,
      timeoutMinutes: finalRec.scanSettings.timeoutMinutes,
      includeTags: finalRec.scanSettings.includeTags,
      excludeTags: finalRec.scanSettings.excludeTags,
      libraryStage: finalRec.scanSettings.libraryStage,
      libraryIntrusive: finalRec.scanSettings.libraryIntrusive,
      libraryBudget: finalRec.scanSettings.libraryBudget,
      libraryClasses: finalRec.scanSettings.libraryClasses,
      cveYears: finalRec.scanSettings.cveYears,
      cveKevOnly: finalRec.scanSettings.cveKevOnly,
      cveFamily: finalRec.scanSettings.cveFamily,
      cveMaxFamilies: finalRec.scanSettings.cveMaxFamilies,
      scriptStage: finalRec.scanSettings.scriptStage,
      scriptBudget: finalRec.scanSettings.scriptBudget,
      activeProbe: finalRec.scanSettings.activeProbe,
      jsMine: finalRec.scanSettings.jsMine,
    };
    syncedProfile.config.libraryScripts = finalRec.scanSettings.libraryScripts;
    syncedProfile.config.blockedTemplates = finalRec.scanSettings.blockedScripts || [];
    syncedProfile.config.libraryCount = finalRec.scanSettings.libraryScripts.length;
  }

  return {
    ok: true,
    mode,
    model,
    llmNote,
    conversationId: activeConvId,
    fetched: fetched
      ? { ok: true, url: fetched.sourceUrl, fetchedFrom: fetched.fetchedFrom, platform: fetched.platform, note: fetched.fetchNote }
      : (fetchError ? { ok: false, url: detectedUrl, error: fetchError.error, detail: fetchError.detail, needsPaste: Boolean(fetchError.needsPaste) } : null),
    reply,
    recommendation: finalRec,
    profile: syncedProfile,
    policyText: effectiveText ? effectiveText.slice(0, 60_000) : '',
  };
}

module.exports = {
  buildIntakePrompt,
  extractJsonBlock,
  stripJsonBlockForDisplay,
  mergeRecommendations,
  resolveArtexAgentForProfile,
  runArtexConversationTurn,
  chatWithArtexIntake,
};
