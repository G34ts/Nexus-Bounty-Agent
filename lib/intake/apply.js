'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — Scope & Profile Application
 * Extracted from lib/program-intake-llm.js (Phase 3A).
 */

const fs = require('node:fs');
const path = require('node:path');
const programPolicy = require('../program-policy');
const {
  DEFAULT_SCOPE_FILE,
  PLATFORM_HOSTS,
  DEFAULT_PROTECTED_OUT_OF_SCOPE,
  unique,
  normHost,
  isValidHostOrWildcard,
  ruleMatchesHost,
  resolveScopePrecedence,
} = require('./scope-filter');
const { buildDeterministicRecommendation } = require('./deterministic');
const { mergeRecommendations } = require('./artex-turn');

/* ------------------------------------------- apply recommendation safely */

function persistOutOfScopeToScopeJson(hostsToAdd = [], scopeFilePath = DEFAULT_SCOPE_FILE, inScopeHosts = []) {
  const safeInHosts = unique(
    (Array.isArray(inScopeHosts) ? inScopeHosts : [])
      .map((h) => normHost(h))
      .filter((h) => h && !PLATFORM_HOSTS.has(h)),
  );
  const blocksInScope = (rule) => safeInHosts.some((inHost) => ruleMatchesHost(rule, inHost));
  const protectedSet = new Set(DEFAULT_PROTECTED_OUT_OF_SCOPE.map((x) => x.toLowerCase()));

  const cleanAdd = unique(
    (Array.isArray(hostsToAdd) ? hostsToAdd : [])
      .map((h) => String(h || '').trim().toLowerCase().replace(/\.$/, ''))
      .filter((h) => isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, '')) && !blocksInScope(h)),
  );

  let current = {
    _comment: "Authoritative scope policy. Edit before every engagement. '*.suffix' = suffix match, 'host' = host or subdomain, '*' = block everything (fail closed).",
    outOfScope: [...DEFAULT_PROTECTED_OUT_OF_SCOPE],
    blockedCidrs: [],
    privateAllowlist: [],
  };
  try {
    if (fs.existsSync(scopeFilePath)) {
      const parsed = JSON.parse(fs.readFileSync(scopeFilePath, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        current = {
          ...parsed,
          outOfScope: Array.isArray(parsed.outOfScope) ? parsed.outOfScope : [...DEFAULT_PROTECTED_OUT_OF_SCOPE],
        };
      }
    }
  } catch (_) { /* keep safe defaults */ }

  /* Prune any non-default stale rule (e.g. a previously saved '*.dana.id') that
     would block an explicitly in-scope host of the active engagement. Built-in
     protected entries (*.gov, *.mil, localhost, etc.) are NEVER removed. */
  const pruned = [];
  if (safeInHosts.length) {
    current.outOfScope = current.outOfScope.filter((entry) => {
      const lower = String(entry || '').trim().toLowerCase();
      if (protectedSet.has(lower)) return true;
      if (blocksInScope(lower)) {
        pruned.push(entry);
        return false;
      }
      return true;
    });
  }

  const existingSet = new Set(current.outOfScope.map((x) => String(x).toLowerCase()));
  const added = [];
  for (const h of cleanAdd) {
    if (!existingSet.has(h)) {
      current.outOfScope.push(h);
      existingSet.add(h);
      added.push(h);
    }
  }

  if (added.length > 0 || pruned.length > 0) {
    fs.mkdirSync(path.dirname(scopeFilePath), { recursive: true });
    const tmp = `${scopeFilePath}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(current, null, 2)}\n`, 'utf8');
    fs.renameSync(tmp, scopeFilePath);
  }

  return {
    added,
    pruned,
    total: current.outOfScope.length,
    outOfScope: current.outOfScope,
  };
}

function applyProgramRecommendation({
  recommendation,
  profile = null,
  scopeTargets,
  programPolicyModule = programPolicy,
  scopeFilePath = DEFAULT_SCOPE_FILE,
  store = null,
  enforceImportedScope = true,
  persistOutOfScope = true,
  saveProgram = true,
} = {}) {
  if (!recommendation || typeof recommendation !== 'object') {
    return { ok: false, status: 400, error: 'MISSING_RECOMMENDATION', detail: 'No program recommendation to apply' };
  }

  const safeRec = mergeRecommendations(
    buildDeterministicRecommendation({
      name: recommendation.programName || 'Program',
      sourceUrl: recommendation.sourceUrl || '',
      platform: recommendation.platform || 'custom',
    }).recommendation,
    recommendation,
  );

  /* 1. Persist out-of-scope hosts/wildcards into config/scope.json (hot-reloaded by server.js!)
     Pass in-scope hosts so no shadowing wildcard (e.g. '*.dana.id' when 'm.dana.id' is in scope)
     is ever written to config/scope.json, and any stale shadowing rule is pruned. */
  const inScopeHostList = unique([
    safeRec.scanSettings.target,
    safeRec.inScope.primaryTarget,
    ...(safeRec.inScope.assets || [])
      .filter((a) => ['DOMAIN', 'URL', 'WILDCARD'].includes(a.type))
      .map((a) => String(a.identifier || '').replace(/^\*\./, '')),
  ].map(normHost).filter(Boolean));

  let oosResult = { added: [], pruned: [], total: 0, outOfScope: [] };
  if (persistOutOfScope && (safeRec.outOfScope.hosts.length || inScopeHostList.length)) {
    oosResult = persistOutOfScopeToScopeJson(safeRec.outOfScope.hosts, scopeFilePath, inScopeHostList);
  }

  /* 2. Persist in-scope assets into config/scope-targets.json and enforce */
  let scopeEnforced = false;
  let inScopeCount = 0;
  let importedEntries = [];
  if (enforceImportedScope && scopeTargets && Array.isArray(safeRec.inScope.assets) && safeRec.inScope.assets.length) {
    const entries = [];
    const seen = new Set();
    for (const a of safeRec.inScope.assets) {
      const res = scopeTargets.classify(a.identifier, a.type);
      if (!res.ok) continue;
      const entry = res.entry;
      const key = `${entry.type}|${entry.host}|${entry.path}|${entry.glob || ''}|${entry.pathGlob || ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      entry.bounty = a.bounty !== false;
      entry.severity = null;
      entry.instruction = String(a.instruction || '').slice(0, 500);
      entries.push(entry);
    }
    const scannable = entries.filter((e) => e.scannable);
    if (scannable.length) {
      const saved = scopeTargets.writeDoc({
        source: `${safeRec.platform}:${safeRec.slug}`,
        importedAt: new Date().toISOString(),
        enforced: true,
        entries,
      });
      scopeEnforced = Boolean(saved.enforced);
      inScopeCount = scannable.length;
      importedEntries = saved.entries;
    }
  }

  /* 3. Save program profile under config/programs/<slug>.json */
  let savedProgramSlug = safeRec.slug;
  if (saveProgram && programPolicyModule && typeof programPolicyModule.saveProfile === 'function') {
    const toSave = profile && typeof profile === 'object' ? { ...profile } : {
      version: 1,
      name: safeRec.programName,
      slug: safeRec.slug,
      generatedAt: new Date().toISOString(),
      assets: {
        assets: safeRec.inScope.assets.map((a) => ({ host: a.identifier, type: a.type })),
        references: [],
        primaryAsset: normHost(safeRec.scanSettings.target || safeRec.inScope.primaryTarget),
        testSite: null,
      },
      prohibitions: [],
      exclusions: safeRec.outOfScope.classes.map((id) => ({ id, label: id })),
      report: { sections: programPolicy.DEFAULT_SECTIONS.slice(), videoRequired: false, format: safeRec.platform },
      conflicts: [],
      warnings: [],
      plan: [],
      config: {
        scanOptions: safeRec.scanSettings,
        blockedTemplates: [],
        libraryScripts: safeRec.scanSettings.libraryScripts,
        libraryCount: safeRec.scanSettings.libraryScripts.length,
        reportGate: { excludedClasses: safeRec.outOfScope.classes, requirePoc: true, requireVideo: false, requiredSections: programPolicy.DEFAULT_SECTIONS.slice() },
        manualChecks: [],
      },
    };
    toSave.name = safeRec.programName;
    toSave.slug = safeRec.slug;
    toSave.platform = safeRec.platform;
    toSave.sourceUrl = safeRec.sourceUrl;
    toSave.outOfScope = safeRec.outOfScope;
    toSave.artexSettings = safeRec.artexSettings;
    const stored = programPolicyModule.saveProfile(toSave);
    if (stored && stored.ok) savedProgramSlug = stored.slug;
  }

  if (store && typeof store.audit === 'function') {
    try {
      store.audit('program.intake.applied', {
        slug: savedProgramSlug,
        platform: safeRec.platform,
        target: safeRec.scanSettings.target,
        inScopeCount,
        scopeEnforced,
        outOfScopeAdded: oosResult.added.length,
        artexFocus: safeRec.artexSettings.focus,
      });
    } catch (_) { /* best effort */ }
  }

  return {
    ok: true,
    applied: {
      programSlug: savedProgramSlug,
      programName: safeRec.programName,
      scopeEnforced,
      inScopeCount,
      importedEntries,
      outOfScopeAdded: oosResult.added,
      outOfScopePruned: oosResult.pruned || [],
      outOfScopeTotal: oosResult.total,
    },
    recommendation: safeRec,
    scanFormPatch: safeRec.scanSettings,
    artexPatch: {
      ...safeRec.artexSettings,
      programSlug: savedProgramSlug,
      programName: safeRec.programName,
      outOfScopeHosts: safeRec.outOfScope.hosts,
    },
  };
}

module.exports = {
  persistOutOfScopeToScopeJson,
  applyProgramRecommendation,
};
