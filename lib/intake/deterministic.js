'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — Deterministic Policy & Prose Parser
 * Extracted from lib/program-intake-llm.js (Phase 3A).
 */

const programPolicy = require('../program-policy');
const {
  PLATFORM_HOSTS,
  unique,
  clampInt,
  normHost,
  isValidHostOrWildcard,
  isValidCidr,
  resolveScopePrecedence,
  filterScriptsAndCve,
} = require('./scope-filter');
const {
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

/* ------------------------------------------- deterministic baseline parse */

function extractProseOutOfScopeHosts(text) {
  const src = String(text || '');
  const hosts = [];
  const paths = [];
  const cidrs = [];
  /* Find an "Out of Scope" / "Excluded" block */
  const sectionRe = /(?:out[\s-]*of[\s-]*scope|excluded\s+(?:assets?|domains?|hosts?|targets?)|non[-\s]*eligible\s+assets?)[:\s]*([\s\S]{10,2500}?)(?=\n\s*(?:in[\s-]*scope|qualifying|program\s+rules|rules\s+of\s+engagement|reporting|rewards?|bounty\s+table|$))/gi;
  for (const m of src.matchAll(sectionRe)) {
    const block = m[1];
    const extracted = extractHostsAndPathsFromItem(block);
    hosts.push(...extracted.hosts);
    paths.push(...extracted.paths);
    cidrs.push(...extracted.cidrs);
  }
  /* Also single-line explicit exclusions: "exclude foo.example.com" / "do not test bar.example.com" */
  const lineRe = /(?:exclude|do\s+not\s+test|out\s+of\s+scope|never\s+touch)\s+([^\r\n]{3,160})/gi;
  for (const m of src.matchAll(lineRe)) {
    const extracted = extractHostsAndPathsFromItem(m[1]);
    hosts.push(...extracted.hosts);
    paths.push(...extracted.paths);
    cidrs.push(...extracted.cidrs);
  }
  return { hosts: unique(hosts), paths: unique(paths), cidrs: unique(cidrs) };
}

function extractProseInScopeAssets(text) {
  const src = String(text || '');
  const assets = [];
  const seen = new Set();
  const add = (identifier, type) => {
    const key = `${type}|${identifier.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    assets.push({ identifier, type, bounty: true, instruction: '' });
  };

  /* Prefer explicit "In Scope" block when present, otherwise inspect lines before "Out of Scope" */
  const inSectionMatch = /(?:in[\s-]*scope(?:\s+(?:assets?|targets?|domains?))?)[:\s]*([\s\S]{5,4000}?)(?=\n\s*(?:out[\s-]*of[\s-]*scope|excluded|non[-\s]*qualifying|program\s+rules|rules\s+of\s+engagement|reporting|$))/i.exec(src);
  const block = inSectionMatch
    ? inSectionMatch[1]
    : src.split(/\n\s*(?:out[\s-]*of[\s-]*scope|excluded\s+(?:assets?|domains?|hosts?))/i)[0];

  const urlMatches = block.match(/https?:\/\/[^\s,;)"'`]+/gi) || [];
  for (const raw of urlMatches) {
    const clean = raw.replace(/[.,;]+$/, '');
    try {
      const u = new URL(clean);
      const h = u.hostname.toLowerCase();
      if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h)) {
        add(clean, 'URL');
      }
    } catch (_) { /* skip */ }
  }
  const wildcardRe = /(?:^|[\s,;("'`-])(\*\.[a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi;
  for (const m of block.matchAll(wildcardRe)) {
    const h = m[1].toLowerCase();
    if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, ''))) {
      add(h, 'WILDCARD');
    }
  }
  const hostRe = /\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b/gi;
  for (const m of block.matchAll(hostRe)) {
    const h = m[1].toLowerCase();
    if (seen.has(`WILDCARD|*.${h}`)) continue;
    if (assets.some((a) => a.type === 'URL' && normHost(a.identifier) === h)) continue;
    if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h)) {
      add(h, 'DOMAIN');
    }
  }
  return assets;
}

function extractProseCustomHeaders(text) {
  const found = [];
  const headerRe = /\b(X-(?:YesWeHack|Bug-?Bounty|BugCrowd|HackerOne|Intigriti|Researcher|Scanner|Security)[A-Za-z0-9-]{0,30})\s*:\s*([^\r\n,;]{1,80})/gi;
  for (const m of String(text || '').matchAll(headerRe)) {
    const val = m[2].trim().replace(/\s+on\s+all\s+requests?\.?$/i, '').replace(/\.$/, '').trim();
    if (val) found.push(`${m[1]}: ${val}`);
  }
  return unique(found).slice(0, 6);
}

function buildDeterministicRecommendation({ text = '', name = '', sourceUrl = '', platform = 'custom', structured = null } = {}) {
  const fullText = String(text || structured?.policyText || '').trim();
  const paddedText = fullText.length >= 120
    ? fullText
    : `${fullText}\nProgram Rules: Do not perform DoS, social engineering, or test out-of-scope assets. Follow responsible disclosure and report format.`.trim();

  const parsed = programPolicy.parse(paddedText, {
    name: name || structured?.programName || undefined,
    slug: structured?.slug || undefined,
  });
  const profile = parsed.ok ? parsed.profile : null;

  /* In-scope assets */
  const assets = [];
  if (structured && Array.isArray(structured.inScopeAssets) && structured.inScopeAssets.length) {
    for (const a of structured.inScopeAssets) {
      assets.push({
        identifier: a.identifier,
        type: a.type,
        bounty: a.bounty !== false,
        instruction: a.instruction || '',
      });
    }
  } else {
    const proseAssets = extractProseInScopeAssets(fullText);
    if (proseAssets.length) {
      assets.push(...proseAssets);
    } else if (profile && Array.isArray(profile.assets?.assets)) {
      for (const row of profile.assets.assets) {
        if (row && row.host && !PLATFORM_HOSTS.has(row.host)) {
          assets.push({ identifier: row.host, type: 'DOMAIN', bounty: true, instruction: '' });
        }
      }
    }
  }

  /* Out-of-scope hosts/paths/cidrs */
  const proseOut = extractProseOutOfScopeHosts(fullText);
  const outHosts = unique([
    ...(structured?.outOfScope?.hosts || []),
    ...proseOut.hosts,
  ]).filter(isValidHostOrWildcard);
  const outPaths = unique([
    ...(structured?.outOfScope?.paths || []),
    ...proseOut.paths,
  ]).slice(0, 50);
  const outCidrs = unique([
    ...(structured?.outOfScope?.cidrs || []),
    ...proseOut.cidrs,
  ]).filter(isValidCidr);
  const outNotes = unique([
    ...(structured?.outOfScope?.notes || []),
    ...(structured?.nonQualifying || []),
  ]).slice(0, 30);

  /* Resolve specific in-scope hosts vs parent wildcard exclusions (e.g. m.dana.id vs *.dana.id) */
  const resolvedScope = resolveScopePrecedence(assets, outHosts);
  const filteredAssets = resolvedScope.keptAssets;
  const effectiveOutHosts = resolvedScope.effectiveOutHosts;
  const shadowedWildcards = resolvedScope.shadowedWildcards;
  if (shadowedWildcards.length) {
    const inHostList = filteredAssets
      .filter((a) => ['DOMAIN', 'URL'].includes(a.type))
      .map((a) => normHost(a.identifier));
    outNotes.unshift(
      `${shadowedWildcards.join(', ')} excluded for all OTHER subdomains — only explicitly named in-scope hosts (${unique(inHostList).join(', ')}) are permitted via exact-host allowlist.`,
    );
  }

  const scannableAssets = filteredAssets.filter((a) => ['URL', 'WILDCARD', 'DOMAIN', 'IP_ADDRESS', 'CIDR'].includes(a.type));
  const leadingWildcardAsset = scannableAssets.find((a) => a.type === 'WILDCARD' && extractLeadingWildcardRoot(a.identifier));
  const hasWildcard = !resolvedScope.forceExactHostOnly && scannableAssets.some((a) => a.type === 'WILDCARD' || String(a.identifier).includes('*'));
  const concreteAsset = scannableAssets.find((a) => (a.type === 'DOMAIN' || a.type === 'URL') && isConcreteHostname(a.identifier));
  /* Prefer a broad leading wildcard (e.g. *.acme.com) when it covers concrete assets;
     never derive an unauthorized bare apex from a mid-label glob like swiss-backup*.infomaniak.com. */
  const coversConcrete = leadingWildcardAsset && concreteAsset
    && hostWithinScopeHost(concreteAsset.identifier, extractLeadingWildcardRoot(leadingWildcardAsset.identifier));
  const firstScannable = (!resolvedScope.forceExactHostOnly && coversConcrete && leadingWildcardAsset)
    || concreteAsset
    || (!resolvedScope.forceExactHostOnly && leadingWildcardAsset)
    || scannableAssets[0];

  let primaryTarget = '';
  if (firstScannable) {
    if (firstScannable.type === 'WILDCARD') {
      primaryTarget = extractLeadingWildcardRoot(firstScannable.identifier) || '';
    } else if (firstScannable.type === 'URL') {
      primaryTarget = toConcreteSeedUrl(firstScannable.identifier) || normHost(firstScannable.identifier);
    } else if (isConcreteHostname(firstScannable.identifier)) {
      primaryTarget = normHost(firstScannable.identifier);
    }
  } else if (profile?.assets?.primaryAsset && !resolvedScope.hostIsExcluded(profile.assets.primaryAsset) && isConcreteHostname(profile.assets.primaryAsset)) {
    primaryTarget = profile.assets.primaryAsset;
  }

  const aligned = alignTargetAndSeeds(primaryTarget, scannableAssets, [], {
    forceExactHostOnly: resolvedScope.forceExactHostOnly,
    hostIsExcluded: resolvedScope.hostIsExcluded,
  });
  primaryTarget = aligned.target || primaryTarget;
  const seedUrls = aligned.seedUrls.slice(0, 20);

  const scanOpts = profile?.config?.scanOptions || {};

  let rateLimit = clampInt(structured?.maxRequestsPerSecond || scanOpts.rateLimit || 10, 10, 1, 150);
  const reqRateMatch = /(?:max(?:imum)?|limit(?:\s+of)?|no\s+more\s+than)\s*(\d{1,3})\s*(?:req(?:uests?)?\/s|rps|requests?\s+per\s+second)/i.exec(fullText);
  if (reqRateMatch) {
    rateLimit = Math.min(rateLimit, clampInt(reqRateMatch[1], rateLimit, 1, 150));
  }

  const exactHostOnly = resolvedScope.forceExactHostOnly || (!hasWildcard && scannableAssets.length > 0 && scannableAssets.every((a) => a.type === 'DOMAIN' || a.type === 'URL'));
  const exclusionIds = (profile?.exclusions || []).map((e) => e.id);
  const prohibitionLabels = (profile?.prohibitions || []).map((p) => p.label);

  /* Pick ARTEX focus based on program emphasis */
  let artexFocus = 'gaps';
  if (/\b(?:idor|bola|bfla|access\s+control|privilege\s+escalation|multi-tenant|account\s+takeover|oauth|2fa|authentication)\b/i.test(fullText)) {
    artexFocus = 'auth-bola';
  } else if (/\b(?:business\s+logic|payment|checkout|race\s+condition|workflow|chain)\b/i.test(fullText) && !/business\s+logic\s+errors?\s+.*out\s+of\s+scope/i.test(fullText)) {
    artexFocus = 'business-logic';
  }

  const filteredScriptsCve = filterScriptsAndCve({
    outOfScopeClasses: exclusionIds,
    prohibitions: profile?.prohibitions || [],
    artexFocus,
    fullText,
  });

  const customHeaders = unique([
    ...(structured?.customHeaders || []),
    ...extractProseCustomHeaders(fullText),
  ]).slice(0, 6);

  const constraints = [];
  if (effectiveOutHosts.length) constraints.push(`STRICTLY OUT OF SCOPE HOSTS (NEVER TOUCH): ${effectiveOutHosts.join(', ')}`);
  if (shadowedWildcards.length) constraints.push(`EXACT-HOST-ONLY: ${shadowedWildcards.join(', ')} is out of scope EXCEPT explicitly named in-scope hosts (${seedUrls.join(', ')})`);
  if (outPaths.length) constraints.push(`STRICTLY OUT OF SCOPE PATHS (NEVER TOUCH): ${outPaths.join(', ')}`);
  if (outCidrs.length) constraints.push(`STRICTLY OUT OF SCOPE CIDRS: ${outCidrs.join(', ')}`);
  if (prohibitionLabels.length) constraints.push(`Program prohibitions: ${prohibitionLabels.join('; ')}`);
  if (exclusionIds.length) constraints.push(`Excluded vulnerability classes (do not report): ${exclusionIds.join(', ')}`);
  if (customHeaders.length) constraints.push(`Required program headers: ${customHeaders.join('; ')}`);
  constraints.push(`Rate ceiling: stay at or below ${rateLimit} req/s.`);

  const programName = name || structured?.programName || profile?.name || 'Program';
  const slug = programPolicy.slugify(structured?.slug || programName);

  const recommendation = {
    programName,
    slug,
    platform: structured?.platform || platform || 'custom',
    sourceUrl: sourceUrl || structured?.sourceUrl || '',
    inScope: {
      primaryTarget,
      wildcardScope: hasWildcard,
      exactHostOnly,
      assets: filteredAssets,
      seedUrls,
    },
    outOfScope: {
      hosts: effectiveOutHosts,
      shadowedWildcards,
      paths: outPaths,
      cidrs: outCidrs,
      classes: exclusionIds,
      notes: unique(outNotes).slice(0, 35),
    },
    scanSettings: {
      target: primaryTarget,
      wildcard: hasWildcard,
      scopeExact: exactHostOnly,
      seedUrls,
      rateLimit,
      maxEndpoints: clampInt(scanOpts.maxEndpoints, 60, 10, 500),
      timeoutMinutes: clampInt(scanOpts.timeoutMinutes, 45, 5, 180),
      depth: exactHostOnly ? 2 : 2,
      severity: 'critical,high',
      includeTags: String(scanOpts.includeTags || ''),
      excludeTags: String(scanOpts.excludeTags || 'intrusive,dos'),
      libraryStage: scanOpts.libraryStage !== false,
      libraryIntrusive: false,
      libraryBudget: clampInt(scanOpts.libraryBudget, 1200, 50, 5000),
      libraryScripts: filteredScriptsCve.libraryScripts,
      blockedScripts: filteredScriptsCve.blockedScripts,
      libraryClasses: filteredScriptsCve.libraryClasses,
      cveYears: filteredScriptsCve.cveYears,
      cveKevOnly: filteredScriptsCve.cveKevOnly,
      cveFamily: filteredScriptsCve.cveFamily,
      cveMaxFamilies: filteredScriptsCve.cveMaxFamilies,
      scriptStage: Boolean(scanOpts.scriptStage),
      scriptBudget: clampInt(scanOpts.scriptBudget, 400, 20, 5000),
      activeProbe: false,
      jsMine: true,
      customHeaders,
    },
    artexSettings: {
      focus: artexFocus,
      timeoutSeconds: 7200,
      constraints,
      goalAddendum: `Program: ${programName} (${structured?.platform || platform}). ${constraints.join(' | ')}`,
    },
  };

  if (profile) {
    profile.name = programName;
    profile.slug = slug;
    profile.platform = recommendation.platform;
    profile.sourceUrl = recommendation.sourceUrl;
    profile.outOfScope = recommendation.outOfScope;
    profile.artexSettings = recommendation.artexSettings;
    profile.config = profile.config || {};
    profile.config.libraryScripts = recommendation.scanSettings.libraryScripts;
    profile.config.libraryCount = recommendation.scanSettings.libraryScripts.length;
  }

  return { recommendation, profile };
}

module.exports = {
  extractProseOutOfScopeHosts,
  extractProseInScopeAssets,
  extractProseCustomHeaders,
  buildDeterministicRecommendation,
};
