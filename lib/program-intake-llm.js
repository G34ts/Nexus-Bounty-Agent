'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX LLM-Assisted Program Intake (YesWeHack & general)
 * ---------------------------------------------------------------------------
 * Public barrel preserving 100% of existing exports after Phase 3A
 * modularization into lib/intake/*.
 */

const {
  isValidHostOrWildcard,
  resolveScopePrecedence,
  filterScriptsAndCve,
} = require('./intake/scope-filter');
const {
  parseYesWeHackUrl,
  extractUrlFromText,
  parseYesWeHackProgramJson,
} = require('./intake/yeswehack');
const {
  parsePlatformProgramUrl,
  parseBountyTargetsProgramJson,
  parseIntigritiProgramJson,
  parseHackerOneCsv,
  extractEmbeddedJsonPolicy,
  parseSecurityTxt,
} = require('./intake/platforms');
const { fetchProgramUrl } = require('./intake/fetch');
const { buildDeterministicRecommendation } = require('./intake/deterministic');
const {
  extractJsonBlock,
  mergeRecommendations,
  chatWithArtexIntake,
} = require('./intake/artex-turn');
const {
  persistOutOfScopeToScopeJson,
  applyProgramRecommendation,
} = require('./intake/apply');

module.exports = {
  parseYesWeHackUrl,
  parsePlatformProgramUrl,
  parseBountyTargetsProgramJson,
  parseIntigritiProgramJson,
  parseHackerOneCsv,
  extractEmbeddedJsonPolicy,
  parseSecurityTxt,
  extractUrlFromText,
  parseYesWeHackProgramJson,
  fetchProgramUrl,
  buildDeterministicRecommendation,
  extractJsonBlock,
  mergeRecommendations,
  chatWithArtexIntake,
  persistOutOfScopeToScopeJson,
  applyProgramRecommendation,
  isValidHostOrWildcard,
  resolveScopePrecedence,
  filterScriptsAndCve,
};
