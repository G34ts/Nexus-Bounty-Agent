'use strict';

/**
 * Tests for $0-token Attack Playbook & A->B Chain Hypothesis Generator.
 * Run: node tests/attack-playbooks-test.js
 */

const { generatePlaybooks } = require('../lib/attack-playbooks');

let passed = 0;
let failed = 0;
function check(name, cond, detail = '') {
  if (cond) { passed += 1; console.log(`  PASS  ${name}${detail ? ` (${detail})` : ''}`); }
  else { failed += 1; console.error(`  FAIL  ${name}${detail ? ` (${detail})` : ''}`); }
}

const oneDocBundle = {
  scan: { id: 'scan_onedoc_1', target: 'www.onedoc.ch' },
  program: {
    name: 'OneDoc',
    excludedClasses: ['open_redirect', 'clickjacking', 'graphql_introspection', 'ssrf'],
  },
  surface: {
    liveHosts: ['www.onedoc.ch', 'api.onedoc.ch', 'pro.onedoc.ch', 'telehealth.onedoc.ch'],
    endpoints: [
      'https://api.onedoc.ch/v1/appointments/123456',
      'https://api.onedoc.ch/v1/appointments/123456/reschedule',
      'https://pro.onedoc.ch/api/patients/9911',
      'https://telehealth.onedoc.ch/room/abc123def456',
      'https://api.onedoc.ch/v1/profile',
      'https://api.onedoc.ch/v1/receipts/export?token=secret1234567890abcdef',
    ],
    points: [
      { method: 'GET', url: 'https://api.onedoc.ch/v1/appointments', in: 'query', param: 'patient_id' },
      { method: 'PATCH', url: 'https://api.onedoc.ch/v1/profile', in: 'json', param: 'email' },
    ],
  },
  gaps: { untested: ['idor', 'bfla'] },
};

const out = generatePlaybooks(oneDocBundle);
check('generates multiple high-signal playbooks for OneDoc surface', out.playbooks.length >= 5, `count=${out.playbooks.length}`);
check('includes Cross-Account BOLA swap playbook with concrete ID endpoints',
  out.playbooks.some((p) => p.id === 'bola-cross-account-swap' && p.hint.includes('appointments/123456')),
);
check('includes Vertical BFLA portal boundary playbook targeting pro.onedoc.ch',
  out.playbooks.some((p) => p.id === 'vertical-bfla-portal-boundary' && p.hint.includes('pro.onedoc.ch')),
);
check('includes Room/Token isolation playbook targeting telehealth.onedoc.ch and respects open_redirect exclusion',
  out.playbooks.some((p) => p.id === 'room-token-isolation' && p.hint.includes('telehealth.onedoc.ch') && !p.hint.includes('OAuth state')),
);
check('includes Business Logic race/step-skip playbook for reschedule endpoint',
  out.playbooks.some((p) => p.id === 'bizlogic-race-state-skip' && p.hint.includes('reschedule')),
);
check('includes Mass Assignment playbook for PATCH /v1/profile',
  out.playbooks.some((p) => p.id === 'mass-assignment-hidden-fields' && p.hint.includes('/v1/profile')),
);
check('includes A->B exploit chain hypothesis',
  out.playbooks.some((p) => p.id === 'chain-a-to-b-id-leak-to-bola' && p.category === 'A->B Chain'),
);
check('filters out excluded ssrf export playbook cleanly',
  !out.playbooks.some((p) => p.id === 'export-pdf-ssrf-injection'),
);
check('redacts query tokens inside generated target URLs',
  out.playbooks.every((p) => !JSON.stringify(p).includes('secret1234567890abcdef')),
);

const emptyOut = generatePlaybooks({ scan: { id: 'scan_empty', target: 'shop.example' }, surface: {}, gaps: { untested: ['idor'] } });
check('falls back cleanly to surface-bootstrap playbook when endpoints are empty',
  emptyOut.playbooks.length === 1 && emptyOut.playbooks[0].id === 'js-route-mining-plus-auth-seed',
);

console.log(`\nAttack playbooks: ${passed} passed, ${failed} failed.`);
process.exit(failed ? 1 : 0);
