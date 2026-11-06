'use strict';
/**
 * config/burp.json must agree with the tool names lib/burp.js actually calls.
 *
 * The file is what the UI renders when Burp is offline, so a drift between the
 * two would show one tool name and call another. Cheap check, real failure mode.
 */

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert');
const { TOOLS } = require('../lib/burp');

const CONFIG = path.join(__dirname, '..', 'config', 'burp.json');

let passed = 0;
let failed = 0;

function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name} -> ${err.message}`);
  }
}

const raw = fs.readFileSync(CONFIG, 'utf8');
const cfg = JSON.parse(raw);

check('config/burp.json parses and carries an endpoint', () => {
  assert.ok(cfg.url, 'url missing');
  assert.ok(cfg.mcpServers?.burp?.url, 'mcpServers.burp.url missing');
});

check('every shipped feature maps to the constants in lib/burp.js', () => {
  for (const [feature, entry] of Object.entries(cfg.features || {})) {
    assert.ok(TOOLS[feature], `lib/burp.js has no TOOLS.${feature}`);
    for (const [role, name] of Object.entries(entry.tools || {})) {
      assert.equal(name, TOOLS[feature][role], `${feature}.${role}: config says ${name}, code says ${TOOLS[feature][role]}`);
    }
  }
});

check('the three console features are present', () => {
  for (const feature of ['proxy', 'repeater', 'intruder']) {
    assert.ok(cfg.features?.[feature], `missing feature: ${feature}`);
  }
  assert.equal(cfg.features.intruder.tools.send, 'send_to_intruder');
});

check('no tool name drifts from the snake_case derivation', () => {
  for (const group of Object.values(cfg.features)) {
    for (const name of Object.values(group.tools || {})) {
      assert.match(name, /^[a-z0-9]+(_[a-z0-9]+)*$/, `${name} is not lower_snake_case`);
    }
  }
});

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
