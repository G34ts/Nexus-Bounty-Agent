'use strict';

/**
 * The intake form's three probe toggles have to survive normaliseScanOptions.
 *
 * They did not: public/app.js posted xssProof / paramMine / jsMine, the scan
 * route read none of them, and the probe stage ran with its own defaults. The
 * checkbox was there, the behaviour it promised was not. This test pins the
 * contract against the real function instead of a copy of it.
 *
 * server.js binds a port at load, so the test sets PORT=0 (ephemeral), points
 * the database at a scratch file and closes the listener when it is done.
 */

const path = require('node:path');
const os = require('node:os');

process.env.PORT = '0';
process.env.NEXUS_DB_PATH = path.join(os.tmpdir(), `nexus-options-${process.pid}.db`);

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const { normaliseScanOptions, server } = require('../server');

/* The three toggles the UI has always posted. */
const on = normaliseScanOptions({ xssProof: true, paramMine: true, jsMine: false });
check('no validation errors for the three toggles', on.errors.length === 0, on.errors.join('; '));
check('xssProof reaches options', on.options.xssProof === true);
check('paramMine reaches options', on.options.paramMine === true);
check('jsMine reaches options', on.options.jsMine === false);

/* Absent must keep the probe's own default: XSS proof off, param mining off,
   JS mining on (it is the one the pipeline has always done by default). */
const off = normaliseScanOptions({});
check('xssProof defaults to off', off.options.xssProof === false);
check('paramMine defaults to off', off.options.paramMine === false);
check('bounded parameter discovery defaults to on', off.options.paramMineAuto === true);
check('the safe library verifier pass defaults to on', off.options.libraryStage === true);
check('the library pass can still be disabled explicitly', normaliseScanOptions({ libraryStage: false }).options.libraryStage === false);
check('parameter discovery can be switched off', normaliseScanOptions({ paramMineAuto: false }).options.paramMineAuto === false);
check('jsMine defaults to on', off.options.jsMine === true);

/* A non-boolean must not be silently truthy: "yes" is not true. */
const loose = normaliseScanOptions({ xssProof: 'yes', paramMine: 1, jsMine: 'no' });
check('a string is not a boolean', loose.options.xssProof === false && loose.options.paramMine === false);
check('jsMine: "no" is not false-like', loose.options.jsMine === true);

/* The existing validation still rejects a bad value in the same call. */
const bad = normaliseScanOptions({ rateLimit: 9999, xssProof: true });
check('a bad option still produces an error', bad.errors.some((line) => /rateLimit/.test(line)), bad.errors.join('; '));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
try { server.close(); } catch (_) { /* already closed */ }
process.exit(failures.length ? 1 : 0);
