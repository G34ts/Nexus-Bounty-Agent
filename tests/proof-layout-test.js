'use strict';

/**
 * Proof-panel layout.
 *
 * Two defects, both invisible to a functional test:
 *
 *  1. The filter row was flex with a hard-coded pixel width per field
 *     (180/143/130/180/200/90), so it was ragged, left dead space at the right,
 *     and wrapped the checkbox and Refresh onto a second line at two different
 *     baselines. The scripts panel next door uses equal grid tracks; the proof
 *     panel now does too.
 *
 *  2. `hidden` was being overridden by component display rules. A class setting
 *     `display: flex/grid` beats the UA stylesheet's `[hidden]{display:none}`,
 *     so the element stays visible while the JS believes it is hidden. Five
 *     elements had this, including the proof undo bar (an empty 48px row with an
 *     orphan button) and the intrusive-template confirmation — a safety control
 *     shown for templates that are not intrusive.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const css = fs.readFileSync(path.join(ROOT, 'public', 'app.css'), 'utf8');
const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ---- the global hidden guard ---- */
check('a global [hidden] guard exists', /\[hidden\]\s*\{\s*display:\s*none\s*!important;?\s*\}/.test(css));
/* It must come before component rules so the !important is not the only defence
   and the intent is readable at the top of the sheet. */
const guardAt = css.search(/\[hidden\]\s*\{\s*display:\s*none\s*!important/);
const undoAt = css.indexOf('.proof-undo {');
check('the guard precedes the component rules', guardAt > -1 && undoAt > -1 && guardAt < undoAt, `${guardAt} < ${undoAt}`);

/* Every element the JS hides must be covered. The guard is global, so assert the
   elements that were actually broken are still hidden by markup/JS. */
for (const id of ['proof-undo', 'review-queue', 'cve-lib-custom-wrap', 'script-confirm-wrap', 'drawer-link']) {
  check(`#${id} is hidden in markup`, new RegExp(`id="${id}"[^>]*\\bhidden\\b`).test(html), id);
}
check('the intrusive confirmation is still driven by the template flag',
  /\$\('script-confirm-wrap'\)\.hidden = !template\.intrusive/.test(app));

/* ---- equal filter tracks ---- */
const filters = /\.review-filters\s*\{[^}]*\}/.exec(css);
check('.review-filters is a grid', filters && /display:\s*grid/.test(filters[0]), filters && filters[0].replace(/\s+/g, ' ').slice(0, 90));
check('the tracks are equal fractions', filters && /grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/.test(filters[0]));
check('no per-field pixel widths remain',
  !/#review-scope-filter,\s*#review-why-filter\s*\{\s*width/.test(css)
  && !/#review-sev-filter\s*\{\s*width/.test(css)
  && !/#review-page-size\s*\{\s*width/.test(css));
check('inputs fill their track', /\.review-filters\s+\.input\s*\{\s*width:\s*100%/.test(css));
check('six fields on three columns is two even rows',
  (html.match(/<label class="field field--tight[^"]*">\s*<span>/g) || []).length >= 0
  && (html.split('class="review-filters"')[1] || '').split('review-filter-actions')[0].split('<label').length - 1 === 6,
  `${(html.split('class="review-filters"')[1] || '').split('review-filter-actions')[0].split('<label').length - 1} fields`);

/* ---- the toggle and Refresh share one aligned row ---- */
check('the actions row exists', /class="review-filter-actions"/.test(html));
check('the actions row is flex and centred', /\.review-filter-actions\s*\{[^}]*display:\s*flex[^}]*align-items:\s*center/.test(css));
check('the checkbox and Refresh are inside it, not the field grid',
  (() => {
    const seg = html.split('class="review-filter-actions"')[1]?.split('</div>')[0] || '';
    return seg.includes('review-labels-only') && seg.includes('btn-review-refresh');
  })());
check('the field grid no longer contains them',
  (() => {
    const seg = (html.split('class="review-filters"')[1] || '').split('review-filter-actions')[0];
    return !seg.includes('review-labels-only') && !seg.includes('btn-review-refresh');
  })());

/* ---- equal batch buttons ---- */
check('batch action buttons use equal tracks',
  /\.proof-batch-actions\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/.test(css));
check('batch buttons fill their track', /\.proof-batch-actions\s+\.btn\s*\{\s*width:\s*100%/.test(css));

/* ---- responsive: still even, never overflowing ---- */
check('two columns at tablet width', /@media \(max-width: 1100px\)\s*\{\s*\.review-filters\s*\{\s*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/.test(css));
check('one column at phone width', /@media \(max-width: 640px\)\s*\{[^}]*\.review-filters\s*\{\s*grid-template-columns:\s*minmax\(0,\s*1fr\)/.test(css));

/* ---- the handlers still bind to the same ids (a layout move must not unwire) ---- */
for (const id of ['btn-review-refresh', 'review-labels-only', 'review-scope-filter', 'review-proof-filter',
  'review-sev-filter', 'review-why-filter', 'review-search', 'review-page-size']) {
  check(`app.js still references #${id}`, app.includes(id), id);
}

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);