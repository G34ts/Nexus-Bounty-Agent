'use strict';

/**
 * Report export: PDF (via headless Chromium) and PPTX (via pptxgenjs).
 *
 * One model, two renderers, one design language: the same navy/ember palette the
 * console uses, so a client deck never looks like it came from a different tool.
 *
 * Both functions take the object returned by buildScanReport(), which means the
 * export can never drift from what the dashboard shows.
 */

const path = require('node:path');

const THEME = {
  bg: '070B19',
  bg2: '0A142B',
  panel: '0E1A33',
  line: '1E2E52',
  ink: 'F4F7FF',
  muted: '8FA0C8',
  ember: 'FF7A00',
  emberSoft: 'FFB020',
  navy: '2B5BFF',
  crit: 'FF5C7A',
  high: 'FF9F45',
  med: 'FFD166',
  low: '7AA2FF',
};

const SEV_COLOR = {
  Critical: THEME.crit,
  High: THEME.high,
  Med: THEME.med,
  Low: THEME.low,
};

const esc = (value) =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

const fmtDate = (value) => {
  if (!value) return '—';
  try {
    return new Date(value).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  } catch (_) {
    return String(value);
  }
};

const fmtDuration = (ms) => {
  const total = Math.round(Number(ms || 0) / 1000);
  if (total < 60) return `${total}s`;
  const m = Math.floor(total / 60);
  return `${m}m ${String(total % 60).padStart(2, '0')}s`;
};


/* ------------------------------------------------------- finding enrichment */

function proofOf(finding) {
  try {
    return JSON.parse(finding.raw_proof || '{}') || {};
  } catch (_) {
    return {};
  }
}

const RECOMMENDATIONS = {
  'default-login': 'Change the default credentials, enforce MFA on the administrative interface, and restrict it to a management network.',
  exposure: 'Remove the file from the web root and block dotfiles, backups and VCS metadata at the web server.',
  misconfig: 'Disable directory listing and apply the vendor hardening guide for this component.',
  tech: 'Verify the reported version against the vendor advisory and upgrade if it is in a vulnerable range.',
  cve: 'Patch the affected component to the vendor-fixed version and confirm the fix with a re-scan.',
  xss: 'Encode output contextually and enforce a Content-Security-Policy; do not rely on input filtering alone.',
  sqli: 'Use parameterised queries; the input path that reached this endpoint must never concatenate SQL.',
  ssh: 'Disable weak KEX/ciphers and rotate host keys; restrict SSH to the management network.',
};

function recommendationFor(finding, proof) {
  if (proof.remediation) return String(proof.remediation);
  const tags = String(proof.tags || finding.tags || '')
    .toLowerCase()
    .split(',')
    .map((t) => t.trim());
  for (const [key, text] of Object.entries(RECOMMENDATIONS)) {
    if (tags.some((t) => t.includes(key))) return text;
  }
  const bySeverity = {
    Critical: 'Treat as exploitable: patch or remove the component before the next deployment window and re-test.',
    High: 'Fix in the current sprint; validate with a targeted re-scan of this endpoint only.',
    Med: 'Schedule a fix and add a regression check for this path.',
    Low: 'Harden as part of routine maintenance; no immediate exploit path was proven.',
  };
  return bySeverity[finding.severity] || 'Review the evidence and remediate at the component level.';
}

function iocFor(finding, proof) {
  const out = [];
  if (proof.template) out.push(`template: ${proof.template}`);
  if (proof.matcher) out.push(`matcher: ${proof.matcher}`);
  if (Array.isArray(proof.extracted) && proof.extracted.length) {
    for (const value of proof.extracted.slice(0, 6)) out.push(`matched: ${String(value).slice(0, 160)}`);
  }
  const classification = proof.classification || {};
  if (classification['cve-id']) {
    const cve = Array.isArray(classification['cve-id']) ? classification['cve-id'].join(', ') : classification['cve-id'];
    out.push(`CVE: ${cve}`);
  }
  if (proof.tags) out.push(`tags: ${Array.isArray(proof.tags) ? proof.tags.join(',') : proof.tags}`);
  if (proof.curl) out.push(`request: ${String(proof.curl).slice(0, 300)}`);
  if (!out.length) out.push(`endpoint: ${finding.endpoint}`);
  return out;
}

/* ---------------------------------------------------------------------- PDF */

function renderHtml(data) {
  const scan = data.scan || {};
  const counts = data.counts || {};
  const total = data.total || 0;
  const findings = data.findings || [];
  const stages = data.stages || [];
  const diagnoses = data.diagnoses || [];

  const severityOrder = ['Critical', 'High', 'Med', 'Low'];
  const ordered = [...findings].sort(
    (a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity)
  );

  const details = ordered
    .map((f, index) => {
      const proof = proofOf(f);
      const iocs = iocFor(f, proof);
      const refs = proof.reference ? [].concat(proof.reference).join(', ') : '';
      return `
      <div class="fd">
        <div class="fd-head">
          <span class="sev" style="color:#${SEV_COLOR[f.severity] || THEME.muted};border-color:#${SEV_COLOR[f.severity] || THEME.muted}">${esc(f.severity)}</span>
          <h3>${index + 1}. ${esc(f.title)}</h3>
        </div>
        <p class="mono fd-endpoint">${esc(f.endpoint)}</p>
        ${proof.description ? `<p class="fd-desc">${esc(proof.description)}</p>` : ''}
        <div class="fd-grid">
          <div>
            <h4>Recommendation</h4>
            <p>${esc(recommendationFor(f, proof))}</p>
          </div>
          <div>
            <h4>Payload / IOC</h4>
            <ul class="fd-ioc">${iocs.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
          </div>
        </div>
        ${refs ? `<p class="fd-ref mono">Reference: ${esc(refs)}</p>` : ''}
      </div>`;
    })
    .join('');

  const logTail = Array.isArray(data.logTail) ? data.logTail : [];
  const logBlock = logTail.length
    ? `<pre class="log">${esc(logTail.join(String.fromCharCode(10)))}</pre>`
    : '<p class="mono">No log lines recorded.</p>';

  const rows = ordered
    .map(
      (f, index) => `
      <tr>
        <td class="num">${index + 1}</td>
        <td><span class="sev" style="color:#${SEV_COLOR[f.severity] || THEME.muted};border-color:#${SEV_COLOR[f.severity] || THEME.muted}">${esc(f.severity)}</span></td>
        <td class="title">${esc(f.title)}</td>
        <td class="mono">${esc(f.endpoint)}</td>
        <td class="mono small">${esc(f.template_id || '—')}</td>
      </tr>`
    )
    .join('');

  const countsRow = severityOrder
    .map(
      (key) => `
      <div class="metric">
        <span class="metric-value" style="color:#${SEV_COLOR[key]}">${counts[key] || 0}</span>
        <span class="metric-label">${key}</span>
      </div>`
    )
    .join('');

  const diagBlock = diagnoses.length
    ? `<section class="block">
        <h2>Diagnostics</h2>
        ${diagnoses.map((d) => `<div class="diag"><span class="tag">${esc(d.stage)}</span><p>${esc(d.text)}</p></div>`).join('')}
      </section>`
    : '';

  const stageRows = stages
    .map(
      (s) => `<tr><td class="mono">${esc(s.stage)}</td><td class="num">${s.lines}</td><td class="mono small">${esc(fmtDate(s.first))}</td></tr>`
    )
    .join('');

  return `<!doctype html>
<html><head><meta charset="utf-8"><title>NEXUS report ${esc(scan.id)}</title>
<style>
  @page { size: A4; margin: 14mm 12mm; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: #${THEME.bg};
    color: #${THEME.ink};
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .sheet {
    background:
      radial-gradient(1200px 380px at 12% -8%, rgba(43,91,255,0.28), transparent 62%),
      radial-gradient(900px 320px at 100% 0%, rgba(255,122,0,0.18), transparent 60%),
      linear-gradient(180deg, #${THEME.bg2}, #${THEME.bg});
    min-height: 265mm;
    padding: 14mm 12mm;
  }
  .brand { display:flex; align-items:center; gap:10px; font-size:10px; letter-spacing:.22em; text-transform:uppercase; color:#${THEME.muted}; }
  .brand b { color:#${THEME.ember}; }
  .cover { margin-top: 32mm; }
  .eyebrow { font-size:10px; letter-spacing:.2em; text-transform:uppercase; color:#${THEME.ember}; margin:0 0 10px; }
  h1 {
    font-size: 42px; line-height: 1.05; margin: 0 0 14px; font-weight: 800;
    letter-spacing: -0.02em;
  }
  h1 .outline { color: transparent; -webkit-text-stroke: 1.4px #${THEME.ember}; }
  .lede { max-width: 150mm; font-size: 12px; line-height: 1.65; color:#${THEME.muted}; }
  .cover-meta { display:flex; gap:22px; margin-top: 12mm; flex-wrap:wrap; }
  .cover-meta div { border-left: 2px solid #${THEME.ember}; padding-left: 10px; }
  .cover-meta span { display:block; font-size:9px; letter-spacing:.14em; text-transform:uppercase; color:#${THEME.muted}; }
  .cover-meta b { font-size: 14px; }
  .metrics { display:flex; gap:10px; margin: 10mm 0 0; }
  .metric {
    flex:1; border:1px solid #${THEME.line}; border-radius: 10px;
    padding: 10px 12px; background: rgba(255,255,255,0.02);
  }
  .metric-value { display:block; font-size: 26px; font-weight: 800; font-variant-numeric: tabular-nums; }
  .metric-label { font-size: 9px; letter-spacing:.14em; text-transform:uppercase; color:#${THEME.muted}; }
  .block { margin-top: 10mm; page-break-inside: avoid; }
  .block h2 {
    font-size: 10px; letter-spacing:.18em; text-transform:uppercase;
    color:#${THEME.muted}; margin: 0 0 8px; font-weight: 700;
  }
  table { width:100%; border-collapse: collapse; font-size: 10px; }
  th {
    text-align:left; font-size:8px; letter-spacing:.12em; text-transform:uppercase;
    color:#${THEME.muted}; border-bottom:1px solid #${THEME.line}; padding:6px 6px;
  }
  td { padding:7px 6px; border-bottom:1px solid rgba(255,255,255,0.05); vertical-align: top; }
  td.num { text-align:right; font-variant-numeric: tabular-nums; color:#${THEME.muted}; width: 22px; }
  td.title { font-weight: 600; }
  .mono { font-family: "Cascadia Mono", Consolas, monospace; font-size: 9px; color:#${THEME.muted}; word-break: break-all; }
  .small { font-size: 8.5px; }
  .sev {
    display:inline-block; padding:1px 7px; border-radius:999px; border:1px solid;
    font-size:8px; font-weight:800; letter-spacing:.08em; text-transform:uppercase;
  }
  .diag { border-left:2px solid #${THEME.ember}; padding: 6px 10px; margin-bottom:6px; background: rgba(255,122,0,0.06); }
  .diag p { margin:2px 0 0; font-size:10px; line-height:1.5; color:#${THEME.muted}; }
  .tag { font-family: Consolas, monospace; font-size:8px; letter-spacing:.1em; text-transform:uppercase; color:#${THEME.ember}; }
  .foot {
    margin-top:12mm; padding-top:6mm; border-top:1px solid #${THEME.line};
    font-size:8.5px; color:#${THEME.muted}; line-height:1.6;
  }
  .page-break { page-break-before: always; }
  .fd { border:1px solid #${THEME.line}; border-radius:10px; padding:10px 12px; margin-bottom:9px; page-break-inside: avoid; background: rgba(255,255,255,0.02); }
  .fd-head { display:flex; align-items:center; gap:8px; }
  .fd-head h3 { margin:0; font-size:12px; font-weight:700; }
  .fd-endpoint { margin:5px 0 6px; }
  .fd-desc { margin:0 0 7px; font-size:9.5px; line-height:1.5; color:#${THEME.muted}; }
  .fd-grid { display:grid; grid-template-columns: 1fr 1fr; gap:10px; }
  .fd-grid h4 { margin:0 0 3px; font-size:8px; letter-spacing:.12em; text-transform:uppercase; color:#${THEME.ember}; }
  .fd-grid p { margin:0; font-size:9.5px; line-height:1.5; }
  .fd-ioc { margin:0; padding-left:14px; font-family: Consolas, monospace; font-size:8.5px; line-height:1.6; color:#${THEME.muted}; word-break:break-all; }
  .fd-ref { margin:6px 0 0; font-size:8px; }
  .log { font-family: Consolas, monospace; font-size:7.6px; line-height:1.5; color:#${THEME.muted}; background:#${THEME.bg2}; border:1px solid #${THEME.line}; border-radius:8px; padding:8px 10px; white-space:pre-wrap; word-break:break-all; }
</style></head>
<body><div class="sheet">
  <div class="brand"><b>NEXUS</b> / BOUNTY · Security assessment</div>

  <div class="cover">
    <p class="eyebrow">Penetration test report</p>
    <h1>${esc(data.target?.apex_domain || 'unknown target')}<br><span class="outline">${total} findings.</span></h1>
    <p class="lede">
      Automated reconnaissance and template validation executed by the NEXUS-BOUNTY
      orchestrator. Every finding was produced by a scoped scan and is listed with the
      template that matched. Items are unverified until triaged by an operator.
    </p>
    <div class="cover-meta">
      <div><span>Scan</span><b>${esc(scan.id)}</b></div>
      <div><span>Started</span><b>${esc(fmtDate(scan.started_at))}</b></div>
      <div><span>Duration</span><b>${esc(fmtDuration(data.durationMs))}</b></div>
      <div><span>Status</span><b>${esc(String(scan.status || '').toUpperCase())}</b></div>
    </div>
    <div class="metrics">${countsRow}</div>
  </div>

  <section class="block page-break">
    <h2>Findings</h2>
    <table>
      <thead><tr><th>#</th><th>Severity</th><th>Finding</th><th>Endpoint</th><th>Template</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5" class="mono">No findings persisted for this scan.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="block page-break">
    <h2>Finding detail — evidence, payload and recommendation</h2>
    ${details || '<p class="mono">No findings to detail.</p>'}
  </section>

  ${diagBlock}

  <section class="block">
    <h2>Stage timeline</h2>
    <table>
      <thead><tr><th>Stage</th><th>Lines</th><th>Started</th></tr></thead>
      <tbody>${stageRows || '<tr><td colspan="3" class="mono">No stage events recorded.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="block page-break">
    <h2>Raw log (last lines)</h2>
    ${logBlock}
  </section>

  <div class="foot">
    Generated by NEXUS-BOUNTY v${esc(data.version || '0.6.0')} on ${esc(fmtDate(new Date().toISOString()))}.
    Scope enforced at every stage; findings are unverified scanner output and require
    manual confirmation before disclosure. Do not distribute outside the engagement.
  </div>
</div></body></html>`;
}

async function pdf(data) {
  const { chromium } = require('playwright');
  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
  try {
    const page = await browser.newPage();
    await page.setContent(renderHtml(data), { waitUntil: 'load' });
    const buffer = await page.pdf({
      format: 'A4',
      printBackground: true,
      margin: { top: '0mm', right: '0mm', bottom: '0mm', left: '0mm' },
    });
    return buffer;
  } finally {
    await browser.close().catch(() => {});
  }
}

/* --------------------------------------------------------------------- PPTX */

async function pptx(data) {
  const PptxGenJS = require('pptxgenjs');
  const pptxFile = new PptxGenJS();
  pptxFile.layout = 'LAYOUT_16x9';
  pptxFile.author = 'NEXUS-BOUNTY';
  pptxFile.title = `Security assessment — ${data.target?.apex_domain || 'target'}`;

  const scan = data.scan || {};
  const counts = data.counts || {};
  const findings = data.findings || [];

  const bg = { color: THEME.bg };
  const ember = THEME.ember;
  const ink = THEME.ink;
  const muted = THEME.muted;

  const chrome = (slide, title) => {
    slide.background = bg;
    slide.addShape(pptxFile.ShapeType.rect, { x: 0, y: 0, w: 13.33, h: 0.06, fill: { color: ember }, line: { color: ember } });
    slide.addText('NEXUS / BOUNTY', { x: 0.55, y: 0.28, w: 4, h: 0.3, fontSize: 9, color: muted, charSpacing: 4, bold: true });
    if (title) {
      slide.addText(title, { x: 0.55, y: 0.62, w: 12.2, h: 0.55, fontSize: 22, bold: true, color: ink });
      slide.addShape(pptxFile.ShapeType.line, { x: 0.55, y: 1.22, w: 12.2, h: 0, line: { color: THEME.line, width: 1 } });
    }
  };

  /* cover */
  const cover = pptxFile.addSlide();
  cover.background = {
    color: THEME.bg2,
  };
  cover.addShape(pptxFile.ShapeType.rect, { x: 0, y: 0, w: 0.22, h: 7.5, fill: { color: ember }, line: { color: ember } });
  cover.addText('PENETRATION TEST REPORT', { x: 0.85, y: 1.35, w: 8, h: 0.3, fontSize: 11, color: ember, charSpacing: 5, bold: true });
  cover.addText(String(data.target?.apex_domain || 'unknown target'), { x: 0.85, y: 1.75, w: 11.5, h: 1.0, fontSize: 40, bold: true, color: ink });
  cover.addText(`${data.total || 0} findings`, { x: 0.85, y: 2.75, w: 11, h: 0.8, fontSize: 28, color: ember, bold: true });
  cover.addText(
    `Scan ${scan.id}  ·  ${fmtDate(scan.started_at)}  ·  ${fmtDuration(data.durationMs)}  ·  ${String(scan.status || '').toUpperCase()}`,
    { x: 0.85, y: 3.65, w: 11.5, h: 0.4, fontSize: 11, color: muted }
  );
  cover.addText(
    'Automated reconnaissance and template validation. Scope enforced at every stage; findings are unverified scanner output.',
    { x: 0.85, y: 5.9, w: 11.5, h: 0.8, fontSize: 10, color: muted, italic: true }
  );

  /* summary */
  const summary = pptxFile.addSlide();
  chrome(summary, 'Executive summary');
  const tiles = [
    ['Critical', counts.Critical || 0, THEME.crit],
    ['High', counts.High || 0, THEME.high],
    ['Medium', counts.Med || 0, THEME.med],
    ['Low', counts.Low || 0, THEME.low],
  ];
  tiles.forEach(([label, value, color], index) => {
    const x = 0.55 + index * 3.1;
    summary.addShape(pptxFile.ShapeType.roundRect, {
      x, y: 1.65, w: 2.85, h: 1.55, radius: 0.08,
      fill: { color: THEME.panel }, line: { color: THEME.line, width: 1 },
    });
    summary.addText(String(value), { x: x + 0.2, y: 1.8, w: 2.4, h: 0.8, fontSize: 40, bold: true, color });
    summary.addText(label.toUpperCase(), { x: x + 0.22, y: 2.62, w: 2.4, h: 0.3, fontSize: 9, color: muted, charSpacing: 3 });
  });

  const stageText = (data.stages || []).map((s) => `${s.stage} · ${s.lines} lines`).join('    ');
  summary.addText('Pipeline', { x: 0.55, y: 3.6, w: 4, h: 0.3, fontSize: 9, color: muted, charSpacing: 3, bold: true });
  summary.addText(stageText || 'no stage events', { x: 0.55, y: 3.95, w: 12.2, h: 0.4, fontSize: 11, color: ink });

  if (data.diagnoses?.length) {
    summary.addText('Operator notes', { x: 0.55, y: 4.6, w: 4, h: 0.3, fontSize: 9, color: muted, charSpacing: 3, bold: true });
    summary.addText(
      data.diagnoses.slice(0, 3).map((d) => `• ${d.stage}: ${d.text}`).join('\n'),
      { x: 0.55, y: 4.95, w: 12.2, h: 1.8, fontSize: 9, color: muted, lineSpacing: 14 }
    );
  }

  /* findings, paginated 8 per slide */
  const chunk = 8;
  const ordered = [...findings].sort(
    (a, b) => ['Critical', 'High', 'Med', 'Low'].indexOf(a.severity) - ['Critical', 'High', 'Med', 'Low'].indexOf(b.severity)
  );
  for (let i = 0; i < ordered.length; i += chunk) {
    const slide = pptxFile.addSlide();
    chrome(slide, `Findings ${i + 1}–${Math.min(i + chunk, ordered.length)} of ${ordered.length}`);
    const rows = ordered.slice(i, i + chunk).map((f) => [
      { text: f.severity.toUpperCase(), options: { color: SEV_COLOR[f.severity] || muted, bold: true, fontSize: 9 } },
      { text: f.title, options: { color: ink, fontSize: 10, bold: true } },
      { text: f.endpoint, options: { color: muted, fontSize: 8.5 } },
    ]);
    slide.addTable(rows, {
      x: 0.55, y: 1.45, w: 12.2,
      colW: [1.1, 5.2, 5.9],
      border: { type: 'solid', color: THEME.line, pt: 0.5 },
      fill: { color: THEME.bg },
      rowH: 0.42,
      valign: 'middle',
      margin: 4,
    });
  }

  if (!ordered.length) {
    const slide = pptxFile.addSlide();
    chrome(slide, 'Findings');
    slide.addText('No findings persisted for this scan.', { x: 0.55, y: 1.6, w: 12, h: 0.5, fontSize: 14, color: muted });
  }

  /* one slide per finding: evidence, recommendation, IOC */
  ordered.slice(0, 12).forEach((f, index) => {
    const proof = proofOf(f);
    const slide = pptxFile.addSlide();
    chrome(slide, 'Finding ' + (index + 1) + ' of ' + ordered.length);
    slide.addShape(pptxFile.ShapeType.roundRect, {
      x: 0.55, y: 1.45, w: 2.0, h: 0.42, radius: 0.2,
      fill: { color: THEME.panel }, line: { color: SEV_COLOR[f.severity] || THEME.line, width: 1 },
    });
    slide.addText(String(f.severity).toUpperCase(), {
      x: 0.55, y: 1.45, w: 2.0, h: 0.42, fontSize: 10, bold: true, align: 'center',
      color: SEV_COLOR[f.severity] || muted,
    });
    slide.addText(f.title, { x: 2.7, y: 1.4, w: 10.0, h: 0.55, fontSize: 18, bold: true, color: ink });
    slide.addText(f.endpoint, { x: 0.58, y: 2.05, w: 12.2, h: 0.3, fontSize: 9, color: muted, fontFace: 'Consolas' });

    slide.addText('RECOMMENDATION', { x: 0.58, y: 2.55, w: 4, h: 0.25, fontSize: 8, color: ember, bold: true, charSpacing: 3 });
    slide.addText(recommendationFor(f, proof), { x: 0.58, y: 2.82, w: 12.0, h: 0.7, fontSize: 11, color: ink, lineSpacing: 16 });

    slide.addText('PAYLOAD / IOC', { x: 0.58, y: 3.7, w: 4, h: 0.25, fontSize: 8, color: ember, bold: true, charSpacing: 3 });
    slide.addText(iocFor(f, proof).map((line) => ({ text: line, options: { bullet: true } })), {
      x: 0.58, y: 3.98, w: 12.0, h: 2.4, fontSize: 9.5, color: muted, fontFace: 'Consolas', lineSpacing: 14,
    });
  });

  /* closing */
  const end = pptxFile.addSlide();
  chrome(end, 'Method & caveats');
  end.addText(
    [
      { text: 'Scope — ', options: { bold: true, color: ink } },
      { text: 'every stage re-validated the host against config/scope.json; out-of-scope results were dropped.\n', options: { color: muted } },
      { text: 'Evidence — ', options: { bold: true, color: ink } },
      { text: 'each finding carries the nuclei template id and matched URL; raw proofs stay in the database.\n', options: { color: muted } },
      { text: 'Status — ', options: { bold: true, color: ink } },
      { text: 'scanner output is unverified. Confirm manually before reporting to the client or vendor.\n', options: { color: muted } },
      { text: 'Budget — ', options: { bold: true, color: ink } },
      { text: `rate limit ${'—'} , wall clock ${fmtDuration(data.durationMs)}.`, options: { color: muted } },
    ],
    { x: 0.55, y: 1.55, w: 12.2, h: 3.6, fontSize: 12, lineSpacing: 26 }
  );

  return pptxFile.write({ outputType: 'nodebuffer' });
}

module.exports = { pdf, pptx, renderHtml, THEME };