'use strict';

/**
 * Documentation renderer.
 *
 * The reference sections are generated from the same APIs the console uses, so
 * the docs can never drift from the payload library, the rule packs or the WAF
 * profile. Everything is built with textContent — no innerHTML anywhere.
 */
(() => {
  const $ = (id) => document.getElementById(id);

  function h(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (value !== null && value !== undefined && value !== false) node.setAttribute(key, value);
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  const set = (host, ...nodes) => {
    if (!host) return;
    host.replaceChildren();
    for (const node of nodes.flat()) if (node) host.append(node);
  };

  function dl(rows) {
    return h('dl', {}, ...rows.flatMap(([term, value]) => [
      h('dt', { text: term }),
      h('dd', {}, value instanceof Node ? value : document.createTextNode(String(value))),
    ]));
  }

  function article(title, tags, rows, id) {
    return h('article', { class: 'tool', id: id || null },
      h('div', { class: 'tool-head' },
        h('h3', { text: title }),
        ...tags.map((tag) => h('span', { class: 'tag', text: tag }))
      ),
      dl(rows)
    );
  }

  function codeBlock(lines, max = 12) {
    const shown = lines.slice(0, max);
    const pre = h('pre', { class: 'cmd' });
    for (const line of shown) {
      pre.append(h('span', { class: 'p', text: '› ' }), document.createTextNode(line), document.createTextNode('\n'));
    }
    if (lines.length > max) {
      pre.append(h('span', { class: 'c', text: `… ${lines.length - max} more in the Payloads page` }));
    }
    return pre;
  }

  function table(headers, rows) {
    return h('div', { class: 'wrap-table' },
      h('table', { class: 'layers' },
        h('thead', {}, h('tr', {}, ...headers.map((x) => h('th', { text: x })))),
        h('tbody', {}, ...rows.map((cells) => h('tr', {}, ...cells.map((cell) =>
          h('td', {}, typeof cell === 'string' ? document.createTextNode(cell) : cell)
        ))))
      )
    );
  }

  /* ------------------------------------------------------------ checklist */
  /**
   * The scan reference, rendered from /api/checklist so a class can never
   * disagree with the API the console reads. One block per phase, because the
   * order is the advice: a class that needs two sessions is useless before
   * you have two sessions.
   */
  async function renderChecklist() {
    const host = $('docs-checklist');
    if (!host) return;
    const data = await api('/api/checklist?limit=500');
    const byPhase = new Map(data.phases.map((p) => [p.id, []]));
    for (const row of data.classes) {
      if (!byPhase.has(row.phase)) byPhase.set(row.phase, []);
      byPhase.get(row.phase).push(row);
    }

    set(host,
      h('p', { class: 'docs-note' },
        `${data.counts.classes} classes across ${data.counts.phases} phases · `,
        `${data.counts.tests} concrete tests · ${data.counts.authRequired} need a session · `,
        `${data.counts.signals} signals. Sources: `,
        data.sources.map((s) => s.name).join(' + '),
        '.'
      ),
      ...data.phases.map((phase) => {
        const rows = byPhase.get(phase.id) || [];
        return h('article', { class: 'tool', id: `phase-${phase.id}` },
          h('div', { class: 'tool-head' },
            h('h3', { text: phase.label }),
            h('span', { class: 'tag', text: `${rows.length} classes` }),
            phase.critical ? h('span', { class: 'tag', text: `${phase.critical} critical` }) : null,
            phase.authRequired ? h('span', { class: 'tag', text: `${phase.authRequired} auth` }) : null
          ),
          h('p', { class: 'docs-note', text: phase.why }),
          ...rows.map((row) => h('details', { class: 'doc-class' },
            h('summary', {},
              h('strong', { text: row.title }),
              h('span', { class: 'tag', text: row.cwe }),
              h('span', { class: 'tag', text: row.impact }),
              row.auth ? h('span', { class: 'tag', text: 'needs session' }) : null,
              row.families.length ? h('span', { class: 'tag', text: `${row.families.join(' · ')} (${row.payloadCount} payloads)` }) : null
            ),
            dl([
              ['Signals', h('ul', { class: 'docs-list' }, ...row.signals.map((s) => h('li', { text: s })))],
              ['Tests', h('ol', { class: 'docs-list' }, ...row.tests.map((t) => h('li', { text: t })))],
              ['Confirm', row.confirm],
              ['Reject', row.kill],
              ...(row.chain.length ? [['Chains into', row.chain.join(', ')]] : []),
            ])
          ))
        );
      })
    );
  }

  /* ------------------------------------------------------------ payloads */
  async function renderPayloads() {
    const host = $('docs-payloads');
    if (!host) return;
    const [hunt, library] = await Promise.all([api('/api/hunt'), api('/api/payloads?limit=2000')]);

    const byFamily = new Map();
    for (const row of library.payloads) {
      if (!byFamily.has(row.family)) byFamily.set(row.family, []);
      byFamily.get(row.family).push(row);
    }

    set(host,
      h('p', { class: 'docs-note' },
        `${hunt.counts.payloads} detection payloads across ${hunt.counts.families} families. `,
        'Each family carries the context it belongs in and the confirmation step, because a reflected string is not a finding.'
      ),
      ...hunt.families.map((family) => {
        const rows = byFamily.get(family.id) || [];
        return article(family.label, [family.cwe, family.severity, `${family.count} payloads`], [
          ['Where to test', family.where],
          ['How to confirm', family.confirm],
          ['Contexts', family.contexts.join(' · ')],
          ['Representative payloads', codeBlock(rows.map((row) => row.payload), 4)],
        ], `family-${family.id}`);
      })
    );
  }

  /* ---------------------------------------------------------------- packs */
  async function renderPacks() {
    const host = $('docs-packs');
    if (!host) return;
    const { packs } = await api('/api/rules');

    set(host,
      h('p', { class: 'docs-note' },
        `${packs.length} rule packs. A pack maps one hunting intent onto the scan options the validator accepts, `,
        'and adds the manual checklist that decides whether a scanner hit becomes a report. ',
        'On the Agent page every pack starts checked; the merged profile is applied to the scan form automatically.'
      ),
      ...packs.map((pack) => article(pack.label, [pack.severity, `${pack.manual.length} rules`], [
        ['Intent', pack.intent],
        ['Budget', `${pack.scan.maxEndpoints} endpoints · ${pack.scan.timeoutMinutes} min · depth ${pack.scan.depth} · ${pack.scan.rateLimit} rps`],
        ['Template tags', pack.tags],
        ['Excluded tags', pack.excludeTags || '—'],
        ['Skipped stages', pack.skip.length ? pack.skip.join(', ') : 'none'],
        ['Manual checklist', h('ol', { class: 'docs-list' }, ...pack.manual.map((rule) => h('li', { text: rule })))],
      ], `pack-${pack.id}`))
    );
  }

  /* ------------------------------------------------------------------ waf */
  async function renderWaf() {
    const host = $('docs-waf');
    if (!host) return;
    const data = await api('/api/waf');
    const s = data.summary;

    if (!s.loaded) {
      set(host, h('p', { class: 'docs-note', text: 'No WAF export loaded. Generate config/waf-profile.json first.' }));
      return;
    }

    const f5 = s.f5.policies.map((p) => [
      p.name, p.mode, String(p.signatures), String(p.staging), String(p.blocking),
    ]);
    const imperva = s.imperva.policies.filter((p) => p.rules > 0).map((p) => [p.name, String(p.rules), String(p.disabled)]);

    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const gap of data.gaps) counts[gap.severity] = (counts[gap.severity] || 0) + 1;

    const cards = h('div', { class: 'doc-gaps' });
    const filterBar = h('div', { class: 'doc-filter' });

    function payloadRows(gap) {
      return h('div', { class: 'doc-payloads' }, ...gap.payloads.map((row) => {
        const code = h('code', { text: row.payload });
        const copy = h('button', { class: 'doc-copy', type: 'button', text: 'copy' });
        copy.addEventListener('click', () => {
          navigator.clipboard?.writeText(row.payload).then(() => {
            copy.textContent = 'copied';
            setTimeout(() => { copy.textContent = 'copy'; }, 1200);
          }, () => { copy.textContent = 'blocked'; });
        });
        return h('div', { class: 'doc-payload' },
          h('div', { class: 'doc-payload-head' },
            h('span', { class: 'doc-payload-label', text: row.label }),
            copy
          ),
          code,
          h('span', { class: 'doc-payload-note', text: row.note })
        );
      }));
    }

    function renderCards(severity) {
      const visible = severity === 'All' ? data.gaps : data.gaps.filter((g) => g.severity === severity);
      const nodes = visible.length
        ? visible.map((gap) => h('article', { class: 'doc-gap' },
            h('div', { class: 'doc-gap-head' },
              h('span', { class: `doc-sev doc-sev--${gap.severity.toLowerCase()}`, text: gap.severity }),
              h('h4', { text: gap.title })
            ),
            h('p', { class: 'doc-gap-waf', text: gap.waf }),
            h('div', { class: 'docs-evidence' }, ...[
              gap.evidence.policy, gap.evidence.field, gap.evidence.rule,
              ...(gap.evidence.rules || []), ...(gap.evidence.examples || []),
            ].filter(Boolean).map((x) => h('code', { text: x }))),
            h('dl', { class: 'doc-gap-dl' },
              h('dt', { text: 'Why it works' }), h('dd', { text: gap.why }),
              h('dt', { text: 'Impact' }), h('dd', { text: gap.impact }),
              h('dt', { text: 'How to validate' }), h('dd', { text: gap.test })
            ),
            h('p', { class: 'doc-gap-count', text: `${gap.payloads.length} validation payload${gap.payloads.length === 1 ? '' : 's'}` }),
            payloadRows(gap)
          ))
        : [h('p', { class: 'docs-note', text: 'No gaps at that severity.' })];
      set(cards, ...nodes);
    }

    const severities = ['All', 'Critical', 'High', 'Medium', 'Low'];
    for (const sev of severities) {
      const button = h('button', {
        class: `doc-chip${sev === 'All' ? ' is-active' : ''}`,
        type: 'button',
        text: `${sev}${sev === 'All' ? ` ${data.gaps.length}` : ` ${counts[sev] || 0}`}`,
      });
      button.addEventListener('click', () => {
        filterBar.querySelectorAll('.doc-chip').forEach((el) => el.classList.remove('is-active'));
        button.classList.add('is-active');
        renderCards(sev);
      });
      filterBar.append(button);
    }

    set(host,
      /* A fixture profile must be labelled before any number is read. The
         banner goes first in the final set() so nothing can render above it. */
      ...(s.synthetic
        ? [h('p', { class: 'docs-note docs-synthetic' },
            h('strong', { text: 'Synthetic fixture profile. ' }),
            h('span', {
              text: 'These counts come from tools/make-waf-fixture.py, not from an F5 or Imperva export. ' +
                    'The gap catalogue and payloads are real; every number attached to them is invented. ' +
                    'Rebuild against the engagement exports before quoting any figure.',
            })
          )]
        : []),
      h('p', { class: 'docs-note' },
        `${data.gaps.length} gaps · ${s.payloads} validation payloads · `,
        `${s.critical} critical · ${s.high} high · ${counts.Medium} medium · ${counts.Low} low. `,
        `Generated ${String(s.generatedAt).slice(0, 10)} from ${Object.values(s.sources).join(', ')}.`
      ),
      h('h3', { class: 'docs-sub', text: 'F5 BIG-IP ASM — signature state' }),
      table(['Policy', 'Mode', 'Signatures', 'Staging', 'Blocking'], f5),
      h('h3', { class: 'docs-sub', text: 'Imperva SecureSphere — rule state' }),
      table(['Policy', 'Rules', 'Disabled'], imperva),
      h('h3', { class: 'docs-sub', text: 'Gap catalogue' }),
      filterBar,
      cards
    );
    renderCards('All');
  }

  /* ----------------------------------------------------------------- http */
  async function api(path) {
    const res = await fetch(path);
    if (!res.ok) throw new Error(`${path} -> ${res.status}`);
    return res.json();
  }

  renderPayloads().catch(() => {});
  renderPacks().catch(() => {});
  renderWaf().catch(() => {});
})();