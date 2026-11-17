'use strict';

/**
 * Stack traces and framework banners are reconnaissance, not a vulnerability on
 * their own - but they name the exact version to attack, and they are free to
 * find.
 *
 * Four malformed inputs, one per parser: a broken JSON body, an oversized
 * number where an id belongs, a wrong type where an object belongs, and a null
 * byte in the path. Anything that answers with a stack frame, a driver error or
 * an absolute file path is recorded.
 */

const SIGNATURES = [
  { name: 'node stack frame', re: /\n\s+at\s+[\w.$<>]+\s+\(?[^)\n]*:\d+:\d+\)?/ },
  { name: 'python traceback', re: /Traceback \(most recent call last\)/i },
  { name: 'java stack trace', re: /\b(?:java|javax|org\.springframework)\.[\w.]*Exception\b/ },
  { name: 'dotnet trace', re: /System\.(?:NullReferenceException|InvalidOperationException|ArgumentException)/ },
  { name: 'php warning', re: /(?:Warning|Fatal error|Notice):\s+\w+.*on line \d+/i },
  { name: 'database error', re: /(?:SQLSTATE\[\d+\]|syntax error at or near|ORA-\d{4,5}|MySQLSyntaxErrorException|SQLite3::)/i },
  { name: 'absolute path', re: /(?:\/var\/www\/|\/usr\/src\/app\/|\/home\/\w+\/|[A-Z]:\\\w+\\[\w\\.-]+)/ },
  { name: 'framework banner', re: /(?:X-Powered-By|Express|Django|Rails|Spring Boot|Laravel|Next\.js)/i },
];

const MALFORMED = [
  { label: 'broken JSON body', method: 'POST', body: '{"a":', headers: { 'Content-Type': 'application/json' } },
  { label: 'oversized numeric id', method: 'GET', query: 'id=99999999999999999999999999' },
  { label: 'array where an object belongs', method: 'POST', body: '[1,2,3]', headers: { 'Content-Type': 'application/json' } },
  { label: 'null byte in the query', method: 'GET', query: 'q=%00nexus' },
];

module.exports = {
  id: 'api-verbose-errors',
  name: 'Verbose error and stack-trace disclosure',
  category: 'Recon',
  severity: 'Med',
  description: 'Sends four malformed inputs (broken JSON, an oversized id, an array instead of an object, a null byte) and matches the response against the stack-trace, driver-error and absolute-path signatures that turn a 500 into a map of the application.',
  tags: ['errors', 'disclosure', 'recon', 'stack-trace'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/api', placeholder: '/rest/user/login' },
    { name: 'param', label: 'Query parameter', default: 'id' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/api');
    const param = String(ctx.params.param || 'id');
    const hits = [];

    for (const probe of MALFORMED) {
      const sep = path.includes('?') ? '&' : '?';
      const url = probe.query
        ? `${path}${sep}${probe.query.replace(/^id=/, `${encodeURIComponent(param)}=`)}`
        : path;
      const res = await ctx.http(url, { method: probe.method, body: probe.body, headers: probe.headers || {} });
      if (!res.ok) { ctx.log(`${probe.label} → ${res.error}`); continue; }
      const body = String(res.body || '');
      const matched = SIGNATURES.filter((sig) => sig.re.test(body)).map((sig) => sig.name);
      ctx.log(`${probe.label} → ${res.status} · ${body.length} B · ${matched.join(', ') || 'no signature'}`);
      if (matched.length) {
        hits.push({
          label: probe.label,
          status: res.status,
          signatures: matched,
          sample: body.slice(0, 300),
          url: res.url,
        });
      }
    }

    if (!hits.length) {
      ctx.log('no stack trace, driver error or absolute path in any of the four responses');
      return;
    }

    ctx.finding({
      severity: hits.some((hit) => hit.signatures.some((sig) => /stack|traceback|database|absolute/i.test(sig))) ? 'Med' : 'Low',
      title: `Malformed input returns internal detail (${hits[0].signatures.join(', ')})`,
      endpoint: hits[0].url,
      confidence: 'confirmed',
      evidence: { hits },
      note: 'The response names internals the application should not expose. The value is the version and path detail, not the 500 itself.',
    });
  },
};
