'use strict';

/**
 * NEXUS-BOUNTY :: scan failure classification
 * ---------------------------------------------------------------------------
 * A scan row said `failed` and nothing else. With 32 failed and 28 killed runs
 * on the operator's DB there was no way to answer "what keeps breaking?" - and
 * no way to know which failures are worth retrying.
 *
 * This module turns the evidence a run already produces (stage diagnoses,
 * stderr tails, exit codes, timeout/kill flags) into a small machine-readable
 * reason code, plus a retry decision.
 *
 * Two rules keep it honest:
 *
 *   1. `unknown` is a real answer. A failure that does not match a known shape
 *      is recorded as unknown rather than being forced into the nearest
 *      category, because a wrong reason is worse than an absent one.
 *   2. retryable is about the CAUSE, not the outcome. A missing binary will fail
 *      identically forever; a network timeout may succeed on the next attempt.
 *      Retrying a configuration error wastes the operator's budget and hides
 *      the real problem behind a second identical failure.
 */

/* Ordered: the first match wins, so specific causes precede general ones. */
const REASONS = [
  {
    code: 'missing-tool',
    label: 'Tool not installed',
    retryable: false,
    remedy: 'Install the binary or pin its path in config/tools.json.',
    test: (t) => /ENOENT|no such file or directory|could not start|is not recognised|not recognized|command not found/i.test(t),
  },
  {
    code: 'missing-templates',
    label: 'Nuclei templates missing',
    retryable: false,
    remedy: 'Run "nuclei -update-templates" (or clone nuclei-templates) and scan again.',
    test: (t) => /no templates|templates? (not found|missing)|could not find any templates|no template provided/i.test(t),
  },
  {
    code: 'scope',
    label: 'Refused by scope',
    retryable: false,
    remedy: 'The host is outside the imported program scope. Add it to the engagement or pick an in-scope target.',
    test: (t) => /NOT_IN_IMPORTED_SCOPE|OUT_OF_SCOPE|PRIVATE_IP_NOT_ALLOWED|BLOCKED_ADDRESS|outside the (imported )?scope/i.test(t),
  },
  {
    code: 'os-permission',
    label: 'Blocked by the OS',
    retryable: false,
    remedy: 'Antivirus/EDR or file permissions. Allow the binary or run from a permitted directory.',
    test: (t) => /access is denied|permission denied|EACCES|EPERM/i.test(t),
  },
  {
    code: 'tls',
    label: 'TLS certificate error',
    retryable: false,
    remedy: 'The endpoint is self-signed, expired or presents a wrong name. Verify the certificate before rescanning.',
    test: (t) => /x509|certificate has expired|certificate is not valid|TLS handshake/i.test(t),
  },
  {
    code: 'waf',
    label: 'Blocked at the edge',
    retryable: false,
    remedy: 'The edge is challenging or blocking this client. A retry from the same egress will fail the same way; use a browser session or a different egress.',
    test: (t) => /waf|challenge|captcha|cloudflare|access denied by|blocked by (the )?(edge|waf)|bot management/i.test(t),
  },
  {
    code: 'proxy',
    label: 'Proxy exit unreachable',
    retryable: true,
    remedy: 'The chosen egress proxy died or is unreachable. Refresh the proxy pool, or re-run without a proxy if you do not need egress protection. This is not a target firewall.',
    test: (t) => /proxy egress died|egress pool unavailable|proxy egress check failed|proxy.*(unreachable|dead|died)/i.test(t),
  },
  {
    code: 'network',
    label: 'Target unreachable',
    retryable: true,
    remedy: 'DNS, routing or the target firewall. A retry may succeed; check the host resolves and is up.',
    test: (t) => /dial tcp|no such host|connection refused|connection reset|i\/o timeout|context deadline|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EAI_AGAIN/i.test(t),
  },
  {
    code: 'timeout',
    label: 'Budget exhausted',
    retryable: true,
    remedy: 'Raise Budget under Advanced options, or narrow severity/tags and Max endpoints so the pass finishes.',
    test: (t) => /ran out of its|budget|timed out|timeout|stageShareExpired|stopped on schedule/i.test(t),
  },
  {
    code: 'killed',
    label: 'Stopped by operator',
    retryable: true,
    remedy: 'The kill switch or watchdog stopped this run. Re-run when ready.',
    test: (t) => /terminated by the operator|kill switch|watchdog|killed/i.test(t),
  },
  {
    code: 'crash',
    label: 'Process crashed silently',
    retryable: true,
    remedy: 'Exited non-zero with no output: usually OOM, EDR or an internal crash. Re-run and watch the Raw tab.',
    test: (t) => /printed nothing|exited with code|crashed inside the binary/i.test(t),
  },
];

const UNKNOWN = {
  code: 'unknown',
  label: 'Unclassified failure',
  retryable: false,
  remedy: 'No known signature matched. Read the stage diagnosis and the Raw tab before retrying.',
};

/**
 * Classify one failure.
 *
 * @param {object} input
 * @param {string} [input.status]      scan status: failed | killed | completed
 * @param {boolean} [input.timedOut]
 * @param {boolean} [input.wasKilled]
 * @param {string[]} [input.diagnoses] stage diagnosis sentences
 * @param {string[]} [input.stderr]    stderr tail lines
 * @param {string} [input.error]       transport error message
 * @returns {{code:string,label:string,retryable:boolean,remedy:string,evidence:string}}
 */
function classify(input = {}) {
  const status = String(input.status || '').toLowerCase();
  const parts = [
    ...(Array.isArray(input.diagnoses) ? input.diagnoses : []),
    ...(Array.isArray(input.stderr) ? input.stderr : []),
    input.error || '',
  ].map((s) => String(s || '')).filter(Boolean);
  const text = parts.join('\n');

  /* Flags are stronger evidence than text: the runner knows it timed out or was
     killed, and a diagnosis sentence may not mention it. */
  if (input.wasKilled || status === 'killed') {
    const hit = REASONS.find((r) => r.code === 'killed');
    return { ...hit, evidence: firstMatch(text, /terminated by the operator|kill switch|watchdog|killed/i) || 'scan status is killed' };
  }
  if (input.timedOut) {
    const hit = REASONS.find((r) => r.code === 'timeout');
    return { ...hit, evidence: firstMatch(text, /ran out of its|budget|timed out|timeout/i) || 'runner reported a timeout' };
  }

  for (const reason of REASONS) {
    if (reason.test(text)) {
      return { ...reason, evidence: firstMatch(text, reason) };
    }
  }

  /* A completed scan is not a failure; say so rather than inventing a cause. */
  if (status === 'completed') {
    return { code: 'none', label: 'No failure', retryable: false, remedy: '', evidence: 'scan completed' };
  }
  return { ...UNKNOWN, evidence: parts[0] ? String(parts[0]).slice(0, 200) : 'no diagnosis or stderr recorded' };
}

function firstMatch(text, reOrReason) {
  const lines = String(text || '').split('\n').map((l) => l.trim()).filter(Boolean);
  const test = reOrReason instanceof RegExp
    ? (l) => reOrReason.test(l)
    : (l) => reOrReason.test(l);
  return (lines.find(test) || '').slice(0, 200);
}

/** Aggregate many classified failures into a reason table. */
function tally(rows = []) {
  const byCode = new Map();
  for (const row of rows) {
    const c = row && row.code ? row : classify(row);
    const entry = byCode.get(c.code) || { code: c.code, label: c.label, retryable: c.retryable, count: 0 };
    entry.count += 1;
    byCode.set(c.code, entry);
  }
  const table = [...byCode.values()].sort((a, b) => b.count - a.count);
  return {
    total: rows.length,
    retryable: table.filter((r) => r.retryable).reduce((n, r) => n + r.count, 0),
    permanent: table.filter((r) => !r.retryable).reduce((n, r) => n + r.count, 0),
    reasons: table,
  };
}

module.exports = { classify, tally, REASONS, UNKNOWN };