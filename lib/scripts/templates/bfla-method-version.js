'use strict';

/**
 * BFLA - function-level authorization bypass through a method or version switch.
 *
 * The class that pays on an API is not "a 403 was absent". It is: an admin
 * *function* exists, a low-privilege identity is correctly refused when it asks
 * the ordinary way, and the same identity reaches that function by changing the
 * verb or the API version. All three legs are required. Any two of them is a
 * different, usually harmless, observation:
 *
 *   - denied + admin-denied  -> the route is not an admin function at all
 *   - admin-only + no bypass -> correct access control, report nothing
 *   - bypass-only, no control-> the endpoint answers everything; a 200 proves
 *                              nothing (this is how "IDOR" noise is made)
 *
 * The denial control must be a real app denial, not a WAF page: the engine
 * already refuses comparative findings whose baseline was a block, and this
 * template additionally requires the denial body to differ from the admin body.
 */

const ADMIN_ROLES = ['admin', 'staff', 'superuser', 'root'];
const ATTACK_ROLES = ['attacker', 'user', 'lowpriv', 'alice'];

function pickRole(names, preferred) {
  for (const want of preferred) {
    const hit = names.find((n) => n.toLowerCase() === want);
    if (hit) return hit;
  }
  return null;
}

function looksLikeSuccess(res) {
  return Boolean(res && res.ok && res.status >= 200 && res.status < 300);
}

/** The same function answered with a materially different payload. */
function differs(a, b) {
  if (!a || !b) return false;
  if (a.status !== b.status) return true;
  return String(a.body || '') !== String(b.body || '');
}

module.exports = {
  id: 'bfla-method-version',
  name: 'Function-level authorization bypass (method / API version)',
  category: 'Access Control',
  severity: 'High',
  description: 'Proves that a low-privilege identity reaches an admin function by switching the HTTP method or downgrading the API version. Requires three legs: the low-privilege identity is denied on the ordinary request, an admin identity succeeds on the same path, and the low-privilege identity succeeds after the method or version switch.',
  tags: ['bfla', 'access-control', 'authorization', 'api', 'method', 'version', 'non-intrusive'],
  intrusive: false,
  requires: ['roles'],
  params: [
    { name: 'path', label: 'Admin function path', default: '/admin/users', placeholder: '/api/admin/users' },
    { name: 'adminRole', label: 'Admin identity name', default: '', help: 'Role name from the scan roles. Empty = first of admin/staff/superuser/root.' },
    { name: 'lowRole', label: 'Low-privilege identity name', default: '', help: 'Role name from the scan roles. Empty = first of attacker/user/lowpriv/alice.' },
    { name: 'methods', label: 'Methods to try', default: 'PUT,PATCH,DELETE,POST' },
    { name: 'versionFrom', label: 'Version in the path', default: 'v2', placeholder: 'v2' },
    { name: 'versionTo', label: 'Downgrade to', default: 'v1', placeholder: 'v1' },
  ],

  async run(ctx) {
    const names = Array.isArray(ctx.roles) ? ctx.roles : [];
    if (names.length < 2) {
      ctx.log('fewer than two identities configured; a BFLA check needs an admin role and a low-privilege role');
      return;
    }

    const adminRole = String(ctx.params.adminRole || '').trim() || pickRole(names, ADMIN_ROLES);
    const lowRole = String(ctx.params.lowRole || '').trim() || pickRole(names, ATTACK_ROLES);

    if (!adminRole || !lowRole) {
      ctx.log(`could not resolve roles from [${names.join(', ')}]; set adminRole and lowRole explicitly`);
      return;
    }
    if (adminRole === lowRole) {
      ctx.log(`adminRole and lowRole resolve to the same identity (${adminRole}); difference cannot be measured`);
      return;
    }

    const path = String(ctx.params.path || '/admin/users');

    /* --- leg 1: the low-privilege identity is refused ------------------- */
    const denied = await ctx.http(path, { method: 'GET', as: lowRole });
    if (!denied.ok) { ctx.log(`control request failed: ${denied.error}`); return; }
    ctx.log(`low role GET ${path} -> ${denied.status}`);
    if (looksLikeSuccess(denied)) {
      ctx.log(`low role already succeeds on ${path}; that is horizontal/vertical access on the plain request, not a method bypass - leaving it to the IDOR templates`);
      return;
    }

    /* --- leg 2: the function is real - an admin reaches it -------------- */
    const admin = await ctx.http(path, { method: 'GET', as: adminRole });
    ctx.log(`admin role GET ${path} -> ${admin.ok ? admin.status : admin.error}`);
    if (!looksLikeSuccess(admin)) {
      ctx.log(`admin role does not succeed either (${admin.ok ? admin.status : admin.error}); ${path} is not an admin function or the admin identity is not entitled`);
      return;
    }
    if (!differs(denied, admin)) {
      ctx.log('the denied and admin responses are identical; no privilege boundary was demonstrated');
      return;
    }
    if (typeof ctx.control === 'function') ctx.control('control:admin-success');

    const evidenceBase = {
      adminRole,
      lowRole,
      control: { path, method: 'GET', lowStatus: denied.status, adminStatus: admin.status },
    };

    /* --- leg 3a: method switch ----------------------------------------- */
    const methods = String(ctx.params.methods || 'PUT,PATCH,DELETE,POST')
      .split(',')
      .map((m) => m.trim().toUpperCase())
      .filter((m) => m && m !== 'GET' && m !== 'HEAD' && m !== 'OPTIONS');

    for (const method of methods) {
      const res = await ctx.http(path, { method, as: lowRole });
      if (!res.ok) { ctx.log(`${method} ${path} failed: ${res.error}`); continue; }
      ctx.log(`low role ${method} ${path} -> ${res.status}`);
      if (!looksLikeSuccess(res)) continue;
      /* A 2xx alone is weak: a framework that answers 200 to every verb with an
         empty body would pass. Require the answer to carry the admin payload. */
      if (!differs(denied, res)) {
        ctx.log(`${method} answered ${res.status} but with the denial body; treating as no bypass`);
        continue;
      }
      ctx.finding({
        severity: 'High',
        title: `BFLA: ${lowRole} reaches ${path} via ${method}`,
        endpoint: res.url,
        confidence: 'confirmed',
        evidence: {
          ...evidenceBase,
          bypass: { kind: 'method', method, status: res.status, sample: String(res.body || '').slice(0, 400) },
        },
        remediation: 'Attach the role check to the route, not to one verb. In most frameworks the authorizer is registered per-method while the handler is per-path; require an explicit admin guard inside the handler (or a router-level middleware) so every verb and every HTTP-method override goes through it.',
      });
      return;
    }

    /* --- leg 3b: API version downgrade ---------------------------------- */
    const from = String(ctx.params.versionFrom || 'v2').trim();
    const to = String(ctx.params.versionTo || 'v1').trim();
    if (!from || !to || from === to || !path.includes(`/${from}/`)) {
      ctx.log(`no usable version segment: path "${path}" does not contain "/${from}/" (set versionFrom to a segment the path actually has)`);
      return;
    }

    const downgraded = path.replace(`/${from}/`, `/${to}/`);
    const res = await ctx.http(downgraded, { method: 'GET', as: lowRole });
    ctx.log(`low role GET ${downgraded} -> ${res.ok ? res.status : res.error}`);
    if (!res.ok || !looksLikeSuccess(res)) return;
    if (!differs(denied, res)) {
      ctx.log(`${downgraded} answered ${res.status} with the denial body; treating as no bypass`);
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `BFLA: ${lowRole} reaches ${downgraded} after an API version downgrade`,
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        ...evidenceBase,
        bypass: { kind: 'version', from, to, status: res.status, sample: String(res.body || '').slice(0, 400) },
      },
      remediation: `Retire ${to} or route it through the same authorizer as ${from}. A version namespace is not a security boundary: the older handler usually predates the role check that the newer one added.`,
    });
  },
};