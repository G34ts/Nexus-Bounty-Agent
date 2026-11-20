'use strict';
const util = require('../util');

module.exports = {
  id: 'default-creds',
  name: 'Default / weak login credentials',
  category: 'Access control',
  severity: 'High',
  proofVersion: 2,
  description: 'Parses the login form, then tries a short list of vendor and weak credentials. A redirect to a dashboard or a response that drops the invalid-credentials message is a valid login. Keep the list short; this is a credential test, not a password spray.',
  tags: ['credentials', 'login', 'intrusive'],
  intrusive: true,
  params: [
    { name: 'path', label: 'Login path', default: '/login', placeholder: '/login' },
    { name: 'userField', label: 'Username field', default: 'username' },
    { name: 'passField', label: 'Password field', default: 'password' },
    { name: 'users', label: 'Usernames', default: 'admin' },
    { name: 'passwords', label: 'Passwords', default: 'admin,password,123456' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/login');
    const userField = String(ctx.params.userField || 'username');
    const passField = String(ctx.params.passField || 'password');
    const users = String(ctx.params.users || 'admin').split(',').map((s) => s.trim()).filter(Boolean).slice(0, 5);
    const passwords = String(ctx.params.passwords || 'admin,password,123456').split(',').map((s) => s.trim()).filter(Boolean).slice(0, 8);
    const page = await ctx.http(path);
    if (!page.ok) { ctx.log(`login page failed: ${page.error}`); return; }
    const forms = util.extractForms(page.body, page.url);
    const form = forms.find((candidate) => candidate.method === 'POST') || forms[0];
    const action = form?.action || page.url;
    const hidden = {};
    for (const input of form?.inputs || []) if (input.type === 'hidden' && input.value) hidden[input.name] = input.value;
    ctx.log(`form ${form ? 'found' : 'not found'}, action=${action}, hidden=${Object.keys(hidden).join(',') || '-'}`);

        /* The success heuristic below is a set of guesses about what a logged-in
           page looks like. Without a control it fires on any endpoint whose reply
           lacks the word "invalid" - a 200 error page, a JSON stub, a rate-limit
           notice. So first send a password that cannot be right and require the
           endpoint to REFUSE it. If the nonsense pair also looks like success, the
           heuristic cannot distinguish anything and the template must stay quiet. */
        const looksLikeSuccess = (res, pageBody) => {
          const text = String(res.body || '');
          const location = String(res.location || '');
          return (res.status >= 300 && res.status < 400 && !/(login|error|invalid|fail)/i.test(location))
            || /dashboard|welcome|logout|sign out/i.test(text)
            || (!/invalid|incorrect|wrong|failed|bad credentials/i.test(text) && res.status === 200 && /login|sign in/i.test(pageBody) && !/login/i.test(location));
        };

        const nonsenseUser = `nexus-${ctx.marker('')}`;
        const nonsensePass = ctx.marker('pw');
        const controlBody = new URLSearchParams({ ...hidden, [userField]: nonsenseUser, [passField]: nonsensePass }).toString();
        const controlRes = await ctx.http(action, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: controlBody,
        });
        if (!controlRes.ok) { ctx.log(`control request failed: ${controlRes.error}`); return; }
        if (typeof ctx.control === 'function') ctx.control('control:nonsense-credentials-refused');
        if (looksLikeSuccess(controlRes, String(page.body || ''))) {
          ctx.log(`a nonsense credential pair also reads as success (${controlRes.status}); the login response cannot distinguish a valid pair, so no finding`);
          return;
        }
        ctx.log(`control: nonsense pair refused (${controlRes.status})`);

        let attempts = 0;
        for (const user of users) {
          for (const password of passwords) {
            if (attempts >= 10) { ctx.log('attempt cap reached'); return; }
            attempts += 1;
            const body = new URLSearchParams({ ...hidden, [userField]: user, [passField]: password }).toString();
            const res = await ctx.http(action, {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body,
            });
            if (!res.ok) { ctx.log(`${user}:${password} → ${res.error}`); continue; }
            const text = String(res.body || '');
            const location = String(res.location || '');
            const success = looksLikeSuccess(res, String(page.body || ''));
            ctx.log(`${user}:${password} → ${res.status} ${location ? `→ ${location}` : ''} success=${success}`);
            if (!success) continue;
            ctx.finding({
              severity: 'High',
              title: `Valid weak credentials: ${user}/${password}`,
              endpoint: res.url,
              param: userField,
              payload: `${user}:${password}`,
              confidence: 'likely',
              evidence: {
                username: user,
                password: '[REDACTED]',
                status: res.status,
                location: location || null,
                control: { refusedStatus: controlRes.status, meaning: 'a nonsense pair is refused, so this response differs because the pair was accepted' },
                sample: text.slice(0, 300),
              },
            });
            return;
          }
        }
        ctx.log(`${attempts} attempt(s), no valid pair`);
          },
        };
