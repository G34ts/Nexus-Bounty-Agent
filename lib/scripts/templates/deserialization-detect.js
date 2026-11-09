'use strict';

module.exports = {
  id: 'deserialization-detect',
  name: 'Unsafe deserialization reachable',
  category: 'Injection',
  severity: 'High',
  description: 'Sends the magic prefixes of Java, PHP, Python pickle, node-serialize and .NET BinaryFormatter streams. A response that names the deserializer proves the body reaches an object parser; gadget availability is the next step, not this one.',
  tags: ['deserialization', 'java', 'php', 'pickle'],
  params: [
    { name: 'path', label: 'Deserialization endpoint', default: '/deser', placeholder: '/api/import' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/deser');
    const payloads = [
      { label: 'Java serialized', body: 'aced0005737200116a6176612e7574696c2e486173684d6170', type: 'text/plain' },
      { label: 'fastjson @type', body: '{"@type":"java.lang.AutoCloseable","name":"x"}', type: 'application/json' },
      { label: 'PHP object', body: 'O:8:"stdClass":0:{}', type: 'text/plain' },
      { label: 'node-serialize', body: '{"rce":"_$$ND_FUNC$$_function(){return 1}()"}', type: 'application/json' },
      { label: 'Python pickle', body: 'gASVCAAAAAAAAACMBnBpY2tsZQqUjQEu', type: 'text/plain' },
      { label: '.NET BinaryFormatter', body: 'AAEAAAD/////AQAAAAAAAAAMAgAAAHBTeXN0ZW0=', type: 'text/plain' },
    ];
    for (const test of payloads) {
      const res = await ctx.http(path, {
        method: 'POST',
        headers: { 'Content-Type': test.type },
        body: test.body,
      });
      if (!res.ok) { ctx.log(`${test.label}: ${res.error}`); continue; }
      const body = String(res.body || '');
      const hit = /"deserializer"\s*:\s*"[^"]+"|gadget chain|unserialize|ObjectInputStream|pickle/i.test(body);
      ctx.log(`${test.label} → ${res.status} deserializer=${hit}`);
      if (!hit) continue;
      ctx.finding({
        severity: 'High',
        title: `Unsafe deserialization reachable (${test.label})`,
        endpoint: res.url,
        payload: test.body.slice(0, 120),
        confidence: 'confirmed',
        evidence: { format: test.label, status: res.status, sample: body.slice(0, 500) },
      });
      return;
    }
  },
};
