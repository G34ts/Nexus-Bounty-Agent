'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX Findings Refresh, Scrubbed Traffic & Proof Lab Promotion Routes
 * Extracted from routes/artex-chat.js (Phase 3C).
 */

const artexPromote = require('../lib/artex-promote');

function registerArtexPromoteRoutes(app, {
  artexUpstream,
  artexClient,
  store,
  asyncRoute,
  scopeTargets = null,
  assertPublicHost = null,
  isOutOfScope = null,
  sanitizeFindingList,
}) {
  /* --------------- Phase 2: Findings refresh, traffic & Proof Lab promotion */

  async function resolveArtexFinding(taskId, findingId) {
    if (typeof artexUpstream.findingDetail === 'function') {
      const det = await artexUpstream.findingDetail(findingId);
      if (det.ok && det.data) {
        const obj = det.data.finding || det.data;
        if (obj && typeof obj === 'object' && (obj.id !== undefined || obj.name || obj.title)) {
          return { ok: true, finding: obj };
        }
      }
    }
    const listRes = await artexUpstream.taskFindings(taskId);
    if (!listRes.ok) {
      return {
        ok: false,
        status: listRes.status >= 400 ? listRes.status : 502,
        error: listRes.error || 'FINDINGS_UNAVAILABLE',
        detail: listRes.detail || 'Could not load ARTEX findings for task',
      };
    }
    const arr = Array.isArray(listRes.data) ? listRes.data : (listRes.data && listRes.data.findings) || [];
    const hit = arr.find((f) => String(f.id || f.finding_id || '') === String(findingId));
    if (!hit) {
      return { ok: false, status: 404, error: 'ARTEX_FINDING_NOT_FOUND', detail: `ARTEX finding #${findingId} not found on task #${taskId}` };
    }
    return { ok: true, finding: hit };
  }

  app.get('/api/artex/tasks/:id/findings', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const fRes = await artexUpstream.taskFindings(taskId);
    if (!fRes.ok) {
      return res.status(fRes.status >= 400 ? fRes.status : 502).json({
        ok: false,
        error: fRes.error || 'FINDINGS_FAILED',
        detail: fRes.detail || 'Could not load ARTEX findings',
      });
    }
    const findings = sanitizeFindingList(fRes.data);
    return res.json({ ok: true, taskId, count: findings.length, findings });
  }));

  app.get('/api/artex/tasks/:id/findings/:findingId/traffic', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const findingId = String(req.params.findingId || '').trim();
    if (!taskId || !findingId) return res.status(400).json({ ok: false, error: 'INVALID_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const trafficRes = typeof artexUpstream.findingTraffic === 'function'
      ? await artexUpstream.findingTraffic(findingId)
      : { ok: false, status: 404, data: null };
    const trafficData = trafficRes.ok ? trafficRes.data : null;
    const exchanges = artexPromote.scrubTrafficPreview(trafficData);
    const replayDraft = artexPromote.extractReplayDraft(trafficData, {});
    return res.json({
      ok: true,
      taskId,
      findingId,
      available: Boolean(trafficRes.ok && exchanges.length),
      exchanges,
      replayDraft,
    });
  }));

  app.post('/api/artex/tasks/:id/findings/:findingId/promote', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const findingId = String(req.params.findingId || '').trim();
    if (!taskId || !findingId) return res.status(400).json({ ok: false, error: 'INVALID_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }

    const body = req.body || {};
    const forceConflict = body.forceConflict === true;

    const [findingRes, trafficRes] = await Promise.all([
      resolveArtexFinding(taskId, findingId),
      typeof artexUpstream.findingTraffic === 'function'
        ? artexUpstream.findingTraffic(findingId).catch(() => ({ ok: false, data: null }))
        : Promise.resolve({ ok: false, data: null }),
    ]);

    if (!findingRes.ok) {
      return res.status(findingRes.status || 502).json({
        ok: false,
        error: findingRes.error,
        detail: findingRes.detail,
      });
    }

    const artexFinding = findingRes.finding;
    const trafficData = trafficRes && trafficRes.ok ? trafficRes.data : null;
    const endpoint = artexPromote.extractEndpointFromFinding(artexFinding, trafficData);

    /* Fail-closed scope & SSRF firewall: never import out-of-scope or private-CIDR URLs */
    let parsedUrl = null;
    try {
      parsedUrl = new URL(endpoint);
    } catch (_) {
      parsedUrl = null;
    }
    if (!parsedUrl || !['http:', 'https:'].includes(parsedUrl.protocol)) {
      return res.status(403).json({
        ok: false,
        error: 'OUT_OF_SCOPE',
        detail: `ARTEX finding endpoint "${endpoint || '(missing)'}" is not a valid http(s) URL`,
      });
    }
    const host = parsedUrl.hostname.toLowerCase();
    if (typeof isOutOfScope === 'function' && isOutOfScope(host)) {
      try { store.audit('artex.finding.promote.rejected', { taskId, findingId, host, code: 'OUT_OF_SCOPE' }); } catch (_) {}
      return res.status(403).json({
        ok: false,
        error: 'OUT_OF_SCOPE',
        detail: `Host ${host} is in Nexus's out-of-scope exclusion list`,
      });
    }
    if (scopeTargets && typeof scopeTargets.allows === 'function') {
      const sc = scopeTargets.allows(parsedUrl.toString());
      if (!sc.ok) {
        try { store.audit('artex.finding.promote.rejected', { taskId, findingId, host, code: 'OUT_OF_SCOPE', reason: sc.reason }); } catch (_) {}
        return res.status(403).json({
          ok: false,
          error: 'OUT_OF_SCOPE',
          detail: sc.reason || `${parsedUrl.toString()} is outside the imported program scope`,
        });
      }
    }
    if (typeof assertPublicHost === 'function') {
      const pub = await assertPublicHost(host);
      if (!pub.ok) {
        try { store.audit('artex.finding.promote.rejected', { taskId, findingId, host, code: 'OUT_OF_SCOPE', reason: pub.reason }); } catch (_) {}
        return res.status(403).json({
          ok: false,
          error: 'OUT_OF_SCOPE',
          detail: pub.reason || `Host ${host} resolves to a blocked private/internal address`,
        });
      }
    }

    /* Resolve linked scan & target */
    const links = artexClient.readLinks();
    const link = links.find((row) => String(row.taskId) === taskId) || null;
    const scanId = String(body.scanId || (link && link.scanId) || '').trim() || null;
    let targetRecord = null;
    if (scanId) {
      const scan = store.getScan(scanId);
      if (scan && scan.target_id) targetRecord = store.getTarget(scan.target_id);
    }
    if (!targetRecord) {
      targetRecord = store.getTargetByDomain(host);
      if (!targetRecord) {
        const parts = host.split('.');
        if (parts.length > 2) {
          targetRecord = store.getTargetByDomain(parts.slice(-2).join('.'));
        }
      }
    }
    if (!targetRecord) {
      try {
        targetRecord = store.createTarget({ apexDomain: host });
      } catch (_) {
        targetRecord = store.getTargetByDomain(host);
      }
    }
    if (!targetRecord) {
      return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND', detail: `Could not resolve Nexus target for ${host}` });
    }

    const nexusFindings = scanId
      ? [...store.allFindingsForScan(scanId), ...store.allFindings(500).filter((f) => Number(f.target_id) === Number(targetRecord.id))]
      : store.allFindings(500).filter((f) => Number(f.target_id) === Number(targetRecord.id));
    /* De-duplicate combined array by finding id */
    const seenIds = new Set();
    const uniqueNexus = nexusFindings.filter((f) => {
      if (!f || seenIds.has(f.id)) return false;
      seenIds.add(f.id);
      return true;
    });

    const plan = artexPromote.planPromotion({
      nexusFindings: uniqueNexus,
      artexFinding: { ...artexFinding, endpoint: parsedUrl.toString() },
      taskId,
      forceConflict,
    });

    const normalized = artexPromote.normalizeArtexFindingForNexus(
      { ...artexFinding, endpoint: parsedUrl.toString() },
      {
        taskId,
        scanId,
        traffic: trafficData,
        conflictOverride: plan.conflictOverride === true,
        conflictingFindingId: plan.conflictingFinding ? plan.conflictingFinding.id : null,
      },
    );

    if (plan.action === 'conflict') {
      const cf = plan.conflictingFinding;
      try {
        store.audit('artex.finding.promote.conflict', {
          taskId,
          findingId,
          conflictingFindingId: cf.id,
          key: plan.key,
        });
      } catch (_) {}
      return res.status(409).json({
        ok: false,
        error: 'CONFLICT_REFUTED',
        detail: plan.detail,
        conflictingFinding: {
          id: cf.id,
          title: cf.title,
          endpoint: cf.endpoint,
          technical_assessment: cf.technical_assessment || 'refuted',
          reporting_disposition: cf.reporting_disposition || 'not_assessed',
          review_reason: cf.review_reason || null,
          triage: cf.triage || null,
        },
        replayDraft: normalized.replayDraft,
      });
    }

    if (plan.action === 'existing') {
      try {
        store.audit('artex.finding.promote.existing', {
          taskId,
          findingId,
          nexusFindingId: plan.existingFinding.id,
          key: plan.key,
        });
      } catch (_) {}
      return res.status(200).json({
        ok: true,
        created: false,
        finding: plan.existingFinding,
        replayDraft: normalized.replayDraft,
      });
    }

    /* Insert strictly as an UNVERIFIED, UNREVIEWED candidate (never reportable until proven in Proof Lab!) */
    const inserted = store.addFinding({
      targetId: targetRecord.id,
      scanId,
      severity: normalized.severity,
      title: normalized.title,
      endpoint: normalized.endpoint,
      verified: false,
      rawProof: normalized.rawProof,
      templateId: normalized.templateId,
      tags: normalized.tags,
      confidence: null,
      triage: null,
    });
    let fullRow = (inserted && inserted.id && store.getFinding(inserted.id)) || inserted;
    if (fullRow && fullRow.id && inserted && inserted.created !== false && typeof store.setReview === 'function') {
      try {
        fullRow = store.setReview(fullRow.id, {
          technical_assessment: 'unreviewed',
          reporting_disposition: 'not_assessed',
          reason: plan.conflictOverride && plan.conflictingFinding
            ? `Promoted from ARTEX task #${taskId} finding #${findingId} (explicit override of refuted #${plan.conflictingFinding.id})`
            : `Promoted from ARTEX task #${taskId} finding #${findingId}`,
          reviewer: 'artex-promote',
        });
      } catch (_) { /* keep row even if review history write fails */ }
    }
    try {
      store.audit('artex.finding.promote', {
        taskId,
        artexFindingId: findingId,
        nexusFindingId: fullRow && fullRow.id,
        targetId: targetRecord.id,
        scanId,
        conflictOverride: plan.conflictOverride === true,
      });
    } catch (_) {}

    return res.status(inserted && inserted.created === false ? 200 : 201).json({
      ok: true,
      created: inserted ? inserted.created !== false : true,
      finding: fullRow,
      replayDraft: normalized.replayDraft,
    });
  }));
}

module.exports = { registerArtexPromoteRoutes };
