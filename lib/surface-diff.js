'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.3 New-Deploy JS & Route Diff Watcher
 * ---------------------------------------------------------------------------
 * Compares two scans of the same target (`currentScanId` vs `previousScanId`)
 * across live hosts, discovered endpoints, and mined injection points
 * (`*.endpoints.txt`, `*.surface.json`) so ARTEX can hunt ONLY newly deployed
 * routes and parameters instead of re-spending tokens on unchanged surface.
 */

const fs = require('node:fs');
const path = require('node:path');
const redactor = require('./redact');

function normalizeEndpointIdentity(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) return '';
  try {
    const u = new URL(s);
    const paramNames = [...new Set([...u.searchParams.keys()].map((k) => k.toLowerCase()))].sort();
    const cleanPath = (u.pathname || '/').replace(/\/+$/, '') || '/';
    return `${u.origin.toLowerCase()}${cleanPath}${paramNames.length ? `?${paramNames.join('&')}` : ''}`;
  } catch (_) {
    return s.toLowerCase();
  }
}

function pointIdentity(p) {
  if (!p || typeof p !== 'object') return '';
  const ep = normalizeEndpointIdentity(p.url || '');
  const method = String(p.method || 'GET').toUpperCase();
  const loc = String(p.in || 'query').toLowerCase();
  const param = String(p.param || '').toLowerCase();
  return `${method}|${ep}|${loc}|${param}`;
}

function hostFromUrl(rawUrl) {
  try {
    return new URL(String(rawUrl || '')).hostname.toLowerCase();
  } catch (_) {
    return '';
  }
}

function loadScanSurfaceArtifacts(scanId, logDir) {
  const id = String(scanId || '').trim();
  const dir = String(logDir || '').trim();
  const endpoints = [];
  const points = [];
  const hosts = new Set();

  if (!id || !dir) {
    return { scanId: id, liveHosts: [], endpoints: [], points: [] };
  }

  const epFile = path.join(dir, `${id}.endpoints.txt`);
  if (fs.existsSync(epFile)) {
    try {
      const lines = fs.readFileSync(epFile, 'utf8').split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.trim();
        if (!/^https?:\/\//i.test(line)) continue;
        const clean = redactor.scrub(line);
        endpoints.push(clean);
        const h = hostFromUrl(clean);
        if (h) hosts.add(h);
      }
    } catch (_) { /* ignore unreadable artifact */ }
  }

  const surfFile = path.join(dir, `${id}.surface.json`);
  if (fs.existsSync(surfFile)) {
    try {
      const doc = JSON.parse(fs.readFileSync(surfFile, 'utf8'));
      const list = Array.isArray(doc && doc.points) ? doc.points : [];
      for (const p of list) {
        if (!p || !p.url) continue;
        const cleanUrl = redactor.scrub(String(p.url));
        const h = hostFromUrl(cleanUrl);
        if (h) hosts.add(h);
        points.push({
          url: cleanUrl,
          method: String(p.method || 'GET').toUpperCase(),
          in: String(p.in || 'query'),
          param: redactor.scrub(String(p.param || '')),
          contentType: p.contentType ? String(p.contentType).slice(0, 80) : null,
          operationName: p.operationName ? String(p.operationName).slice(0, 80) : null,
        });
      }
    } catch (_) { /* ignore malformed artifact */ }
  }

  return {
    scanId: id,
    liveHosts: [...hosts].sort(),
    endpoints: [...new Set(endpoints)],
    points,
  };
}

function diffSurfaces(current = {}, previous = null, { limit = 100 } = {}) {
  const cap = Math.max(1, Math.min(500, Number(limit) || 100));
  const curHosts = new Set((current.liveHosts || []).map((h) => String(h).toLowerCase()).filter(Boolean));
  const curEpMap = new Map();
  for (const ep of current.endpoints || []) {
    const k = normalizeEndpointIdentity(ep);
    if (k && !curEpMap.has(k)) curEpMap.set(k, redactor.scrub(String(ep)));
  }
  const curPtMap = new Map();
  for (const pt of current.points || []) {
    const k = pointIdentity(pt);
    if (k && !curPtMap.has(k)) curPtMap.set(k, pt);
  }

  if (!previous) {
    return {
      hasBaseline: false,
      currentScanId: current.scanId || null,
      previousScanId: null,
      hasChanges: curEpMap.size > 0 || curPtMap.size > 0,
      addedHosts: [...curHosts].slice(0, cap),
      removedHosts: [],
      addedEndpoints: [...curEpMap.values()].slice(0, cap),
      removedEndpoints: [],
      addedPoints: [...curPtMap.values()].slice(0, cap),
      removedPoints: [],
      counts: {
        addedHosts: curHosts.size,
        removedHosts: 0,
        addedEndpoints: curEpMap.size,
        removedEndpoints: 0,
        addedPoints: curPtMap.size,
        removedPoints: 0,
      },
      summary: `No previous scan for this target (${curEpMap.size} endpoint(s), ${curPtMap.size} param(s) in current scan).`,
    };
  }

  const prevHosts = new Set((previous.liveHosts || []).map((h) => String(h).toLowerCase()).filter(Boolean));
  const prevEpMap = new Map();
  for (const ep of previous.endpoints || []) {
    const k = normalizeEndpointIdentity(ep);
    if (k && !prevEpMap.has(k)) prevEpMap.set(k, redactor.scrub(String(ep)));
  }
  const prevPtMap = new Map();
  for (const pt of previous.points || []) {
    const k = pointIdentity(pt);
    if (k && !prevPtMap.has(k)) prevPtMap.set(k, pt);
  }

  const addedHosts = [...curHosts].filter((h) => !prevHosts.has(h));
  const removedHosts = [...prevHosts].filter((h) => !curHosts.has(h));
  const addedEndpoints = [...curEpMap.entries()].filter(([k]) => !prevEpMap.has(k)).map(([, v]) => v);
  const removedEndpoints = [...prevEpMap.entries()].filter(([k]) => !curEpMap.has(k)).map(([, v]) => v);
  const addedPoints = [...curPtMap.entries()].filter(([k]) => !prevPtMap.has(k)).map(([, v]) => v);
  const removedPoints = [...prevPtMap.entries()].filter(([k]) => !curPtMap.has(k)).map(([, v]) => v);

  const hasChanges = addedHosts.length > 0 || addedEndpoints.length > 0 || addedPoints.length > 0;
  const prevId = previous.scanId || 'previous';
  const summary = hasChanges
    ? `+${addedEndpoints.length} new endpoint(s), +${addedPoints.length} new param(s), +${addedHosts.length} new host(s) since ${prevId}`
    : `No new surface since ${prevId} (${removedEndpoints.length} removed)`;

  return {
    hasBaseline: true,
    currentScanId: current.scanId || null,
    previousScanId: previous.scanId || null,
    hasChanges,
    addedHosts: addedHosts.slice(0, cap),
    removedHosts: removedHosts.slice(0, cap),
    addedEndpoints: addedEndpoints.slice(0, cap),
    removedEndpoints: removedEndpoints.slice(0, cap),
    addedPoints: addedPoints.slice(0, cap),
    removedPoints: removedPoints.slice(0, cap),
    counts: {
      addedHosts: addedHosts.length,
      removedHosts: removedHosts.length,
      addedEndpoints: addedEndpoints.length,
      removedEndpoints: removedEndpoints.length,
      addedPoints: addedPoints.length,
      removedPoints: removedPoints.length,
    },
    summary,
  };
}

function findPreviousScanForTarget(scans = [], currentScan = null) {
  if (!currentScan || !Array.isArray(scans)) return null;
  const targetId = Number(currentScan.target_id);
  const curId = String(currentScan.id || '');
  const curStarted = String(currentScan.started_at || '');
  const candidates = scans.filter((s) => {
    if (!s || String(s.id) === curId) return false;
    if (Number(s.target_id) !== targetId) return false;
    if (curStarted && s.started_at && String(s.started_at) > curStarted) return false;
    return true;
  });
  candidates.sort((a, b) => String(b.started_at || '').localeCompare(String(a.started_at || '')));
  return candidates.find((s) => String(s.status || '').toLowerCase() === 'completed') || candidates[0] || null;
}

module.exports = {
  normalizeEndpointIdentity,
  pointIdentity,
  loadScanSurfaceArtifacts,
  diffSurfaces,
  findPreviousScanForTarget,
};
