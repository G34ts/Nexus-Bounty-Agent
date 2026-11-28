'use strict';

/**
 * NEXUS-BOUNTY :: Phase 2 Verified Secret Detection Stage (trufflesecurity/trufflehog)
 * ---------------------------------------------------------------------------
 * Scans JS bundles & source maps already fetched by Nexus (`mineJsEndpoints`)
 * offline via `trufflehog filesystem --json --no-update --only-verified`.
 *
 * Security & Policy Guardrails:
 *   - `shell: false`, temp dir `0o700` cleaned in `finally`, `killTree` on timeout.
 *   - NEVER stores raw credentials in SQLite, logs, UI, or MCP responses.
 *     Every secret is masked (`prefix...suffix`) and scrubbed via `lib/redact.js`.
 *   - Respects active program exclusions (`api_key_disclosure`, `third_party_secrets`).
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const redactor = require('./redact');

const MAX_BUNDLES_DEFAULT = 40;
const MAX_BUNDLE_BYTES = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 45_000;

const SECRET_EXCLUSIONS = new Set([
  'api_key_disclosure',
  'third_party_secrets',
  'secret_disclosure',
]);

function normClass(raw) {
  return String(raw || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
}

function maskSecret(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length <= 10) return '[redacted]';
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function classifyDetectorSeverity(detectorName, verified) {
  if (!verified) return 'low';
  const d = String(detectorName || '').toLowerCase();
  if (/aws|gcp|azure|stripe|github|gitlab|slack|twilio|sendgrid|database|postgres|mongodb|redis|privatekey|jwt|okta|auth0|shopify/.test(d)) {
    return 'high';
  }
  return 'medium';
}

function spawnCollect(cmd, args, { timeoutMs = DEFAULT_TIMEOUT_MS, killTree = null } = {}) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let child;
    const finish = (code, err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child && child.exitCode === null) {
        try {
          if (typeof killTree === 'function') killTree(child.pid);
          else child.kill('SIGKILL');
        } catch (_) { /* already dead */ }
      }
      resolve({ code, stdout, stderr, error: err || null });
    };
    const timer = setTimeout(() => finish(-1, 'timeout'), Math.max(5000, Number(timeoutMs) || DEFAULT_TIMEOUT_MS));
    try {
      child = spawn(cmd, args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      finish(-1, err.message);
      return;
    }
    child.stdout.on('data', (chunk) => {
      if (stdout.length < 4 * 1024 * 1024) stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < 8192) stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => finish(-1, err.message));
    child.on('close', (code) => finish(code ?? 0, null));
  });
}

async function runTrufflehogStage({
  tool,
  bundles = [],
  onlyVerified = true,
  excludedClasses = [],
  respectExclusions = true,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBundles = MAX_BUNDLES_DEFAULT,
  killTree = null,
} = {}) {
  if (!tool || !tool.ok || !tool.cmd) {
    return {
      ok: true,
      skipped: (tool && tool.reason) || 'trufflehog binary not installed',
      bundlesScanned: 0,
      findings: [],
    };
  }

  if (respectExclusions && Array.isArray(excludedClasses)) {
    const matched = excludedClasses.map(normClass).find((c) => SECRET_EXCLUSIONS.has(c));
    if (matched) {
      return {
        ok: true,
        skipped: `program excludes ${matched}`,
        bundlesScanned: 0,
        findings: [],
      };
    }
  }

  const validBundles = (Array.isArray(bundles) ? bundles : [])
    .filter((b) => b && typeof b.text === 'string' && b.text.length > 0 && b.url)
    .slice(0, Math.max(1, Number(maxBundles) || MAX_BUNDLES_DEFAULT));

  if (!validBundles.length) {
    return {
      ok: true,
      skipped: 'no JS bundles to scan',
      bundlesScanned: 0,
      findings: [],
    };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-thog-'));
  try {
    try { fs.chmodSync(tmpDir, 0o700); } catch (_) { /* windows */ }
    const fileToUrl = new Map();
    let idx = 0;

    for (const b of validBundles) {
      const name = `bundle_${idx++}_${crypto.randomBytes(3).toString('hex')}.js`;
      const full = path.join(tmpDir, name);
      fs.writeFileSync(full, b.text.slice(0, MAX_BUNDLE_BYTES), 'utf8');
      fileToUrl.set(full, b.url);
      fileToUrl.set(name, b.url);
    }

    const args = [
      ...(Array.isArray(tool.baseArgs) ? tool.baseArgs : []),
      'filesystem',
      '--json',
      '--no-update',
      ...(onlyVerified ? ['--only-verified'] : []),
      tmpDir,
    ];

    const res = await spawnCollect(tool.cmd, args, { timeoutMs, killTree });
    const findings = [];
    const dedupe = new Set();

    for (const line of String(res.stdout || '').split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t[0] !== '{') continue;
      let rec;
      try { rec = JSON.parse(t); } catch (_) { continue; }
      const detector = String(rec.DetectorName || rec.DetectorType || '').trim();
      if (!detector) continue;
      const verified = Boolean(rec.Verified);
      if (onlyVerified && !verified) continue;

      const fsMeta = rec.SourceMetadata && rec.SourceMetadata.Data && rec.SourceMetadata.Data.Filesystem
        ? rec.SourceMetadata.Data.Filesystem
        : {};
      const matchedFile = String(fsMeta.file || '');
      const lineNo = Number(fsMeta.line) || null;
      const sourceUrl = fileToUrl.get(matchedFile) || fileToUrl.get(path.basename(matchedFile)) || validBundles[0].url;
      const masked = maskSecret(rec.Raw || rec.RawV2 || rec.Redacted || '');

      const key = `${detector}|${sourceUrl}|${masked}`;
      if (dedupe.has(key)) continue;
      dedupe.add(key);

      const safeEndpoint = redactor.scrub(sourceUrl);
      const severity = classifyDetectorSeverity(detector, verified);
      const proofObj = {
        source: 'trufflehog',
        detector,
        verified,
        endpoint: safeEndpoint,
        line: lineNo,
        maskedHint: masked,
        verificationNote: verified
          ? 'TruffleHog live-verified credential against provider API (raw value redacted at ingest).'
          : 'Unverified secret candidate (raw value redacted at ingest).',
      };

      findings.push({
        severity,
        title: `${verified ? 'Verified' : 'Candidate'} ${detector} secret exposed in JavaScript bundle`,
        endpoint: safeEndpoint,
        templateId: `trufflehog:${detector.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
        tags: verified ? 'secret,trufflehog,verified,js' : 'secret,trufflehog,js',
        matcher: `${detector}:${masked}`,
        confidence: verified ? 'high' : 'low',
        verified,
        rawProof: JSON.stringify(proofObj),
      });
    }

    return {
      ok: true,
      skipped: null,
      bundlesScanned: idx,
      findings,
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) { /* ignore */ }
  }
}

module.exports = { runTrufflehogStage, maskSecret, classifyDetectorSeverity };
