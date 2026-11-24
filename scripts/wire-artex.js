#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: One-command ARTEX + Opus 5.5 auto-wiring CLI
 * ---------------------------------------------------------------------------
 * Eliminates the manual multi-step ARTEX setup:
 *   1. Checks Nexus (/api/health, /api/artex/status) and ARTEX (/api/ready).
 *   2. Verifies the active LLM profile in ARTEX (highlights Opus 5.5 if active).
 *   3. Upserts the Nexus Streamable HTTP MCP server in ARTEX with ARTEX_BRIDGE_TOKEN.
 *   4. Grants MCP + nexus-bounty skill visibility to worker, planner, mainagent, goals.
 *   5. Optionally installs config/artex/skills/nexus-bounty/SKILL.md into --skill-dir.
 *   6. Runs a live Nexus MCP protocol self-test to confirm readiness.
 *
 * Usage:
 *   ARTEX_URL=http://127.0.0.1:8787 \
 *   ARTEX_TOKEN=<artex-jwt> \
 *   ARTEX_BRIDGE_TOKEN=<nexus-bridge-token> \
 *   npm run artex:wire -- [--nexus-url http://127.0.0.1:3000] [--mcp-url http://127.0.0.1:3000/mcp] [--skill-dir C:/artex-local/artex/skills]
 */

const fs = require('node:fs');
const path = require('node:path');
const artexClient = require('../lib/artex-client');

function arg(flag, fallback = '') {
  const idx = process.argv.indexOf(flag);
  if (idx >= 0 && process.argv[idx + 1] && !process.argv[idx + 1].startsWith('--')) {
    return process.argv[idx + 1];
  }
  return fallback;
}

const NEXUS_URL = (arg('--nexus-url', process.env.NEXUS_URL || 'http://127.0.0.1:3000')).replace(/\/+$/, '');
const MCP_URL = arg('--mcp-url', process.env.NEXUS_MCP_URL || `${NEXUS_URL}/mcp`);
const ARTEX_URL = arg('--artex-url', process.env.ARTEX_URL || 'http://127.0.0.1:8787');
const ARTEX_TOKEN = process.env.ARTEX_TOKEN || '';
const BRIDGE_TOKEN = process.env.ARTEX_BRIDGE_TOKEN || '';
const SKILL_DIR = arg('--skill-dir', process.env.ARTEX_SKILL_DIR || '');
const AGENTS = ['worker', 'planner', 'mainagent', 'goals'];

async function getJson(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(10_000) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { json = null; }
  return { ok: res.ok, status: res.status, json, text };
}

(async () => {
  console.log('\nNEXUS-BOUNTY × ARTEX auto-wire');
  console.log(`  nexus : ${NEXUS_URL}`);
  console.log(`  mcp   : ${MCP_URL}`);
  console.log(`  artex : ${ARTEX_URL}`);

  /* 1. Verify Nexus is up and bridge is enabled */
  const nxHealth = await getJson(`${NEXUS_URL}/api/health`).catch((e) => ({ ok: false, status: 0, text: e.message }));
  if (!nxHealth.ok) {
    console.error(`\n[FAIL] Nexus unreachable at ${NEXUS_URL}: ${nxHealth.text || `HTTP ${nxHealth.status}`}`);
    process.exit(1);
  }
  const nxStatus = await getJson(`${NEXUS_URL}/api/artex/status`);
  if (!nxStatus.ok || !nxStatus.json || !nxStatus.json.enabled) {
    console.error('\n[FAIL] Nexus ARTEX MCP bridge is disabled. Start Nexus with ARTEX_BRIDGE_TOKEN set.');
    process.exit(1);
  }
  console.log(`  [OK]   Nexus bridge ready (${(nxStatus.json.tools || []).length} read-only tools)`);

  /* 2. Install Opus 5.5 skill if --skill-dir provided */
  let installedSkill = false;
  if (SKILL_DIR) {
    const src = path.join(__dirname, '..', 'config', 'artex', 'skills', 'nexus-bounty', 'SKILL.md');
    const dstDir = path.join(path.resolve(SKILL_DIR), 'nexus-bounty');
    const dst = path.join(dstDir, 'SKILL.md');
    fs.mkdirSync(dstDir, { recursive: true });
    fs.copyFileSync(src, dst);
    installedSkill = true;
    console.log(`  [OK]   Installed Opus 5.5 skill -> ${dst}`);
  } else {
    console.log('  [INFO] Pass --skill-dir <artex-skills-dir> to also install the nexus-bounty Opus 5.5 skill.');
  }

  /* 3. Verify ARTEX health & readiness */
  const client = artexClient.createClient({ url: ARTEX_URL, token: ARTEX_TOKEN });
  const health = await client.health();
  if (!health.ok) {
    console.error(`\n[FAIL] ARTEX not ready at ${ARTEX_URL}: ${health.health.detail || health.ready.detail || 'unreachable'}`);
    process.exit(1);
  }
  console.log(`  [OK]   ARTEX healthy & ready (${health.ms} ms)`);

  /* 4. Check LLM profile (Opus 5.5 visibility) */
  const profiles = await client.listLlmProfiles();
  if (profiles.ok) {
    const list = Array.isArray(profiles.data) ? profiles.data : (profiles.data && profiles.data.profiles) || [];
    const active = list.find((p) => p.active || p.is_active || p.enabled) || list[0];
    if (active) {
      console.log(`  [OK]   ARTEX LLM profile: ${active.name || active.model || 'configured'} (${active.model || 'unknown model'})`);
    } else {
      console.log('  [WARN] No LLM profiles returned by ARTEX — ensure Opus 5.5 is active in System -> Models.');
    }
  } else {
    console.error(`\n[FAIL] Could not authenticate to ARTEX (${profiles.error}: ${profiles.detail})`);
    console.error('       Set ARTEX_TOKEN (or ARTEX_USER + ARTEX_PASSWORD) and re-run.');
    process.exit(1);
  }

  /* 5. Upsert Nexus MCP server in ARTEX */
  if (!BRIDGE_TOKEN) {
    console.error('\n[FAIL] ARTEX_BRIDGE_TOKEN env var is required to register the Bearer header in ARTEX.');
    process.exit(1);
  }
  const existingMcp = await client.listMcpServers();
  const servers = existingMcp.ok
    ? (Array.isArray(existingMcp.data) ? existingMcp.data : (existingMcp.data && existingMcp.data.servers) || [])
    : [];
  let nexusMcp = servers.find((s) => String(s.name || '').toLowerCase() === 'nexus' || String(s.url || '') === MCP_URL);
  if (!nexusMcp) {
    const created = await client.registerMcpServer({ name: 'nexus', url: MCP_URL, bridgeToken: BRIDGE_TOKEN });
    if (!created.ok) {
      console.error(`\n[FAIL] Failed to register Nexus MCP server in ARTEX: ${created.error} (${created.detail})`);
      process.exit(1);
    }
    nexusMcp = created.data && (created.data.server || created.data);
    console.log(`  [OK]   Registered Nexus MCP server in ARTEX (id=${nexusMcp && nexusMcp.id})`);
  } else {
    console.log(`  [OK]   Found existing Nexus MCP server in ARTEX (id=${nexusMcp.id}, url=${nexusMcp.url})`);
  }

  /* 6. Refresh MCP tool cache in ARTEX & grant agent visibility */
  const mcpId = Number(nexusMcp && nexusMcp.id);
  if (Number.isInteger(mcpId) && mcpId > 0) {
    const refreshed = await client.refreshMcpServer(mcpId);
    if (refreshed.ok) {
      const count = Array.isArray(refreshed.data && refreshed.data.tools) ? refreshed.data.tools.length : 0;
      console.log(`  [OK]   ARTEX refreshed Nexus MCP tool cache (${count} tool(s) discovered)`);
    } else {
      console.log(`  [WARN] Could not refresh MCP tool cache: ${refreshed.error} (${refreshed.detail})`);
    }
    for (const agentKey of AGENTS) {
      const current = await client.getAgentVisibility(agentKey);
      const curMcp = (current.ok && current.data && Array.isArray(current.data.mcp)) ? current.data.mcp.map(Number) : [];
      const curSkills = (current.ok && current.data && Array.isArray(current.data.skill)) ? current.data.skill : [];
      const nextMcp = [...new Set([...curMcp, mcpId])];
      const nextSkill = installedSkill ? [...new Set([...curSkills, 'nexus-bounty'])] : curSkills;
      const updated = await client.setAgentVisibility(agentKey, { mcp: nextMcp, skill: nextSkill });
      if (updated.ok) {
        console.log(`  [OK]   Granted visibility to ${agentKey} (mcp=${JSON.stringify(nextMcp)}, skill=${JSON.stringify(nextSkill)})`);
      } else {
        console.log(`  [WARN] Could not update visibility for ${agentKey}: ${updated.error} (${updated.detail})`);
      }
    }
  } else {
    console.log('  [WARN] ARTEX did not return a numeric MCP server id; grant agent visibility in System -> Agents.');
  }

  /* 7. Protocol self-test */
  const testRes = await getJson(`${NEXUS_URL}/api/artex/test`);
  if (testRes.ok && testRes.json && testRes.json.ok) {
    console.log(`  [OK]   Nexus MCP self-test passed (${testRes.json.tools.length} tools in ${testRes.json.ms} ms)`);
  } else {
    console.log(`  [WARN] Nexus self-test returned ${testRes.status}: ${testRes.text}`);
  }

  console.log('\nDone! Next: open Nexus -> ARTEX -> pick a scan -> click "Create ARTEX Task" (or paste the Handoff Bundle into ARTEX).\n');
})().catch((err) => {
  console.error(`\n[ERROR] ${err.message || err}`);
  process.exit(1);
});
