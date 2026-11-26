'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX Horizontal Exploration Graph & Broadcast Board
 * Extracted from public/artex-chat.js (Phase 3D).
 */
(() => {
  window.NexusArtex = window.NexusArtex || {};

  window.NexusArtex.createGraphModule = function createGraphModule(ctx) {
    const {
      byId,
      activeTaskId,
      nexusTokenHeader,
      rerunSingleIntent,
      switchTab,
      selectSession,
    } = ctx;

  /* ------------------------------------ Horizontal Exploration Graph */

  const graphState = {
    nodes: [],
    edges: [],
    kindFilter: '',
    search: '',
    zoom: 1,
    selectedId: null,
  };

  let lastGraphFetchMs = 0;
  async function loadGraph({ force = false } = {}) {
    const taskId = activeTaskId();
    const vp = byId('artex-graph-viewport');
    const stats = byId('artex-graph-stats');
    if (!vp) return;
    if (!force && Date.now() - lastGraphFetchMs < 3000) return;
    lastGraphFetchMs = Date.now();
    if (!taskId) {
      vp.textContent = '';
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'Enter a task id to load its horizontal Exploration graph.';
      vp.appendChild(empty);
      return;
    }
    if (stats) stats.textContent = `Loading graph for task #${taskId}…`;
    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/graph`, { headers: nexusTokenHeader() });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        vp.textContent = '';
        const err = document.createElement('div');
        err.className = 'artex-chat-empty';
        err.textContent = `Graph unavailable: ${body.detail || body.error || `HTTP ${res.status}`}`;
        vp.appendChild(err);
        return;
      }
      graphState.nodes = Array.isArray(body.nodes) ? body.nodes : [];
      graphState.edges = Array.isArray(body.edges) ? body.edges : [];
      const tabBadge = byId('artex-tab-graph-n');
      if (tabBadge) tabBadge.textContent = String(graphState.nodes.length);
      renderHorizontalGraph();
    } catch (err) {
      if (stats) stats.textContent = `Graph error: ${err.message}`;
    }
  }

  function semanticColumnForNode(n) {
    if (n.state === 'origin') return 0;
    switch (n.type) {
      case 'goal': return 1;
      case 'intent': return 2;
      case 'hint': return 2;
      case 'fact': return 3;
      case 'finding': return 4;
      default: return 3;
    }
  }

  function renderHorizontalGraph() {
    const vp = byId('artex-graph-viewport');
    const stats = byId('artex-graph-stats');
    if (!vp) return;
    vp.textContent = '';

    const kindF = graphState.kindFilter;
    const q = graphState.search.trim().toLowerCase();
    const visibleNodes = graphState.nodes.filter((n) => {
      if (kindF && n.type !== kindF && n.state !== 'origin') return false;
      if (q && !`${n.id} ${n.type} ${n.state} ${n.label} ${n.summary} ${n.vulnclass || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });

    if (!visibleNodes.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = graphState.nodes.length ? 'No graph nodes match the current filter.' : 'No graph nodes recorded for this task yet.';
      vp.appendChild(empty);
      if (stats) stats.textContent = `0 / ${graphState.nodes.length} nodes shown`;
      return;
    }

    const visSet = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = graphState.edges.filter((e) => visSet.has(e.src) && visSet.has(e.dst));

    /* Compute horizontal columns (left -> right):
       Origin (col 0) -> Goals (col 1) -> Intents/Hints (col 2) -> Facts (col 3) -> Findings (col 4+)
       Push deeper derived/chained nodes further right cleanly. */
    const colOf = new Map();
    for (const n of visibleNodes) colOf.set(n.id, semanticColumnForNode(n));
    for (let pass = 0; pass < 3; pass += 1) {
      for (const e of visibleEdges) {
        const sc = colOf.get(e.src);
        const dc = colOf.get(e.dst);
        if (sc !== undefined && dc !== undefined && dc <= sc && sc < 5) {
          colOf.set(e.dst, Math.min(5, sc + 1));
        }
      }
    }

    const columns = new Map();
    for (const n of visibleNodes) {
      const c = colOf.get(n.id) ?? 3;
      if (!columns.has(c)) columns.set(c, []);
      columns.get(c).push(n);
    }
    const sortedCols = [...columns.keys()].sort((a, b) => a - b);
    const COL_TITLES = { 0: 'Origin', 1: 'Goals', 2: 'Intents & Hints', 3: 'Facts & Evidence', 4: 'Findings & Chains', 5: 'Deep Findings' };

    const NODE_W = 228;
    const NODE_H = 74;
    const COL_GAP = 72;
    const ROW_GAP = 14;
    const PAD_X = 20;
    const PAD_Y = 44;

    const pos = new Map();
    let maxRows = 1;
    sortedCols.forEach((colKey, colIdx) => {
      const list = columns.get(colKey);
      list.sort((a, b) => Number(a.id) - Number(b.id));
      if (list.length > maxRows) maxRows = list.length;
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      list.forEach((n, rowIdx) => {
        const y = PAD_Y + rowIdx * (NODE_H + ROW_GAP);
        pos.set(n.id, { x, y });
      });
    });

    const stageW = Math.max(760, PAD_X * 2 + sortedCols.length * NODE_W + Math.max(0, sortedCols.length - 1) * COL_GAP);
    const stageH = Math.max(420, PAD_Y + maxRows * (NODE_H + ROW_GAP) + 28);

    const stage = document.createElement('div');
    stage.className = 'artex-graph-stage';
    stage.style.width = `${stageW}px`;
    stage.style.height = `${stageH}px`;
    stage.style.transform = `scale(${graphState.zoom})`;

    /* Column header pills */
    sortedCols.forEach((colKey, colIdx) => {
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      const hdr = document.createElement('div');
      hdr.className = 'artex-graph-colhead';
      hdr.style.left = `${x}px`;
      hdr.textContent = `${COL_TITLES[colKey] || `Stage ${colKey}`} (${columns.get(colKey).length})`;
      stage.appendChild(hdr);
    });

    /* Horizontal SVG cubic Bezier edges */
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('class', 'artex-graph-svg');
    svg.setAttribute('width', String(stageW));
    svg.setAttribute('height', String(stageH));

    const selId = graphState.selectedId;
    const relatedIds = new Set();
    if (selId) {
      relatedIds.add(selId);
      for (const e of visibleEdges) {
        if (e.src === selId) relatedIds.add(e.dst);
        if (e.dst === selId) relatedIds.add(e.src);
      }
    }

    for (const e of visibleEdges) {
      const a = pos.get(e.src);
      const b = pos.get(e.dst);
      if (!a || !b) continue;
      const x1 = a.x + NODE_W;
      const y1 = a.y + NODE_H / 2;
      const x2 = b.x;
      const y2 = b.y + NODE_H / 2;
      const dx = Math.max(36, Math.abs(x2 - x1) * 0.48);
      const path = document.createElementNS(svgNS, 'path');
      path.setAttribute('d', `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`);
      const relCls = e.rel === 'spawns' ? ' artex-gedge--spawns'
        : e.rel === 'proves' ? ' artex-gedge--proves'
          : ' artex-gedge--derived';
      const hiCls = selId ? ((e.src === selId || e.dst === selId) ? ' is-hi' : ' is-dim') : '';
      path.setAttribute('class', `artex-gedge${relCls}${hiCls}`);
      svg.appendChild(path);
    }
    stage.appendChild(svg);

    /* Node cards */
    for (const n of visibleNodes) {
      const p = pos.get(n.id);
      if (!p) continue;
      const card = document.createElement('button');
      card.type = 'button';
      const typeCls = n.state === 'origin' ? 'artex-gnode--origin' : `artex-gnode--${n.type}`;
      const stCls = n.state ? ` artex-gnode--st-${n.state}` : '';
      const selCls = selId === n.id ? ' is-selected' : (selId && !relatedIds.has(n.id) ? ' is-dim' : '');
      card.className = `artex-gnode ${typeCls}${stCls}${selCls}`;
      card.style.left = `${p.x}px`;
      card.style.top = `${p.y}px`;
      card.addEventListener('click', () => {
        graphState.selectedId = graphState.selectedId === n.id ? null : n.id;
        renderHorizontalGraph();
        renderGraphInspector(graphState.selectedId ? n : null);
      });

      const top = document.createElement('div');
      top.className = 'artex-gnode-top';
      const idEl = document.createElement('span');
      idEl.textContent = `#${n.id}`;
      const kindEl = document.createElement('span');
      kindEl.className = 'artex-gnode-kind';
      kindEl.textContent = n.state === 'origin' ? 'origin' : n.type;
      top.appendChild(idEl);
      top.appendChild(kindEl);
      if (n.state && n.state !== 'origin') {
        const stEl = document.createElement('span');
        stEl.className = `artex-gnode-state artex-gnode-state--${n.state}`;
        stEl.textContent = n.state;
        top.appendChild(stEl);
      }

      const lbl = document.createElement('div');
      lbl.className = 'artex-gnode-label';
      lbl.textContent = n.vulnclass ? `${n.vulnclass}: ${n.label}` : n.label;

      card.appendChild(top);
      card.appendChild(lbl);
      stage.appendChild(card);
    }

    vp.appendChild(stage);
    const zEl = byId('artex-graph-zoom-val');
    if (zEl) zEl.textContent = `${Math.round(graphState.zoom * 100)}%`;
    if (stats) {
      stats.textContent = `${visibleNodes.length} node(s) · ${visibleEdges.length} edge(s) · ${sortedCols.length} horizontal stage(s)`;
    }
  }

  function renderGraphInspector(node) {
    const box = byId('artex-graph-inspector');
    if (!box) return;
    if (!node) {
      box.hidden = true;
      box.textContent = '';
      return;
    }
    box.hidden = false;
    box.textContent = '';

    const head = document.createElement('div');
    head.className = 'artex-insp-head';
    const title = document.createElement('strong');
    title.textContent = `#${node.id} · ${node.type.toUpperCase()}${node.state ? ` (${node.state})` : ''}`;
    head.appendChild(title);
    if (node.origin) {
      const org = document.createElement('span');
      org.className = 'badge neutral';
      org.textContent = `origin: ${node.origin}`;
      head.appendChild(org);
    }
    if (node.vulnclass) {
      const vc = document.createElement('span');
      vc.className = 'badge neutral';
      vc.textContent = node.vulnclass;
      head.appendChild(vc);
    }
    if (node.type === 'intent' && ['blocked', 'exhausted', 'stopped'].includes(node.state)) {
      const rrBtn = document.createElement('button');
      rrBtn.type = 'button';
      rrBtn.className = 'btn primary sm';
      rrBtn.textContent = 'Rerun this intent';
      rrBtn.addEventListener('click', () => rerunSingleIntent(node.id, rrBtn));
      head.appendChild(rrBtn);
    }
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn ghost sm';
    closeBtn.style.marginLeft = 'auto';
    closeBtn.textContent = 'Close';
    closeBtn.addEventListener('click', () => {
      graphState.selectedId = null;
      renderHorizontalGraph();
      renderGraphInspector(null);
    });
    head.appendChild(closeBtn);
    box.appendChild(head);

    const body = document.createElement('div');
    body.className = 'artex-insp-body';
    body.textContent = node.summary || node.label;
    box.appendChild(body);

    const incoming = graphState.edges.filter((e) => e.dst === node.id);
    const outgoing = graphState.edges.filter((e) => e.src === node.id);
    if (incoming.length || outgoing.length) {
      const links = document.createElement('div');
      links.className = 'artex-insp-links';
      for (const e of incoming.slice(0, 8)) {
        const pill = document.createElement('span');
        pill.className = 'program-pill';
        pill.textContent = `← #${e.src} (${e.rel})`;
        links.appendChild(pill);
      }
      for (const e of outgoing.slice(0, 8)) {
        const pill = document.createElement('span');
        pill.className = 'program-pill program-pill--in';
        pill.textContent = `→ #${e.dst} (${e.rel})`;
        links.appendChild(pill);
      }
      box.appendChild(links);
    }
  }

  /* -------------------------------------------- ARTEX Broadcast Board */

  const bcState = {
    page: 1,
    size: 25,
    total: 0,
    kind: '',
    state: '',
    q: '',
    order: 'desc',
  };

  let lastBcFetchMs = 0;
  async function loadBroadcast(pageOverride = null, { force = false } = {}) {
    const taskId = activeTaskId();
    const list = byId('artex-broadcast-list');
    const pager = byId('artex-broadcast-pager');
    if (!list) return;
    if (!force && pageOverride === null && Date.now() - lastBcFetchMs < 3000) return;
    lastBcFetchMs = Date.now();
    if (!taskId) {
      list.textContent = '';
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'Enter a task id to view its Broadcast board.';
      list.appendChild(empty);
      if (pager) pager.hidden = true;
      return;
    }
    if (pageOverride !== null) bcState.page = Math.max(1, pageOverride);
    const params = new URLSearchParams({
      page: String(bcState.page),
      size: String(bcState.size),
      order: bcState.order,
    });
    if (bcState.kind) params.set('kind', bcState.kind);
    if (bcState.state) params.set('state', bcState.state);
    if (bcState.q) params.set('q', bcState.q);

    try {
      const res = await fetch(`/api/artex/tasks/${encodeURIComponent(taskId)}/broadcast?${params.toString()}`, {
        headers: nexusTokenHeader(),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        list.textContent = '';
        const err = document.createElement('div');
        err.className = 'artex-chat-empty';
        err.textContent = `Broadcast unavailable: ${body.detail || body.error || `HTTP ${res.status}`}`;
        list.appendChild(err);
        return;
      }
      bcState.total = Number(body.total) || 0;
      const badge = byId('artex-tab-broadcast-n');
      if (badge) badge.textContent = String(bcState.total);
      renderBroadcast(body);
    } catch (err) {
      list.textContent = '';
      const el = document.createElement('div');
      el.className = 'artex-chat-empty';
      el.textContent = `Broadcast error: ${err.message}`;
      list.appendChild(el);
    }
  }

  function renderBroadcast(data) {
    const list = byId('artex-broadcast-list');
    const pager = byId('artex-broadcast-pager');
    const info = byId('artex-bc-page-info');
    const prevBtn = byId('btn-artex-bc-prev');
    const nextBtn = byId('btn-artex-bc-next');
    if (!list) return;
    list.textContent = '';

    const items = Array.isArray(data.items) ? data.items : [];
    const edges = Array.isArray(data.edges) ? data.edges : [];
    const refs = data.refs || {};
    const assets = data.assets || {};

    if (!items.length) {
      const empty = document.createElement('div');
      empty.className = 'artex-chat-empty';
      empty.textContent = 'No broadcast events match these filters.';
      list.appendChild(empty);
      if (pager) pager.hidden = true;
      return;
    }

    for (const item of items) {
      const card = document.createElement('article');
      card.className = `artex-bcard artex-bcard--${item.type}`;

      const head = document.createElement('div');
      head.className = 'artex-bcard-head';
      const idB = document.createElement('b');
      idB.textContent = `#${item.id}`;
      const kindPill = document.createElement('span');
      kindPill.className = 'badge neutral';
      kindPill.textContent = item.type;
      head.appendChild(idB);
      head.appendChild(kindPill);

      if (item.state) {
        const stPill = document.createElement('span');
        stPill.className = `artex-gnode-state artex-gnode-state--${item.state}`;
        stPill.textContent = item.state;
        head.appendChild(stPill);
      }
      if (item.origin) {
        const org = document.createElement('span');
        org.textContent = `by ${item.origin}`;
        head.appendChild(org);
      }
      if (item.ts) {
        const ts = document.createElement('span');
        ts.style.marginLeft = 'auto';
        ts.textContent = String(item.ts).replace('T', ' ').slice(0, 19);
        head.appendChild(ts);
      }
      if (item.type === 'intent' && ['blocked', 'exhausted', 'stopped'].includes(item.state)) {
        const rrBtn = document.createElement('button');
        rrBtn.type = 'button';
        rrBtn.className = 'artex-pill-btn';
        rrBtn.textContent = 'Rerun';
        rrBtn.addEventListener('click', () => rerunSingleIntent(item.id, rrBtn));
        head.appendChild(rrBtn);
      }
      card.appendChild(head);

      const bodyEl = document.createElement('div');
      bodyEl.className = 'artex-bcard-body';
      bodyEl.textContent = item.summary || item.label;
      card.appendChild(bodyEl);

      const meta = document.createElement('div');
      meta.className = 'artex-bcard-meta';
      const anchored = Array.isArray(assets[item.id]) ? assets[item.id] : [];
      for (const a of anchored.slice(0, 4)) {
        const ap = document.createElement('span');
        ap.className = 'program-pill program-pill--in';
        ap.textContent = a.label || a.value || a.url || 'asset';
        meta.appendChild(ap);
      }
      const inEdges = edges.filter((e) => e.dst === item.id).slice(0, 3);
      const outEdges = edges.filter((e) => e.src === item.id).slice(0, 3);
      for (const e of inEdges) {
        const r = refs[e.src];
        const p = document.createElement('span');
        p.className = 'program-pill';
        p.textContent = `← #${e.src}${r ? ` ${r.type}` : ''} (${e.rel})`;
        meta.appendChild(p);
      }
      for (const e of outEdges) {
        const r = refs[e.dst];
        const p = document.createElement('span');
        p.className = 'program-pill program-pill--warn';
        p.textContent = `→ #${e.dst}${r ? ` ${r.type}` : ''} (${e.rel})`;
        meta.appendChild(p);
      }
      if (meta.childElementCount > 0) card.appendChild(meta);
      list.appendChild(card);
    }

    const totalPages = Math.max(1, Math.ceil(bcState.total / bcState.size));
    if (pager) pager.hidden = totalPages <= 1 && bcState.page === 1;
    if (info) info.textContent = `Page ${bcState.page} / ${totalPages} (${bcState.total} items)`;
    if (prevBtn) prevBtn.disabled = bcState.page <= 1;
    if (nextBtn) nextBtn.disabled = bcState.page >= totalPages;
  }

    return {
      graphState,
      bcState,
      loadGraph,
      renderHorizontalGraph,
      renderGraphInspector,
      loadBroadcast,
      renderBroadcast,
    };
  };
})();
