/**
 * NEXUS live office — top-down room renderer.
 *
 * Layout: one long shared table with five workstations (three on the near side,
 * two on the far side), a lounge corner with sofa/rug/coffee table, an arcade
 * with two cabinets, and a submission board on the wall.
 *
 * Behaviour is a small state machine per character:
 *
 *   pending  wander to a lounge/arcade/floor spot, idle there
 *   running  walk to the station seat, sit, type (desk CRT lights up)
 *   done     walk to the submission board, submit, then back to wandering
 *   failed   walk to the board and stay
 *   skipped  wander slowly, dimmed
 *
 * Movement is steering, not pathfinding: the floor is one open box and the
 * furniture is placed so a straight line between any two spots stays clear.
 */
(function () {
  'use strict';

  const FRAME_COLS = 7;
  const FRAME_ROWS = 3;
  const WALK_SPEED = 46;          // px/s
  const ARRIVE = 4;
  const IDLE_MS = [900, 2600];    // pause at a waypoint
  const ROOM = { wallTop: 54, wallFace: 8, inset: 12, labelBand: 26 };

  const P = {
    wall: '#2a2f3d',
    wallTop: '#22262f',
    wallLine: '#161a22',
    floor1: '#7a5638',
    floor2: '#725033',
    floorLine: 'rgba(0,0,0,0.16)',
    desk: '#c99a63',
    deskDark: '#a87847',
    deskEdge: '#8b5f36',
    metal: '#9aa3b0',
    metalDark: '#6d7683',
    screen: '#0d1a17',
    glow: '#6ff0c0',
    chair: '#5b4a3a',
    chairDark: '#463829',
    rug: '#4a3b52',
    rugAlt: '#5a4763',
    sofa: '#7b93b8',
    sofaDark: '#53688a',
    sofaLight: '#93a9c9',
    arcade: '#2b2f45',
    arcadePanel: '#3b4166',
    neon: '#ff5fa8',
    neon2: '#59e0ff',
    board: '#2f3a4d',
    paper: '#e7e2d2',
    label: 'rgba(244,247,255,0.92)',
    labelDim: 'rgba(244,247,255,0.4)',
    plantPot: '#8a5a3b',
    plantLeaf: '#3f8f5c',
    plantLeaf2: '#2f7048',
  };

  const STATE_COLOURS = {
    running: '#5fe3c0',
    done: '#8ee6a8',
    failed: '#ff6b81',
    skipped: 'rgba(244,247,255,0.35)',
    pending: 'rgba(244,247,255,0.4)',
  };

  class OfficeScene {
    constructor(canvas, crew) {
      this.canvas = canvas;
      this.ctx = canvas.getContext('2d');
      this.crew = crew || [];
      this.sheets = new Map();
      this.states = new Map();
      this.characters = [];
      this.error = null;
      this.running = false;
      this.t = 0;
      this.last = 0;
      this.frame = null;
      this.geometry = null;
      this.resize();
    }

    /* ----------------------------------------------------------- assets */

    async load() {
      const jobs = this.crew.map((member) => new Promise((resolve, reject) => {
        const img = new Image();
        img.onload = () => {
          const fw = Math.round(img.width / FRAME_COLS);
          const fh = Math.round(img.height / FRAME_ROWS);

          /* Scale by the drawn body, not by the frame. Frame sizes differ (57x82
             vs 16x32) and the 16x32 sheets have transparent margins, so matching
             frame heights still left one character twice the size of the rest.
             Measure the opaque box of frame 0 and normalise that instead. */
          /* Measuring pixels can fail (a tainted canvas throws on getImageData).
             A throw inside onload would leave the promise pending forever and the
             card stuck on "Loading sprites…", so every failure falls back to
             scaling by the frame box instead. */
          let bodyH = fh;
          let bodyCx = fw / 2;
          let foot = fh;
          try {
            const probe = document.createElement('canvas');
            probe.width = fw;
            probe.height = fh;
            const pctx = probe.getContext('2d', { willReadFrequently: true });
            pctx.drawImage(img, 0, 0, fw, fh, 0, 0, fw, fh);
            const data = pctx.getImageData(0, 0, fw, fh).data;
            let minX = fw; let maxX = -1; let minY = fh; let maxY = -1;
            for (let y = 0; y < fh; y++) {
              for (let x = 0; x < fw; x++) {
                if (data[(y * fw + x) * 4 + 3] > 8) {
                  if (x < minX) minX = x;
                  if (x > maxX) maxX = x;
                  if (y < minY) minY = y;
                  if (y > maxY) maxY = y;
                }
              }
            }
            if (maxY >= 0) {
              bodyH = Math.max(1, maxY - minY + 1);
              bodyCx = (minX + maxX + 1) / 2;
              foot = maxY + 1;
            }
          } catch (_) {
            /* keep the frame-box fallback */
          }

          /* Draw on whole pixels. 58/82 = 0.707 was a fractional downscale, and
             with imageSmoothingEnabled = false the browser drops and merges
             source rows: that is the "half rendered", glitchy sprite. Rounding
             to the nearest integer multiple means every source pixel becomes a
             clean NxN block — 1x for the 57x82 sheet, 2x for the 16x32 ones. */
          const TARGET_H = 64;
          const scale = Math.max(1, Math.round(TARGET_H / bodyH));

          this.sheets.set(member.tool, {
            img,
            fw,
            fh,
            scale,
            w: fw * scale,
            h: fh * scale,
            foot,
            cx: bodyCx,
          });
          resolve();
        };
        img.onerror = () => reject(new Error(member.sheet));
        img.src = `/office/characters/${member.sheet}`;
      }));
      try {
        await Promise.all(jobs);
        this.error = null;
      } catch (err) {
        this.error = err.message;
        return false;
      }
      this.build();
      return true;
    }

    /* ----------------------------------------------------------- layout */

    resize() {
      const rect = this.canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(320, Math.round(rect.width || 640));
      const h = Math.max(320, Math.round(rect.height || 470));
      this.canvas.width = Math.round(w * dpr);
      this.canvas.height = Math.round(h * dpr);
      this.width = w;
      this.height = h;
      this.dpr = dpr;
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.ctx.imageSmoothingEnabled = false;
      if (this.sheets.size) this.build();
    }

    build() {
      const W = this.width;
      const H = this.height;
      const floor = {
        x: ROOM.inset,
        y: ROOM.wallTop + ROOM.wallFace,
        w: W - ROOM.inset * 2,
        h: H - ROOM.wallTop - ROOM.wallFace - ROOM.inset - ROOM.labelBand,
      };
      const floorBottom = floor.y + floor.h;

      /* Zones are laid out right-to-left so nothing can overlap: lounge on the
         left edge, arcade on the right edge, bench in whatever space is left. */
      const lounge = {
        x: floor.x + 10,
        y: floorBottom - 138,
        w: 138,
        h: 128,
      };
      const arcade = {
        x: floor.x + floor.w - 78,
        y: floorBottom - 178,
        w: 70,
        h: 158,
      };

      const gap = 24;
      const spanL = lounge.x + lounge.w + gap;
      const spanR = arcade.x - gap;
      const tableW = Math.min(Math.max(300, spanR - spanL), 420);
      const tableH = 92;
      const table = {
        x: Math.round(spanL + (spanR - spanL - tableW) / 2),
        y: floor.y + 118,
        w: Math.round(tableW),
        h: tableH,
      };

      /* Five seats along the near edge of the bench, matching the reference:
         one long table, everyone on the same side, monitors facing them. Seats
         on both sides would force agents to walk through the bench to get to
         their own chair, which needs pathfinding this scene deliberately avoids. */
      const stations = [0.1, 0.3, 0.5, 0.7, 0.9].map((f, i) => ({
        x: Math.round(table.x + table.w * f),
        seatY: table.y + table.h + 30,
        face: 'up',
        side: 'near',
        index: i,
      }));

      const board = { x: W - 176, y: 10, w: 128, h: 36 };

      /* Idle spots: the sofa, the coffee table, the arcade cabinets, plus a few
         open floor patches so nobody stands in a corner forever. */
      const spots = [
        { x: lounge.x + 40, y: lounge.y + 84, kind: 'lounge', face: 'down' },
        { x: lounge.x + 96, y: lounge.y + 86, kind: 'lounge', face: 'down' },
        { x: lounge.x + 68, y: lounge.y + 118, kind: 'lounge', face: 'down' },
        { x: arcade.x + 20, y: arcade.y + arcade.h + 16, kind: 'arcade', face: 'up' },
        { x: arcade.x + 50, y: arcade.y + arcade.h + 18, kind: 'arcade', face: 'up' },
        { x: lounge.x + lounge.w + 34, y: floorBottom - 34, kind: 'floor', face: 'down' },
        { x: arcade.x - 46, y: floorBottom - 40, kind: 'floor', face: 'down' },
        { x: table.x + table.w / 2, y: floorBottom - 30, kind: 'floor', face: 'down' },
      ];

      /* Solid furniture. Without this an agent walking from a chair to the sofa
         cuts straight through the bench, which read as a bug on screen. */
      const obstacles = [
        { x: table.x, y: table.y + 8, w: table.w, h: table.h - 8 },
        { x: arcade.x, y: arcade.y, w: 70, h: arcade.h - 12 },
        { x: lounge.x + 4, y: lounge.y + 4, w: lounge.w - 22, h: 44 },
      ];

      this.geometry = { floor, table, stations, lounge, arcade, board, spots, floorBottom, obstacles };

      /* Re-seat characters without snapping anyone mid-walk on a resize. */
      this.characters.forEach((ch, i) => {
        const st = stations[i % stations.length];
        ch.station = st;
        if (ch.x == null) {
          ch.x = st.x;
          ch.y = st.seatY;
          ch.tx = ch.x;
          ch.ty = ch.y;
        }
      });
    }

    /* ----------------------------------------------------------- behaviour */

    start() {
      if (this.running) return;
      this.running = true;
      this.last = performance.now();
      const loop = (now) => {
        if (!this.running) return;
        const dt = Math.min(64, now - this.last);
        this.last = now;
        this.t += dt;
        this.tick(dt);
        this.draw();
        this.frame = requestAnimationFrame(loop);
      };
      this.frame = requestAnimationFrame(loop);
    }

    stop() {
      this.running = false;
      if (this.frame) cancelAnimationFrame(this.frame);
      this.frame = null;
    }

    initFromCrew() {
      this.characters = this.crew.map((member, i) => ({
        member,
        sheet: this.sheets.get(member.tool),
        station: this.geometry.stations[i % this.geometry.stations.length],
        x: null,
        y: null,
        spot: null,
        tx: 0,
        ty: 0,
        mode: 'wander',
        face: 'down',
        moving: false,
        pauseUntil: 0,
        submitted: false,
        spot: null,
      }));
    }

    ensurePlaced() {
      if (this.characters.length) return;
      this.initFromCrew();
      for (const ch of this.characters) {
        /* start seated: build() runs before the roster exists, so the seat has
           to be applied here or everyone walks in from (0,0) */
        ch.x = ch.station.x;
        ch.y = ch.station.seatY;
        ch.tx = ch.x;
        ch.ty = ch.y;
      }
    }

    setStage(tool, info) {
      const prev = this.states.get(tool) || {};
      const next = { state: 'pending', percent: null, ...prev, ...info };
      this.states.set(tool, next);
      if (!this.characters.length) return;
      const ch = this.characters.find((c) => c.member.tool === tool);
      if (!ch) return;

      if (next.state === 'running') {
        ch.spot = null;
        this.sendTo(ch, 'seek-desk', ch.station.x, ch.station.seatY, ch.station.face);
        ch.submitted = false;
      } else if (next.state === 'done') {
        const b = this.geometry.board;
        this.sendTo(ch, 'seek-board', Math.round(b.x + b.w / 2), b.y + b.h + 26, 'up');
      } else if (next.state === 'failed') {
        const b = this.geometry.board;
        this.sendTo(ch, 'seek-fail', Math.round(b.x + b.w / 2 - 26), b.y + b.h + 26, 'up');
      } else if (next.state === 'skipped' || next.state === 'pending') {
        ch.mode = 'wander';
        this.pickSpot(ch);
      }
    }

    sendTo(ch, mode, x, y, face) {
      ch.mode = mode;
      ch.tx = x;
      ch.ty = y;
      if (face) ch.face = face;
      ch.pauseUntil = 0;
    }

    pickSpot(ch) {
      const spots = this.geometry.spots;
      /* Claim an unused spot: without this every idle agent picks the sofa and
         the room reads as a pile of sprites. */
      const taken = new Set(this.characters.filter((c) => c !== ch && c.spot).map((c) => c.spot));
      const free = spots.filter((s) => !taken.has(s));
      const pool = free.length ? free : spots;
      const spot = pool[Math.floor(Math.random() * pool.length)] || spots[0];
      ch.spot = spot;
      ch.mode = 'walk-spot';
      ch.tx = spot.x + (Math.random() * 8 - 4);
      ch.ty = spot.y + (Math.random() * 6 - 3);
      ch.face = spot.face;
    }

    tick(dt) {
      this.ensurePlaced();
      const now = this.t;

      for (const ch of this.characters) {
        const st = this.states.get(ch.member.tool) || { state: 'pending' };

        if (ch.mode === 'work') {
          ch.moving = false;
          continue;
        }
        if (ch.mode === 'stay') {
          ch.moving = false;
          continue;
        }
        if (ch.mode === 'submit') {
          ch.moving = false;
          if (now > ch.pauseUntil) {
            ch.submitted = true;
            ch.mode = 'wander';
            this.pickSpot(ch);
          }
          continue;
        }
        if (ch.mode === 'idle') {
          ch.moving = false;
          if (now > ch.pauseUntil) {
            ch.mode = 'wander';
            this.pickSpot(ch);
          }
          continue;
        }

        /* steer */
        const dx = ch.tx - ch.x;
        const dy = ch.ty - ch.y;
        const dist = Math.hypot(dx, dy);
        if (dist <= ARRIVE) {
          ch.moving = false;
          this.arrive(ch, st);
          continue;
        }
        /* separation: nudge away from anyone too close, otherwise idle agents
           converge on the same waypoint and stack into one blob */
        for (const other of this.characters) {
          if (other === ch) continue;
          const ox = ch.x - other.x;
          const oy = ch.y - other.y;
          const d2 = ox * ox + oy * oy;
          if (d2 > 0 && d2 < 38 * 38) {
            const d = Math.sqrt(d2);
            const push = ((38 - d) / 38) * 38;
            ch.x += (ox / d) * push * 0.06;
            ch.y += (oy / d) * push * 0.06;
          }
        }

        const step = (WALK_SPEED * dt) / 1000;
        const f = Math.min(1, step / dist);
        ch.x += dx * f;
        ch.y += dy * f;
        this.resolveCollisions(ch);
        ch.moving = true;
        ch.face = Math.abs(dx) > Math.abs(dy) ? (dx > 0 ? 'right' : 'left')
          : (dy > 0 ? 'down' : 'up');
      }
    }

    /**
     * Push a character out of solid furniture. Axis of least penetration, so the
     * agent slides along an edge instead of teleporting to the far side.
     */
    resolveCollisions(ch) {
      const halfW = 14;
      for (const r of this.geometry.obstacles) {
        const left = ch.x - halfW;
        const right = ch.x + halfW;
        const top = ch.y - 10;
        const bottom = ch.y + 4;
        if (right < r.x || left > r.x + r.w || bottom < r.y || top > r.y + r.h) continue;

        const pushLeft = right - r.x;
        const pushRight = r.x + r.w - left;
        const pushUp = bottom - r.y;
        const pushDown = r.y + r.h - top;
        const min = Math.min(pushLeft, pushRight, pushUp, pushDown);
        if (min === pushLeft) ch.x -= pushLeft + 0.5;
        else if (min === pushRight) ch.x += pushRight + 0.5;
        else if (min === pushUp) ch.y -= pushUp + 0.5;
        else ch.y += pushDown + 0.5;
      }
    }

    arrive(ch, st) {
      if (ch.mode === 'seek-desk') {
        ch.mode = 'work';
        ch.face = ch.station.face;
        return;
      }
      if (ch.mode === 'seek-board') {
        ch.mode = 'submit';
        ch.pauseUntil = this.t + 1100;
        return;
      }
      if (ch.mode === 'seek-fail') {
        ch.mode = 'stay';
        return;
      }
      /* walk-spot */
      ch.mode = 'idle';
      ch.pauseUntil = this.t + IDLE_MS[0] + Math.random() * (IDLE_MS[1] - IDLE_MS[0]);
    }

    /* ----------------------------------------------------------- drawing */

    draw() {
      const ctx = this.ctx;
      const g = this.geometry;
      if (!g) return;
      ctx.clearRect(0, 0, this.width, this.height);
      this.drawWall();
      this.drawFloor();
      this.drawRug();
      this.drawArcade();
      this.drawLounge();
      this.drawPlants();
      this.drawTableTop();
      this.drawSeatedFar();
      this.drawMonitors();
      this.drawChairs();
      this.drawCharacters();
      this.drawChairBacks();
      this.drawNames();
      this.drawStationLabels();
    }

    drawWall() {
      const ctx = this.ctx;
      const W = this.width;
      ctx.fillStyle = P.wall;
      ctx.fillRect(0, 0, W, ROOM.wallTop);
      ctx.fillStyle = P.wallTop;
      ctx.fillRect(0, 0, W, 6);
      ctx.fillStyle = 'rgba(255,255,255,0.03)';
      for (let x = 0; x < W; x += 28) ctx.fillRect(x, 6, 1, ROOM.wallTop - 6);
      ctx.fillStyle = P.wallFace;
      ctx.fillRect(0, ROOM.wallTop, W, ROOM.wallFace);

      /* window: two panes with a night sky, so the wall is not a flat band */
      const wx = Math.round(this.width * 0.16);
      const wy = 14;
      const ww = 74;
      const wh = 26;
      ctx.fillStyle = '#141b27';
      ctx.fillRect(wx, wy, ww, wh);
      ctx.fillStyle = '#1b2a44';
      ctx.fillRect(wx + 3, wy + 3, ww - 6, wh - 6);
      ctx.fillStyle = 'rgba(160,200,255,0.18)';
      ctx.fillRect(wx + 3, wy + 3, (ww - 6) / 2 - 2, wh - 6);
      ctx.fillStyle = 'rgba(255,235,180,0.55)';
      for (let i = 0; i < 5; i++) ctx.fillRect(wx + 8 + i * 13, wy + 7 + (i % 3) * 5, 2, 2);
      ctx.fillStyle = '#0f151f';
      ctx.fillRect(wx + ww / 2 - 1, wy, 2, wh);
      ctx.fillRect(wx, wy + wh / 2 - 1, ww, 2);

      /* whiteboard with a scrawl, left of centre */
      const gx = Math.round(this.width * 0.32);
      ctx.fillStyle = '#0f151f';
      ctx.fillRect(gx, 12, 92, 30);
      ctx.fillStyle = '#dfe6ee';
      ctx.fillRect(gx + 2, 14, 88, 26);
      ctx.fillStyle = 'rgba(70,90,120,0.75)';
      for (let i = 0; i < 4; i++) ctx.fillRect(gx + 8, 20 + i * 5, 30 + (i % 2) * 34, 1);
      ctx.fillStyle = '#ff7a5c';
      ctx.fillRect(gx + 62, 19, 20, 2);
      ctx.strokeStyle = 'rgba(90,110,140,0.8)';
      ctx.lineWidth = 1;
      ctx.strokeRect(gx + 2, 14, 88, 26);

      const b = this.geometry.board;
      /* submission board */
      ctx.fillStyle = '#1d2431';
      ctx.fillRect(b.x, b.y, b.w, b.h);
      ctx.strokeStyle = 'rgba(255,255,255,0.16)';
      ctx.lineWidth = 2;
      ctx.strokeRect(b.x + 1, b.y + 1, b.w - 2, b.h - 2);
      ctx.fillStyle = 'rgba(244,247,255,0.5)';
      ctx.font = '700 9px "Geist Mono", ui-monospace, monospace';
      ctx.textAlign = 'center';
      ctx.fillText('SUBMIT', b.x + b.w / 2, b.y + 13);

      /* one paper per character that has submitted */
      const done = this.characters.filter((c) => c.submitted);
      done.slice(0, 5).forEach((c, i) => {
        const px = b.x + 10 + i * 22;
        const py = b.y + 19;
        ctx.fillStyle = '#8ee6a8';
        ctx.fillRect(px, py, 14, 11);
        ctx.fillStyle = 'rgba(0,0,0,0.35)';
        ctx.fillRect(px + 2, py + 3, 10, 1);
        ctx.fillRect(px + 2, py + 6, 7, 1);
      });

      /* clock */
      const cx = Math.round(this.width * 0.5);
      ctx.fillStyle = '#1d2431';
      ctx.beginPath();
      ctx.arc(cx, 28, 15, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = 'rgba(244,247,255,0.28)';
      ctx.lineWidth = 2;
      ctx.stroke();
      const ang = (this.t / 1000) * 0.35;
      ctx.strokeStyle = 'rgba(244,247,255,0.75)';
      ctx.beginPath();
      ctx.moveTo(cx, 28);
      ctx.lineTo(cx + Math.cos(ang) * 9, 28 + Math.sin(ang) * 9);
      ctx.stroke();
    }

    drawFloor() {
      const ctx = this.ctx;
      const f = this.geometry.floor;
      const plank = 26;
      for (let y = f.y; y < f.y + f.h; y += plank) {
        const odd = Math.floor((y - f.y) / plank) % 2 === 0;
        ctx.fillStyle = odd ? P.floor1 : P.floor2;
        const h = Math.min(plank, f.y + f.h - y);
        ctx.fillRect(f.x, y, f.w, h);
        ctx.fillStyle = P.floorLine;
        ctx.fillRect(f.x, y, f.w, 1);
        /* stagger the plank seams so the floor does not read as a grid */
        const off = odd ? 0 : 40;
        for (let x = f.x + off; x < f.x + f.w; x += 92) {
          ctx.fillRect(x, y, 1, h);
        }
      }
    }

    drawRug() {
      const ctx = this.ctx;
      const l = this.geometry.lounge;
      ctx.fillStyle = 'rgba(0,0,0,0.22)';
      ctx.fillRect(l.x - 4, l.y, l.w, l.h - 4);
      ctx.fillStyle = P.rug;
      ctx.fillRect(l.x - 4, l.y - 2, l.w, l.h - 6);
      ctx.fillStyle = P.rugAlt;
      ctx.fillRect(l.x + 6, l.y + 6, l.w - 12, l.h - 22);
      ctx.strokeStyle = 'rgba(255,255,255,0.08)';
      ctx.lineWidth = 2;
      ctx.strokeRect(l.x + 2, l.y + 4, l.w - 4, l.h - 14);
    }

    drawLounge() {
      const ctx = this.ctx;
      const l = this.geometry.lounge;

      /* sofa along the top of the lounge rug */
      const sx = l.x + 6;
      const sy = l.y + 6;
      const sw = l.w - 26;
      const sh = 42;
      ctx.fillStyle = 'rgba(0,0,0,0.3)';
      ctx.fillRect(sx + 2, sy + 5, sw, sh);
      ctx.fillStyle = P.sofaDark;
      ctx.fillRect(sx, sy + 8, sw, sh - 8);
      ctx.fillStyle = P.sofa;
      ctx.fillRect(sx, sy, sw, 16);
      ctx.fillStyle = P.sofaLight;
      ctx.fillRect(sx + 2, sy + 2, sw - 4, 5);
      /* arm rests */
      ctx.fillStyle = P.sofaDark;
      ctx.fillRect(sx - 4, sy + 2, 8, sh);
      ctx.fillRect(sx + sw - 4, sy + 2, 8, sh);
      /* cushion seams */
      ctx.fillStyle = 'rgba(0,0,0,0.2)';
      ctx.fillRect(sx + sw / 3, sy + 16, 2, sh - 18);
      ctx.fillRect(sx + (sw * 2) / 3, sy + 16, 2, sh - 18);
      ctx.fillStyle = 'rgba(255,255,255,0.16)';
      ctx.fillRect(sx + 6, sy + 18, sw / 3 - 10, 3);

      /* coffee table */
      const cx = l.x + 54;
      const cy = l.y + 62;
      ctx.fillStyle = 'rgba(0,0,0,0.25)';
      ctx.fillRect(cx + 2, cy + 2, 44, 20);
      ctx.fillStyle = P.deskDark;
      ctx.fillRect(cx, cy, 44, 20);
      ctx.fillStyle = P.desk;
      ctx.fillRect(cx, cy, 44, 5);
      /* mugs */
      ctx.fillStyle = '#e7e2d2';
      ctx.fillRect(cx + 6, cy + 8, 5, 5);
      ctx.fillRect(cx + 30, cy + 9, 5, 5);

      /* floor lamp */
      ctx.fillStyle = P.metalDark;
      ctx.fillRect(l.x + 4, l.y + 46, 3, 34);
      ctx.fillStyle = '#ffd98a';
      ctx.beginPath();
      ctx.moveTo(l.x - 3, l.y + 50);
      ctx.lineTo(l.x + 14, l.y + 50);
      ctx.lineTo(l.x + 10, l.y + 38);
      ctx.lineTo(l.x + 1, l.y + 38);
      ctx.closePath();
      ctx.fill();
      const glow = ctx.createRadialGradient(l.x + 5, l.y + 52, 2, l.x + 5, l.y + 52, 38);
      glow.addColorStop(0, 'rgba(255,217,138,0.16)');
      glow.addColorStop(1, 'rgba(255,217,138,0)');
      ctx.fillStyle = glow;
      ctx.fillRect(l.x - 33, l.y + 14, 76, 76);
    }

    drawArcade() {
      const ctx = this.ctx;
      const a = this.geometry.arcade;
      const cabW = 34;
      const cabH = 62;
      for (let i = 0; i < 2; i++) {
        const x = a.x + i * 36;
        const y = a.y + 6 + i * 2;
        ctx.fillStyle = 'rgba(0,0,0,0.34)';
        ctx.fillRect(x + 4, y + 6, cabW + 2, cabH - 2);
        ctx.fillStyle = P.arcade;
        ctx.fillRect(x, y, cabW, cabH);
        /* marquee */
        ctx.fillStyle = i === 0 ? P.neon : P.neon2;
        ctx.fillRect(x + 3, y + 3, cabW - 6, 8);
        /* screen */
        const t = (this.t / 600 + i) % 1;
        ctx.fillStyle = '#080d16';
        ctx.fillRect(x + 4, y + 14, cabW - 8, 20);
        ctx.fillStyle = i === 0 ? 'rgba(255,95,168,0.85)' : 'rgba(89,224,255,0.85)';
        for (let k = 0; k < 3; k++) {
          const w = 6 + Math.abs(Math.sin((t + k * 0.3) * Math.PI * 2)) * (cabW - 16);
          ctx.fillRect(x + 7, y + 18 + k * 5, w, 3);
        }
        /* control deck */
        ctx.fillStyle = P.arcadePanel;
        ctx.fillRect(x + 2, y + 36, cabW - 4, 10);
        ctx.fillStyle = P.neon;
        ctx.fillRect(x + 6, y + 39, 3, 3);
        ctx.fillStyle = P.neon2;
        ctx.fillRect(x + 12, y + 39, 3, 3);
        ctx.fillStyle = 'rgba(0,0,0,0.25)';
        ctx.fillRect(x + 2, y + 52, cabW - 4, 8);
      }
      /* ambient light, clipped to the floor: unclipped it painted a pink band
         over the wall and past the right edge of the canvas */
      const f = this.geometry.floor;
      ctx.save();
      ctx.beginPath();
      ctx.rect(f.x, f.y, f.w, f.h);
      ctx.clip();
      const glow = ctx.createRadialGradient(a.x + 30, a.y + 46, 6, a.x + 30, a.y + 46, 74);
      glow.addColorStop(0, 'rgba(255,95,168,0.10)');
      glow.addColorStop(1, 'rgba(255,95,168,0)');
      ctx.fillStyle = glow;
      ctx.fillRect(a.x - 44, a.y - 30, 150, 150);
      ctx.restore();
    }

    drawPlants() {
      const g = this.geometry;
      const spots = [
        { x: g.floor.x + 22, y: g.floor.y + 26 },
        { x: g.floor.x + g.floor.w - 26, y: g.floor.y + 24 },
        { x: g.floor.x + g.floor.w - 22, y: g.floor.y + g.floor.h - 22 },
      ];
      for (const p of spots) this.drawPlant(p.x, p.y);
    }

    drawPlant(x, y) {
      const ctx = this.ctx;
      ctx.fillStyle = 'rgba(0,0,0,0.26)';
      ctx.beginPath();
      ctx.ellipse(x, y + 4, 10, 4, 0, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = P.plantPot;
      ctx.fillRect(x - 8, y - 10, 16, 12);
      ctx.fillStyle = 'rgba(0,0,0,0.2)';
      ctx.fillRect(x - 8, y - 10, 16, 3);
      const sway = Math.sin(this.t / 900 + x) * 1.5;
      ctx.fillStyle = P.plantLeaf2;
      ctx.fillRect(x - 2, y - 26, 4, 16);
      ctx.fillStyle = P.plantLeaf;
      ctx.beginPath();
      ctx.ellipse(x - 5 + sway, y - 24, 6, 4, -0.6, 0, Math.PI * 2);
      ctx.fill();
      ctx.beginPath();
      ctx.ellipse(x + 5 - sway, y - 20, 6, 4, 0.6, 0, Math.PI * 2);
      ctx.fill();
      ctx.beginPath();
      ctx.ellipse(x + sway, y - 30, 5, 4, 0, 0, Math.PI * 2);
      ctx.fill();
    }

    drawTable() {
      this.drawTableTop();
      this.drawMonitors();
    }

    drawTableTop() {
      const ctx = this.ctx;
      const t = this.geometry.table;

      ctx.fillStyle = 'rgba(0,0,0,0.28)';
      ctx.fillRect(t.x + 3, t.y + 4, t.w, t.h);
      ctx.fillStyle = P.deskDark;
      ctx.fillRect(t.x, t.y, t.w, t.h);
      ctx.fillStyle = P.desk;
      ctx.fillRect(t.x, t.y, t.w, t.h - 10);
      ctx.fillStyle = 'rgba(255,255,255,0.05)';
      ctx.fillRect(t.x, t.y, t.w, 4);
      ctx.fillStyle = P.deskEdge;
      ctx.fillRect(t.x, t.y + t.h - 4, t.w, 4);
      /* plank seams */
      ctx.fillStyle = 'rgba(0,0,0,0.08)';
      for (let x = t.x + 46; x < t.x + t.w; x += 46) ctx.fillRect(x, t.y + 4, 1, t.h - 8);

      /* hollow centre: the reference table is a loop of tables, and the hole is
         what makes it read as a collaborative bench rather than a slab */
      const holePad = 16;
      const hole = {
        x: t.x + holePad + 6,
        y: t.y + holePad,
        w: t.w - (holePad + 6) * 2,
        h: t.h - holePad * 2,
      };
      ctx.fillStyle = P.floor2;
      ctx.fillRect(hole.x, hole.y, hole.w, hole.h);
      ctx.fillStyle = 'rgba(0,0,0,0.22)';
      ctx.fillRect(hole.x, hole.y, hole.w, 3);
      ctx.fillRect(hole.x, hole.y, 3, hole.h);
      this.geometry.tableHole = hole;

    }

    drawMonitors() {
      for (const st of this.geometry.stations) {
        this.drawMonitor(st, this.isStageRunning(this.stationTool(st)));
      }
    }

    stationTool(st) {
      const i = this.geometry.stations.indexOf(st);
      return this.crew[i % this.crew.length]?.tool;
    }

    isStageRunning(tool) {
      return (this.states.get(tool) || {}).state === 'running';
    }

    drawMonitor(st, lit) {
      const ctx = this.ctx;
      const t = this.geometry.table;
      /* Every monitor sits at the back edge of the bench with its screen facing
         the seats. Putting them at the near edge made a 57px-wide sprite cover
         its own screen and look like it was standing on the desk. */
      const near = true;
      const mw = 34;
      const mh = 22;
      const mx = Math.round(st.x - mw / 2);
      const my = t.y + 14;

      /* shadow + casing */
      ctx.fillStyle = 'rgba(0,0,0,0.25)';
      ctx.fillRect(mx + 2, my + 3, mw, mh);
      ctx.fillStyle = P.metalDark;
      ctx.fillRect(mx, my, mw, mh);
      ctx.fillStyle = P.metal;
      ctx.fillRect(mx + 1, my + 1, mw - 2, mh - 2);
      /* screen, facing the seat */
      const sx = mx + 4;
      const sy = my + mh - 15;
      ctx.fillStyle = P.screen;
      ctx.fillRect(sx, sy, mw - 8, 12);
      if (lit) {
        const flick = 0.55 + 0.25 * Math.sin(this.t / 140 + st.x);
        ctx.fillStyle = `rgba(111,240,192,${flick})`;
        for (let k = 0; k < 3; k++) {
          ctx.fillRect(sx + 2, sy + 2 + k * 3, (mw - 14) * (0.45 + 0.5 * Math.abs(Math.sin(this.t / 400 + k + st.x))), 1);
        }
        const glow = ctx.createRadialGradient(st.x, sy + 6, 2, st.x, sy + 6, 34);
        glow.addColorStop(0, 'rgba(111,240,192,0.20)');
        glow.addColorStop(1, 'rgba(111,240,192,0)');
        ctx.fillStyle = glow;
        ctx.fillRect(st.x - 36, sy - 30, 72, 72);
      }
      /* keyboard */
      ctx.fillStyle = '#d7d3c6';
      ctx.fillRect(mx + 2, my + mh + 6, mw - 4, 5);
      ctx.fillStyle = 'rgba(0,0,0,0.25)';
      ctx.fillRect(mx + 4, my + mh + 7, mw - 8, 1);
    }

    drawChairs() {
      const ctx = this.ctx;
      for (const st of this.geometry.stations) {
        const x = st.x;
        const y = st.seatY;
        /* chair: cast shadow, base, then the seat cushion */
        ctx.fillStyle = 'rgba(0,0,0,0.26)';
        ctx.fillRect(x - 16, y - 14, 34, 22);
        ctx.fillStyle = '#2d2419';
        ctx.fillRect(x - 16, y - 18, 32, 16);
        ctx.fillStyle = P.chairDark;
        ctx.fillRect(x - 14, y - 16, 28, 14);
        ctx.fillStyle = P.chair;
        ctx.fillRect(x - 13, y - 15, 26, 6);
        ctx.fillStyle = 'rgba(255,255,255,0.08)';
        ctx.fillRect(x - 13, y - 15, 26, 2);

      }
    }

    /** Chair backrests for whoever is seated. Drawn after the characters so the
     *  backrest covers their legs, which is what makes the pose read as sitting
     *  rather than standing in front of the desk. */
    drawChairBacks() {
      const ctx = this.ctx;
      for (const st of this.geometry.stations) {
        const ch = this.characters.find((c) => c.station === st);
        if (!ch || ch.mode !== 'work') continue;
        const x = st.x;
        const y = st.seatY;
        ctx.fillStyle = 'rgba(0,0,0,0.3)';
        ctx.fillRect(x - 16, y - 4, 32, 12);
        ctx.fillStyle = P.chairDark;
        ctx.fillRect(x - 16, y - 6, 32, 12);
        ctx.fillStyle = P.chair;
        ctx.fillRect(x - 16, y - 6, 32, 3);
        ctx.fillStyle = 'rgba(255,255,255,0.1)';
        ctx.fillRect(x - 14, y - 5, 28, 1);
      }
    }

    /** Workers on the far side of the bench, drawn before the table so the
     *  bench edge covers their legs and the pose reads as seated. */
    drawSeatedFar() {
      for (const ch of this.characters) {
        if (ch.mode === 'work' && ch.station.side === 'far') this.drawCharacter(ch);
      }
    }

    drawCharacters() {
      const order = [...this.characters]
        .filter((ch) => !(ch.mode === 'work' && ch.station.side === 'far'))
        .sort((a, b) => a.y - b.y);
      for (const ch of order) this.drawCharacter(ch);
    }

    drawCharacter(ch) {
      const s = ch.sheet;
      if (!s) return;
      const ctx = this.ctx;
      const st = this.states.get(ch.member.tool) || { state: 'pending' };

      /* frame selection */
      let col = 0;
      let row = 0;
      if (ch.mode === 'work') {
        row = ch.station.side === 'near' ? 1 : 0;
        col = 3 + (Math.floor(this.t / 260) % 2);
      } else if (ch.mode === 'idle' && ch.spot && ch.spot.kind === 'lounge') {
        row = 0;
        col = 5 + (Math.floor(this.t / 700) % 2);
      } else if (ch.face === 'up') {
        row = 1;
        col = ch.moving ? Math.floor(this.t / 130) % 3 : 0;
      } else if (ch.face === 'left' || ch.face === 'right') {
        row = 2;
        col = ch.moving ? Math.floor(this.t / 130) % 3 : 0;
      } else {
        row = 0;
        col = ch.moving ? Math.floor(this.t / 130) % 3 : (st.state === 'done' ? 5 : 0);
      }

      const dw = s.w;
      const dh = s.h;
      /* anchor the measured foot line on ch.y, centred on the body, so every
         character stands on the same ground whatever its frame margins */
      const x = Math.round(ch.x - s.cx * s.scale);
      const y = Math.round(ch.y - s.foot * s.scale);

      ctx.save();
      if (st.state === 'skipped') ctx.globalAlpha = 0.55;
      if (st.state === 'pending' && ch.mode !== 'work') ctx.globalAlpha = 0.92;

      /* contact shadow */
      ctx.fillStyle = 'rgba(0,0,0,0.28)';
      ctx.beginPath();
      ctx.ellipse(ch.x, ch.y, dw * 0.28, 4, 0, 0, Math.PI * 2);
      ctx.fill();

      if (ch.face === 'left') {
        ctx.translate(x + dw, y);
        ctx.scale(-1, 1);
        ctx.drawImage(s.img, col * s.fw, row * s.fh, s.fw, s.fh, 0, 0, dw, dh);
      } else {
        ctx.drawImage(s.img, col * s.fw, row * s.fh, s.fw, s.fh, x, y, dw, dh);
      }
      ctx.restore();

      /* typing pips while working */
      if (ch.mode === 'work') {
        const blink = Math.floor(this.t / 200) % 3;
        for (let i = 0; i < 3; i++) {
          ctx.fillStyle = i <= blink ? 'rgba(111,240,192,0.9)' : 'rgba(111,240,192,0.25)';
          ctx.fillRect(ch.x - 5 + i * 4, y - 6, 2, 2);
        }
      }
      /* z's while idling in the lounge */
      if (ch.mode === 'idle' && ch.spot && ch.spot.kind === 'lounge') {
        const ph = (this.t / 900) % 1;
        ctx.fillStyle = `rgba(244,247,255,${0.5 * (1 - ph)})`;
        ctx.font = '700 9px "Geist Mono", ui-monospace, monospace';
        ctx.textAlign = 'center';
        ctx.fillText('z', ch.x + 12, y - 4 - ph * 10);
      }
    }

    drawNames() {
      const ctx = this.ctx;
      ctx.textAlign = 'center';
      ctx.font = '600 9.5px "Geist Mono", ui-monospace, monospace';
      /* Names sit under the character's feet, not above the head: a seated agent's
         head is level with the bench, so an overhead tag landed on the desk and
         read as a label for the monitor. */
      const floorBottom = this.geometry.floor.y + this.geometry.floor.h;
      for (const ch of this.characters) {
        const st = this.states.get(ch.member.tool) || { state: 'pending' };
        ctx.fillStyle = st.state === 'pending' ? 'rgba(244,247,255,0.6)' : P.label;
        const y = Math.min(ch.y + 12, floorBottom - 4);
        ctx.fillText(ch.member.name, ch.x, y);
      }
    }

    drawStationLabels() {
      const ctx = this.ctx;
      const f = this.geometry.floor;
      ctx.textAlign = 'center';
      ctx.font = '9.5px "Geist Mono", ui-monospace, monospace';
      for (const st of this.geometry.stations) {
        const tool = this.stationTool(st);
        const info = this.states.get(tool) || { state: 'pending' };
        ctx.fillStyle = STATE_COLOURS[info.state] || STATE_COLOURS.pending;
        const label = info.state === 'running' && info.percent != null
          ? `${tool} ${Math.round(info.percent)}%`
          : tool;
        ctx.fillText(label, st.x, f.y + f.h + 14);
      }
    }
  }

  window.NexusOffice = { OfficeScene };
})();
