'use strict';

/**
 * Office scene + renderer.
 *
 * Top-down room in the style of the reference the operator supplied: wooden
 * floor, five desks with CRT monitors facing the seated character, potted plants
 * in the corners, a submission board on the wall. Characters are not pinned to
 * their chairs:
 *
 *   pending   wander the floor, pausing at random waypoints
 *   running   walk to their own desk, then type (typing frames)
 *   done      walk to the submission board, pause to submit, then wander again
 *   failed    walk to the board and stay there (needs attention)
 *   skipped   wander slowly, dimmed
 *
 * Movement is a small steering loop rather than pathfinding: the room is one
 * open floor, so a straight line with arrival damping is enough and it cannot
 * get stuck on a corner.
 *
 * Sprite format is Pixel Agents' (see public/office/ASSETS.md):
 *   112x96 sheet, 7 frames (16px) x 3 rows (32px): down, up, right; left mirrors.
 *   cols 0-2 walk, 3-4 typing, 5-6 reading.
 */

const TILE = 16;
const FRAME_W = 16;
const FRAME_H = 32;
const COLS = 7;
const SCALE = 2.5;
const WALK_SPEED = 34;        // px per second
const ARRIVE = 5;             // px: close enough to count as arrived
const FRAME_MS = 150;

const POSES = { walk: [0, 1, 2, 1], typing: [3, 4], reading: [5, 6] };

const ROOM = {
  wallTop: 30,
  wallFace: 12,
  floorInset: 12,
  palette: {
    floor: '#5a3a24',
    floorLight: '#6b4730',
    floorDark: '#4a2f1d',
    plank: 'rgba(30,16,8,0.35)',
    wall: '#2a1c14',
    wallTrim: '#7a5233',
    deskTop: '#8a5a34',
    deskFront: '#6b4326',
    deskEdge: '#a97044',
    crt: '#cfd6c4',
    crtBezel: '#9aa294',
    screen: '#7fe08a',
    plant: '#2f7a3f',
    plantDark: '#1f5a2c',
    pot: '#8a4b2b',
    board: '#3a2a1c',
    boardPaper: '#e8e2cf',
    label: 'rgba(244,247,255,0.80)',
    labelDim: 'rgba(244,247,255,0.42)',
  },
};

function loadImage(src) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error(`asset failed: ${src}`));
    img.src = src;
  });
}

class OfficeScene {
  constructor(canvas, crew) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.crew = crew;
    this.sheets = new Map();
    this.ready = false;
    this.error = null;
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.last = 0;
    this.raf = null;
    this.t = 0;
    this.characters = crew.map((member, index) => ({
      member,
      x: 0, y: 0, tx: 0, ty: 0,
      dir: 'down',
      mode: 'wander',
      moving: false,
      frame: 0,
      animMs: 0,
      pauseUntil: 0,
      submitted: false,
      index,
    }));
    this.states = new Map(crew.map((member) => [member.tool, { state: 'pending', percent: null }]));
    this.geometry = null;
  }

  async load() {
    try {
      await Promise.all(this.crew.map(async (member) => {
        this.sheets.set(member.tool, await loadImage(`/office/characters/${member.sheet}`));
      }));
      this.ready = true;
      this.resize();
      return true;
    } catch (err) {
      this.error = err.message;
      return false;
    }
  }

  resize() {
    const rect = this.canvas.getBoundingClientRect();
    const width = Math.max(360, Math.floor(rect.width));
    const height = Math.max(240, Math.floor(rect.height));
    this.canvas.width = Math.floor(width * this.dpr);
    this.canvas.height = Math.floor(height * this.dpr);
    this.ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    this.width = width;
    this.height = height;
    this.layout();
    this.placeCharacters();
  }

  /** Room geometry: floor box, five desks along the top, board on the right wall. */
  layout() {
    /* The bottom 22px are reserved for the tool labels, so the floor box has to
       stop short of them; drawing labels at height-2 clipped their descenders. */
    const LABEL_BAND = 22;
    const floor = {
      x: ROOM.floorInset,
      y: ROOM.wallTop + ROOM.wallFace,
      w: this.width - ROOM.floorInset * 2,
      h: this.height - ROOM.wallTop - ROOM.wallFace - ROOM.floorInset - LABEL_BAND,
    };
    const count = this.crew.length;
    const deskW = Math.min(76, (floor.w - 60) / count - 8);
    const desks = this.crew.map((member, index) => {
      const slot = floor.w / count;
      const cx = floor.x + slot * index + slot / 2;
      return {
        member,
        cx,
        seatX: cx,
        seatY: floor.y + 74,
        deskX: cx - deskW / 2,
        deskY: floor.y + 86,
        deskW,
        deskH: 22,
      };
    });
    this.geometry = {
      floor,
      desks,
      board: { x: floor.x + floor.w - 46, y: floor.y + 8, w: 34, h: 40 },
      plants: [
        { x: floor.x + 12, y: floor.y + floor.h - 16 },
        { x: floor.x + floor.w - 16, y: floor.y + floor.h - 16 },
        { x: floor.x + 12, y: floor.y + 40 },
      ],
      bounds: {
        minX: floor.x + 14,
        maxX: floor.x + floor.w - 14,
        minY: floor.y + 30,
        maxY: floor.y + floor.h - 12,
      },
    };
  }

  /** Park everyone at their seat on first layout, so no one starts mid-air. */
  placeCharacters() {
    if (!this.geometry) return;
    for (const ch of this.characters) {
      const desk = this.geometry.desks[ch.index];
      if (!desk) continue;
      if (!ch.x && !ch.y) {
        ch.x = desk.cx;
        ch.y = desk.seatY;
        ch.tx = desk.cx;
        ch.ty = desk.seatY;
        /* pending agents should be on their feet immediately, not parked */
        this.pickWaypoint(ch);
      }
    }
  }

  setStage(tool, { state, percent = null }) {
    const entry = this.states.get(tool);
    if (!entry) return;
    const previous = entry.state;
    entry.state = state;
    entry.percent = percent;
    if (previous !== state) {
      const ch = this.characters.find((c) => c.member.tool === tool);
      if (ch) this.applyState(ch, state);
    }
  }

  /** State transition: choose a destination, or stop where we are. */
  applyState(ch, state) {
    const desk = this.geometry?.desks[ch.index];
    if (!desk) return;
    if (state === 'running') {
      ch.mode = 'seek-desk';
      ch.tx = desk.seatX;
      ch.ty = desk.seatY;
      ch.submitted = false;
      ch.pauseUntil = 0;
      return;
    }
    if (state === 'done' || state === 'failed') {
      ch.mode = ch.submitted ? 'wander' : 'seek-board';
      if (!ch.submitted) {
        const board = this.geometry.board;
        ch.tx = board.x + board.w / 2;
        ch.ty = board.y + board.h + 16;
        ch.pauseUntil = 0;
      }
      return;
    }
    // pending / skipped: back to wandering
    ch.mode = 'wander';
    ch.pauseUntil = 0;
    ch.submitted = false;
    this.pickWaypoint(ch);
  }

  pickWaypoint(ch) {
    const b = this.geometry.bounds;
    ch.tx = b.minX + Math.random() * (b.maxX - b.minX);
    ch.ty = b.minY + Math.random() * (b.maxY - b.minY);
    ch.pauseUntil = this.t + 600 + Math.random() * 1800;
  }

  update(dt) {
    this.t += dt;
    for (const ch of this.characters) {
      const state = this.states.get(ch.member.tool)?.state || 'pending';

      /* Arrival handling runs before movement so a completed trip can hand over
         to the next mode in the same frame. */
      const dist = Math.hypot(ch.tx - ch.x, ch.ty - ch.y);
      if (ch.mode === 'seek-desk' && dist <= ARRIVE) {
        ch.mode = 'work';
        ch.moving = false;
      } else if (ch.mode === 'seek-board' && dist <= ARRIVE) {
        ch.mode = 'submit';
        ch.moving = false;
        ch.pauseUntil = this.t + 900;
      } else if (ch.mode === 'submit' && this.t > ch.pauseUntil) {
        ch.submitted = true;
        ch.mode = 'wander';
        this.pickWaypoint(ch);
      } else if (ch.mode === 'wander' && dist <= ARRIVE && this.t > ch.pauseUntil) {
        this.pickWaypoint(ch);
      }

      /* The pipeline can change under us; the state is the source of truth. */
      if (state === 'running' && ch.mode !== 'seek-desk' && ch.mode !== 'work') this.applyState(ch, 'running');
      if ((state === 'done' || state === 'failed') && ch.mode !== 'seek-board' && ch.mode !== 'submit' && !ch.submitted) this.applyState(ch, state);

      /* Movement for the walking modes. */
      if (ch.mode === 'seek-desk' || ch.mode === 'seek-board' || ch.mode === 'wander') {
        const dx = ch.tx - ch.x;
        const dy = ch.ty - ch.y;
        const d = Math.hypot(dx, dy);
        if (d > ARRIVE) {
          const step = Math.min(d, (WALK_SPEED * dt) / 1000);
          ch.x += (dx / d) * step;
          ch.y += (dy / d) * step;
          ch.moving = true;
          ch.dir = Math.abs(dx) > Math.abs(dy)
            ? (dx > 0 ? 'right' : 'left')
            : (dy > 0 ? 'down' : 'up');
        } else {
          ch.moving = false;
        }
      } else {
        ch.moving = false;
        if (ch.mode === 'work') ch.dir = 'down';
      }

      /* Animation clock. */
      ch.animMs += dt;
      if (ch.animMs >= FRAME_MS) {
        ch.animMs = 0;
        ch.frame += 1;
      }
    }
  }

  frameIndex(ch) {
    const state = this.states.get(ch.member.tool)?.state || 'pending';
    if (ch.mode === 'work') {
      const frames = POSES.typing;
      return frames[Math.floor(this.t / 300) % frames.length];
    }
    if (ch.mode === 'submit') {
      const frames = POSES.reading;
      return frames[Math.floor(this.t / 300) % frames.length];
    }
    if (state === 'done' && ch.mode === 'wander') {
      const frames = POSES.reading;
      return frames[Math.floor(this.t / 400) % frames.length];
    }
    const frames = POSES.walk;
    return ch.moving ? frames[ch.frame % frames.length] : frames[0];
  }

  draw() {
    if (!this.ready || !this.geometry) return;
    const ctx = this.ctx;
    const P = ROOM.palette;
    const { floor, desks, board, plants } = this.geometry;

    ctx.clearRect(0, 0, this.width, this.height);

    /* ---- back wall */
    ctx.fillStyle = P.wall;
    ctx.fillRect(0, 0, this.width, ROOM.wallTop + ROOM.wallFace);
    ctx.fillStyle = P.wallTrim;
    ctx.fillRect(0, ROOM.wallTop - 3, this.width, 3);

    /* ---- wooden floor: planks running horizontally, offset every row */
    ctx.save();
    ctx.beginPath();
    ctx.rect(floor.x, floor.y, floor.w, floor.h);
    ctx.clip();
    ctx.fillStyle = P.floor;
    ctx.fillRect(floor.x, floor.y, floor.w, floor.h);
    for (let row = 0, y = floor.y; y < floor.y + floor.h; row += 1, y += TILE) {
      ctx.fillStyle = row % 2 ? P.floorLight : P.floorDark;
      ctx.globalAlpha = 0.35;
      ctx.fillRect(floor.x, y, floor.w, TILE);
      ctx.globalAlpha = 1;
      ctx.fillStyle = P.plank;
      ctx.fillRect(floor.x, y + TILE - 1, floor.w, 1);
      /* plank joints, staggered per row */
      for (let x = floor.x + (row % 2 ? TILE * 2 : TILE); x < floor.x + floor.w; x += TILE * 4) {
        ctx.fillRect(x, y, 1, TILE);
      }
    }
    ctx.restore();
    /* wall/floor shadow line */
    ctx.fillStyle = 'rgba(0,0,0,0.35)';
    ctx.fillRect(floor.x, floor.y, floor.w, 3);

    /* ---- plants (behind desks) */
    for (const plant of plants) this.drawPlant(plant.x, plant.y);

    /* ---- desks with CRT monitors */
    for (const desk of desks) this.drawDesk(desk);

    /* ---- submission board on the wall */
    this.drawBoard(board);

    /* ---- characters, sorted by y so the nearest overlaps correctly */
    const drawables = this.characters.map((ch) => ({
      ch,
      desk: desks[ch.index],
      depth: ch.mode === 'work' ? this.geometry.desks[ch.index].deskY + 1 : ch.y,
    })).sort((a, b) => a.depth - b.depth);

    for (const item of drawables) {
      if (item.ch.mode === 'work') {
        /* seated: draw the body first, then the desk covers the legs */
        this.drawCharacter(item.ch);
        this.drawDeskFront(item.desk);
      } else {
        this.drawCharacter(item.ch);
      }
    }

    /* ---- name tags, last so no desk or plant can cover one */
    ctx.textAlign = 'center';
    ctx.font = '600 9.5px "Geist Mono", ui-monospace, monospace';
    for (const ch of this.characters) {
      const state = this.states.get(ch.member.tool)?.state || 'pending';
      ctx.fillStyle = state === 'pending' ? 'rgba(244,247,255,0.55)' : 'rgba(244,247,255,0.92)';
      const drawH = FRAME_H * SCALE;
      const tagY = Math.max(this.geometry.floor.y + 10, ch.y - drawH + 8);
      ctx.fillText(ch.member.name, ch.x, tagY);
    }

    /* ---- station labels: the tool that owns the desk.
       Names are drawn with the character instead, because characters walk. */
    ctx.textAlign = 'center';
    for (const desk of desks) {
      const state = this.states.get(desk.member.tool)?.state || 'pending';
      const percent = this.states.get(desk.member.tool)?.percent;
      ctx.font = '9.5px "Geist Mono", ui-monospace, monospace';
      ctx.fillStyle = state === 'running' ? '#5fe3c0'
        : (state === 'failed' ? '#ff6b81' : (state === 'done' ? '#8ee6a8' : 'rgba(244,247,255,0.34)'));
      const label = state === 'running' && percent != null
        ? `${desk.member.tool} ${Math.round(percent)}%`
        : desk.member.tool;
      ctx.fillText(label, desk.cx, floor.y + floor.h + 12);
    }
  }

  drawPlant(x, y) {
    const P = ROOM.palette;
    const ctx = this.ctx;
    ctx.fillStyle = 'rgba(0,0,0,0.26)';
    ctx.beginPath();
    ctx.ellipse(x, y + 3, 8, 3, 0, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = P.pot;
    ctx.fillRect(x - 5, y - 6, 10, 8);
    ctx.fillStyle = P.plantDark;
    ctx.fillRect(x - 7, y - 18, 14, 12);
    ctx.fillStyle = P.plant;
    ctx.fillRect(x - 5, y - 22, 4, 6);
    ctx.fillRect(x + 1, y - 24, 4, 8);
    ctx.fillRect(x - 1, y - 16, 3, 5);
    ctx.fillRect(x + 3, y - 15, 3, 4);
  }

  drawDesk(desk) {
    const P = ROOM.palette;
    const ctx = this.ctx;
    const { deskX: x, deskY: y, deskW: w, deskH: h } = desk;

    /* desk slab */
    ctx.fillStyle = P.deskTop;
    ctx.fillRect(x, y, w, h);
    ctx.fillStyle = P.deskEdge;
    ctx.fillRect(x, y, w, 3);
    ctx.fillStyle = P.deskFront;
    ctx.fillRect(x, y + h - 5, w, 5);
    /* legs */
    ctx.fillStyle = '#3d2517';
    ctx.fillRect(x + 3, y + h, 4, 8);
    ctx.fillRect(x + w - 7, y + h, 4, 8);
    /* CRT on the left of the slab, papers on the right */
    this.drawCRT(x + 8, y - 16, desk.member.tool);
    ctx.fillStyle = '#d9d2bd';
    ctx.fillRect(x + w - 22, y + 4, 14, 10);
    ctx.fillStyle = 'rgba(0,0,0,0.25)';
    ctx.fillRect(x + w - 20, y + 7, 10, 1);
    ctx.fillRect(x + w - 20, y + 9, 8, 1);
  }

  drawDeskFront(desk) {
    /* Only the lower part, drawn over the seated character's legs. */
    const P = ROOM.palette;
    const ctx = this.ctx;
    const { deskX: x, deskY: y, deskW: w, deskH: h } = desk;
    const coverY = y + 6;
    ctx.fillStyle = P.deskTop;
    ctx.fillRect(x, coverY, w, h - 6);
    ctx.fillStyle = P.deskFront;
    ctx.fillRect(x, y + h - 5, w, 5);
    ctx.fillStyle = '#3d2517';
    ctx.fillRect(x + 3, y + h, 4, 8);
    ctx.fillRect(x + w - 7, y + h, 4, 8);
  }

  drawCRT(x, y, tool) {
    const P = ROOM.palette;
    const ctx = this.ctx;
    const state = this.states.get(tool)?.state || 'pending';
    const w = 24;
    const h = 20;
    /* case */
    ctx.fillStyle = P.crt;
    ctx.fillRect(x, y, w, h);
    ctx.fillStyle = P.crtBezel;
    ctx.fillRect(x, y, w, 2);
    ctx.fillRect(x, y + h - 3, w, 3);
    /* screen */
    ctx.fillStyle = '#101a12';
    ctx.fillRect(x + 3, y + 3, w - 6, h - 8);
    const on = state === 'running' || state === 'done';
    ctx.globalAlpha = state === 'running' ? 0.6 + 0.35 * Math.sin(this.t / 260) : (on ? 0.75 : 0.18);
    ctx.fillStyle = state === 'failed' ? '#ff6b81' : P.screen;
    ctx.fillRect(x + 4, y + 4, w - 8, h - 10);
    ctx.globalAlpha = 1;
    /* scanlines */
    ctx.fillStyle = 'rgba(0,0,0,0.28)';
    for (let line = y + 6; line < y + h - 6; line += 3) ctx.fillRect(x + 4, line, w - 8, 1);
    /* base */
    ctx.fillStyle = P.crtBezel;
    ctx.fillRect(x + w / 2 - 5, y + h, 10, 3);
  }

  drawBoard(board) {
    const P = ROOM.palette;
    const ctx = this.ctx;
    ctx.fillStyle = P.board;
    ctx.fillRect(board.x, board.y, board.w, board.h);
    ctx.fillStyle = P.wallTrim;
    ctx.fillRect(board.x, board.y, board.w, 2);
    /* pinned papers */
    const done = this.characters.filter((ch) => ch.submitted).length;
    for (let i = 0; i < 6; i += 1) {
      const px = board.x + 4 + (i % 3) * 10;
      const py = board.y + 6 + Math.floor(i / 3) * 14;
      ctx.fillStyle = i < done ? '#bfe6c0' : P.boardPaper;
      ctx.fillRect(px, py, 7, 9);
      ctx.fillStyle = 'rgba(0,0,0,0.25)';
      ctx.fillRect(px + 1, py + 2, 5, 1);
      ctx.fillRect(px + 1, py + 4, 4, 1);
    }
    ctx.font = '9px "Geist Mono", ui-monospace, monospace';
    ctx.textAlign = 'center';
    ctx.fillStyle = 'rgba(244,247,255,0.55)';
    ctx.fillText('SUBMIT', board.x + board.w / 2, board.y + board.h + 12);
  }

  drawCharacter(ch) {
    const sheet = this.sheets.get(ch.member.tool);
    if (!sheet) return;
    const ctx = this.ctx;
    const frame = this.frameIndex(ch);
    const row = ch.dir === 'up' ? 1 : (ch.dir === 'right' || ch.dir === 'left' ? 2 : 0);
    const drawW = FRAME_W * SCALE;
    const drawH = FRAME_H * SCALE;
    const state = this.states.get(ch.member.tool)?.state || 'pending';

    ctx.save();
    ctx.imageSmoothingEnabled = false;
    if (ch.dir === 'left') {
      ctx.translate(ch.x, ch.y - drawH + 10);
      ctx.scale(-1, 1);
      ctx.globalAlpha = state === 'skipped' ? 0.35 : (state === 'pending' ? 0.85 : 1);
      ctx.drawImage(sheet, frame * FRAME_W, row * FRAME_H, FRAME_W, FRAME_H,
        -drawW / 2, 0, drawW, drawH);
    } else {
      ctx.globalAlpha = state === 'skipped' ? 0.35 : (state === 'pending' ? 0.85 : 1);
      ctx.drawImage(sheet, frame * FRAME_W, row * FRAME_H, FRAME_W, FRAME_H,
        Math.round(ch.x - drawW / 2), Math.round(ch.y - drawH + 10), drawW, drawH);
    }
    ctx.restore();

    /* shadow to plant the sprite on the floor */
    ctx.fillStyle = 'rgba(0,0,0,0.28)';
    ctx.beginPath();
    ctx.ellipse(ch.x, ch.y + 9, 9, 3, 0, 0, Math.PI * 2);
    ctx.fill();

    /* Name tags are drawn in a second pass (see draw()), because a character
       walking behind a desk would otherwise have its tag covered by the desk. */

    /* working pip */
    if (ch.mode === 'work') {
      ctx.fillStyle = '#5fe3c0';
      const pipY = ch.y - drawH + 4 + Math.sin(this.t / 200) * 1.5;
      ctx.fillRect(ch.x - 2, pipY, 4, 4);
    }
  }

  start() {
    if (this.raf) return;
    this.last = performance.now();
    const loop = (now) => {
      const dt = Math.min(100, now - this.last);
      this.last = now;
      this.update(dt);
      this.draw();
      this.raf = requestAnimationFrame(loop);
    };
    this.raf = requestAnimationFrame(loop);
  }

  stop() {
    if (this.raf) cancelAnimationFrame(this.raf);
    this.raf = null;
  }
}

window.NexusOffice = { OfficeScene, POSES, TILE, FRAME_W, FRAME_H, COLS };

if (typeof module !== 'undefined' && module.exports) {
  module.exports = window.NexusOffice;
}