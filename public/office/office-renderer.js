'use strict';

/**
 * Office renderer.
 *
 * A canvas re-implementation of the parts of Pixel Agents' renderer this console
 * needs: 16px tiles, 16x32 character frames, furniture sprites blitted by
 * footprint. The asset format is the upstream one (see public/office/ASSETS.md),
 * so furniture and floors can be dropped in from an asset pack unchanged.
 *
 * Character sheet layout, per core/src/assets/pngDecoder.ts:
 *   rows   0 = facing down, 1 = up, 2 = right (left = mirrored right)
 *   cols   0-2 walk, 3-4 typing (seated), 5-6 reading
 *
 * The scene is authored here rather than imported as a full layout JSON: five
 * seats in a row, a desk and PC per seat, a wall band with decorations. That is
 * all the office needs, and it keeps the render code small enough to audit.
 */

const TILE = 16;
const FRAME_W = 16;
const FRAME_H = 32;
const COLS = 7;

const POSES = {
  idle: [0, 1, 2, 1],      // walk frames make a decent standing idle
  walk: [0, 1, 2, 1],
  typing: [3, 4],
  reading: [5, 6],
};

const COLOURS = {
  void: '#070b19',
  wallTop: '#1a2440',
  wallFace: '#243354',
  floorA: '#151d33',
  floorB: '#121a2e',
  grid: 'rgba(140,168,255,0.07)',
  desk: '#2a3550',
  deskTop: '#37456a',
  seat: '#1d2740',
  glow: 'rgba(95,227,192,0.55)',
  glowWarm: 'rgba(255,122,0,0.5)',
  label: 'rgba(244,247,255,0.72)',
  labelDim: 'rgba(244,247,255,0.38)',
};

function loadImage(src) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error(`asset failed: ${src}`));
    img.src = src;
  });
}

class OfficeRenderer {
  /**
   * @param {HTMLCanvasElement} canvas
   * @param {Array<{id,name,tool,sheet}>} crew
   */
  constructor(canvas, crew) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.crew = crew;
    this.sheets = new Map();
    this.ready = false;
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.states = new Map(crew.map((member) => [member.tool, { state: 'pending', percent: null, frame: 0 }]));
    this.timer = null;
    this.tick = 0;
    this.geometry = null;
    this.error = null;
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
    const width = Math.max(320, Math.floor(rect.width));
    const height = Math.max(220, Math.floor(rect.height));
    this.canvas.width = Math.floor(width * this.dpr);
    this.canvas.height = Math.floor(height * this.dpr);
    this.ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    this.width = width;
    this.height = height;
    this.layout();
  }

  /** Seat positions: five desks spread across the floor, scaled to the canvas. */
  layout() {
    const seats = this.crew.length;
    const marginX = 28;
    const usable = this.width - marginX * 2;
    const step = usable / seats;
    const floorTop = 44;
    const floorBottom = this.height - 30;
    const midY = floorTop + (floorBottom - floorTop) / 2;
    this.geometry = {
      floorTop,
      floorBottom,
      seats: this.crew.map((member, index) => ({
        member,
        x: marginX + step * index + step / 2,
        y: midY,
        deskW: Math.min(52, step - 14),
      })),
    };
  }

  setStage(tool, { state, percent = null }) {
    const entry = this.states.get(tool);
    if (!entry) return;
    entry.state = state;
    entry.percent = percent;
  }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => {
      this.tick += 1;
      this.draw();
    }, 150);
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /**
   * Frame selection. There is no dedicated "seated idle" in the sheet, so:
   *   running -> the two typing frames, alternating
   *   done    -> the two reading frames, alternating
   *   else    -> a single reading frame, held (sitting, hands still)
   */
  frameFor(entry) {
    if (entry.state === 'running') {
      const frames = POSES.typing;
      return frames[Math.floor(this.tick / 2) % frames.length];
    }
    if (entry.state === 'done') {
      const frames = POSES.reading;
      return frames[Math.floor(this.tick / 3) % frames.length];
    }
    return POSES.reading[0];
  }

  /**
   * Draw order is what makes a character read as *sitting*: chair back, then the
   * character, then the desk slab over their legs, then the monitor on the slab.
   * Any other order and the sprite looks like it is standing on the furniture.
   */
  /**
   * Station geometry in canvas pixels, all derived from one baseline so a resize
   * cannot desynchronise desk, monitor and sprite:
   *   baseline  feet / folded legs of the sprite land here
   *   deskTop   baseline - 22, covers the lower quarter of the sprite
   *   monTop    deskTop - 26, screen sits on the slab in front of the torso
   */
  station(seat) {
    const scale = 3;
    const drawW = FRAME_W * scale;
    const drawH = FRAME_H * scale;
    const baseline = seat.y + 58;
    const deskTop = baseline - 22;
    const deskH = 20;
    const monW = 34;
    const monH = 24;
    return {
      scale, drawW, drawH, baseline, deskTop, deskH, monW, monH,
      spriteTop: baseline - drawH,
      monX: seat.x - monW / 2,
      monY: deskTop - monH,
    };
  }

  screenColour(entry) {
    if (entry.state === 'running') return { fill: '#5fe3c0', alpha: 0.55 + 0.3 * Math.sin(this.tick / 2) };
    if (entry.state === 'done') return { fill: '#35d39a', alpha: 0.45 };
    if (entry.state === 'failed') return { fill: '#ff6b81', alpha: 0.6 };
    return { fill: '#2b5bff', alpha: 0.22 };
  }

  /**
   * Draw order is what makes a character read as *sitting*: chair back, then the
   * character, then the desk slab over their legs, then the monitor in front.
   * Any other order and the sprite looks like it is standing on the furniture.
   */
  draw() {
    if (!this.ready || !this.geometry) return;
    const ctx = this.ctx;
    const { floorTop, floorBottom, seats } = this.geometry;

    ctx.clearRect(0, 0, this.width, this.height);

    /* ---- back wall band */
    ctx.fillStyle = COLOURS.wallTop;
    ctx.fillRect(0, 0, this.width, 26);
    ctx.fillStyle = COLOURS.wallFace;
    ctx.fillRect(0, 26, this.width, 8);
    ctx.fillStyle = 'rgba(140,168,255,0.16)';
    ctx.fillRect(0, 34, this.width, 1);

    /* ---- floor: 16px checker + grid, matching the tile asset scale */
    for (let y = floorTop - 12; y < floorBottom; y += TILE) {
      for (let x = 0; x < this.width; x += TILE) {
        const odd = ((x / TILE) + (y / TILE)) % 2 === 0;
        ctx.fillStyle = odd ? COLOURS.floorA : COLOURS.floorB;
        ctx.fillRect(x, y, TILE, TILE);
      }
    }
    ctx.strokeStyle = COLOURS.grid;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let x = 0; x <= this.width; x += TILE) {
      ctx.moveTo(x + 0.5, floorTop - 12);
      ctx.lineTo(x + 0.5, floorBottom);
    }
    for (let y = floorTop - 12; y <= floorBottom; y += TILE) {
      ctx.moveTo(0, y + 0.5);
      ctx.lineTo(this.width, y + 0.5);
    }
    ctx.stroke();

    for (const seat of seats) {
      const entry = this.states.get(seat.member.tool) || { state: 'pending', percent: null };
      const g = this.station(seat);
      const deskW = seat.deskW;

      /* ---- chair: back panel + seat cushion, drawn first = behind the body */
      ctx.fillStyle = '#232e49';
      ctx.fillRect(seat.x - 15, g.deskTop - 34, 30, 22);
      ctx.fillStyle = '#2c3a5c';
      ctx.fillRect(seat.x - 15, g.deskTop - 34, 30, 3);
      ctx.fillStyle = '#1a2238';
      ctx.fillRect(seat.x - 14, g.deskTop - 12, 28, 10);

      /* ---- character, seated frame */
      const sheet = this.sheets.get(seat.member.tool);
      if (sheet) {
        const frame = this.frameFor(entry);
        ctx.imageSmoothingEnabled = false;
        ctx.globalAlpha = entry.state === 'skipped' ? 0.3 : (entry.state === 'pending' ? 0.66 : 1);
        ctx.drawImage(
          sheet,
          frame * FRAME_W, 0, FRAME_W, FRAME_H,
          Math.round(seat.x - g.drawW / 2), Math.round(g.spriteTop), g.drawW, g.drawH
        );
        ctx.globalAlpha = 1;
      }

      /* ---- desk: slab over the legs, front face, legs down to the floor */
      ctx.fillStyle = '#33405f';
      ctx.fillRect(seat.x - deskW / 2, g.deskTop, deskW, 7);
      ctx.fillStyle = '#1e2740';
      ctx.fillRect(seat.x - deskW / 2, g.deskTop + 7, deskW, g.deskH - 7);
      ctx.fillStyle = 'rgba(140,168,255,0.20)';
      ctx.fillRect(seat.x - deskW / 2, g.deskTop, deskW, 1);
      ctx.fillStyle = '#131a2c';
      ctx.fillRect(seat.x - deskW / 2 + 3, g.deskTop + g.deskH, 4, 12);
      ctx.fillRect(seat.x + deskW / 2 - 7, g.deskTop + g.deskH, 4, 12);

      /* ---- monitor, seen from behind: the character faces the screen, we see
         the back panel. The only light escaping toward the viewer is the glow
         spilling around the bezel, which is how a real back-of-monitor reads. */
      const screen = this.screenColour(entry);
      ctx.fillStyle = '#101827';
      ctx.fillRect(g.monX - 2, g.monY - 2, g.monW + 4, g.monH + 4);
      ctx.fillStyle = '#1a2438';
      ctx.fillRect(g.monX, g.monY, g.monW, g.monH);
      ctx.fillStyle = '#141c2c';
      ctx.fillRect(g.monX + 3, g.monY + 3, g.monW - 6, g.monH - 6);
      /* vent slots */
      ctx.fillStyle = '#0d1420';
      for (let line = g.monY + 6; line < g.monY + g.monH - 4; line += 4) {
        ctx.fillRect(g.monX + 6, line, g.monW - 12, 1);
      }
      /* status LED, colour follows state */
      ctx.globalAlpha = entry.state === 'running' ? 0.65 + 0.35 * Math.sin(this.tick / 2) : 1;
      ctx.fillStyle = screen.fill;
      ctx.fillRect(g.monX + g.monW - 6, g.monY + g.monH - 6, 2, 2);
      ctx.globalAlpha = 1;
      /* light spill: the screen bleeds around the bezel onto the desk */
      if (entry.state === 'running' || entry.state === 'done') {
        ctx.globalAlpha = 0.16;
        ctx.fillStyle = screen.fill;
        ctx.fillRect(g.monX - 4, g.monY - 3, g.monW + 8, 2);
        ctx.fillRect(g.monX - 4, g.monY + g.monH + 1, g.monW + 8, 2);
        ctx.globalAlpha = 1;
      }
      ctx.fillStyle = '#111828';
      ctx.fillRect(seat.x - 5, g.monY + g.monH + 2, 10, 4);

      /* ---- name + tool label */
      ctx.textAlign = 'center';
      ctx.textBaseline = 'alphabetic';
      ctx.font = '700 12px "Geist Mono", ui-monospace, monospace';
      ctx.fillStyle = entry.state === 'pending' ? '#7d879e' : '#e8eefc';
      ctx.fillText(seat.member.name, seat.x, floorBottom - 15);
      ctx.font = '10px "Geist Mono", ui-monospace, monospace';
      ctx.fillStyle = entry.state === 'running'
        ? '#5fe3c0'
        : (entry.state === 'failed' ? '#ff6b81' : (entry.state === 'done' ? '#35d39a' : '#8f9ab2'));
      const toolLabel = entry.state === 'running' && entry.percent != null
        ? `${seat.member.tool} ${Math.round(entry.percent)}%`
        : seat.member.tool;
      ctx.fillText(toolLabel, seat.x, floorBottom - 3);

      /* ---- activity pip above the monitor while the stage runs */
      if (entry.state === 'running') {
        ctx.fillStyle = COLOURS.glow;
        const pipY = g.monY - 10 + Math.sin(this.tick / 2) * 1.5;
        ctx.fillRect(seat.x - 2, pipY, 4, 4);
      }
    }
  }
}


/* Browser global: the console loads this before app.js. */
window.NexusOffice = { OfficeRenderer, POSES, TILE, FRAME_W, FRAME_H, COLS };

if (typeof module !== 'undefined' && module.exports) {
  module.exports = window.NexusOffice;
}