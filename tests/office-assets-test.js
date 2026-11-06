'use strict';
/**
 * public/office/characters/*.png must stay in the 7x3 frame layout the renderer
 * assumes, and every frame the renderer picks must have something in it.
 *
 * The renderer picks frames by index (walk 0-2, typing 3-4, reading 5-6) and
 * derives geometry from the sheet size, so a sheet that is not an exact 7x3
 * grid silently shifts every animation instead of failing visibly.
 */

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const assert = require('node:assert');

const DIR = path.join(__dirname, '..', 'public', 'office', 'characters');
const SHEETS = [0, 1, 2, 3, 4].map((i) => ({
  name: `char_${i}.png`,
  file: path.join(DIR, `char_${i}.png`),
}));

let passed = 0;
let failed = 0;

function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name} -> ${err.message}`);
  }
}

/** Minimal PNG reader: dimensions + RGBA pixels (8-bit, colour type 6). */
function readPng(file) {
  const buf = fs.readFileSync(file);
  assert.equal(buf.readUInt32BE(0), 0x89504e47, 'not a PNG');
  let pos = 8;
  let ihdr = null;
  const idat = [];
  while (pos < buf.length) {
    const len = buf.readUInt32BE(pos);
    const type = buf.toString('ascii', pos + 4, pos + 8);
    const data = buf.subarray(pos + 8, pos + 8 + len);
    if (type === 'IHDR') {
      ihdr = {
        width: data.readUInt32BE(0),
        height: data.readUInt32BE(4),
        depth: data[8],
        colour: data[9],
        interlace: data[12],
      };
    } else if (type === 'IDAT') {
      idat.push(data);
    } else if (type === 'IEND') {
      break;
    }
    pos += 12 + len;
  }
  assert.ok(ihdr, 'no IHDR');
  assert.equal(ihdr.depth, 8, 'expected 8-bit');
  assert.equal(ihdr.colour, 6, 'expected RGBA');
  assert.equal(ihdr.interlace, 0, 'expected non-interlaced');

  const raw = zlib.inflateSync(Buffer.concat(idat));
  const bpp = 4;
  const stride = ihdr.width * bpp;
  const out = Buffer.alloc(ihdr.width * ihdr.height * bpp);
  let prev = Buffer.alloc(stride);

  for (let y = 0; y < ihdr.height; y++) {
    const filter = raw[y * (stride + 1)];
    const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    const cur = Buffer.alloc(stride);
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? cur[x - bpp] : 0;
      const b = prev[x];
      const c = x >= bpp ? prev[x - bpp] : 0;
      const v = line[x];
      let val;
      switch (filter) {
        case 0: val = v; break;
        case 1: val = v + a; break;
        case 2: val = v + b; break;
        case 3: val = v + ((a + b) >> 1); break;
        case 4: {
          const p = a + b - c;
          const pa = Math.abs(p - a);
          const pb = Math.abs(p - b);
          const pc = Math.abs(p - c);
          val = v + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c);
          break;
        }
        default: throw new Error(`bad filter ${filter}`);
      }
      cur[x] = val & 0xff;
    }
    cur.copy(out, y * stride);
    prev = cur;
  }
  return { width: ihdr.width, height: ihdr.height, data: out };
}

/** Count opaque pixels inside one frame. */
function frameOpaque(img, col, row, fw, fh) {
  let n = 0;
  for (let y = 0; y < fh; y++) {
    for (let x = 0; x < fw; x++) {
      const px = ((row * fh + y) * img.width + (col * fw + x)) * 4;
      if (img.data[px + 3] > 8) n += 1;
    }
  }
  return n;
}

const FRAME_COLS = 7;
const FRAME_ROWS = 3;
const images = new Map();

check('all five sheets exist', () => {
  for (const s of SHEETS) assert.ok(fs.existsSync(s.file), `missing ${s.name}`);
});

for (const sheet of SHEETS) {
  check(`${sheet.name} is an exact 7x3 grid`, () => {
    const img = readPng(sheet.file);
    images.set(sheet.name, img);
    assert.equal(img.width % FRAME_COLS, 0, `${img.width} is not 7 frames wide`);
    assert.equal(img.height % FRAME_ROWS, 0, `${img.height} is not 3 rows tall`);
    const fw = img.width / FRAME_COLS;
    const fh = img.height / FRAME_ROWS;
    assert.ok(fw >= 16 && fh >= 32, `frame ${fw}x${fh} is too small`);
  });

  check(`${sheet.name} has content in frame 0 and the typing frame`, () => {
    const img = images.get(sheet.name);
    if (!img) return;
    const fw = img.width / FRAME_COLS;
    const fh = img.height / FRAME_ROWS;
    const walk = frameOpaque(img, 0, 0, fw, fh);
    const typing = frameOpaque(img, 3, 0, fw, fh);
    assert.ok(walk > 60, `frame 0 is nearly empty (${walk}px)`);
    assert.ok(typing > 60, `frame 3 is nearly empty (${typing}px)`);
  });
}

check('every sheet is the same 308x180 seven-by-three layout', () => {
  for (const sheet of SHEETS) {
    const img = readPng(sheet.file);
    assert.equal(img.width, 308, `${sheet.name} is ${img.width}px wide`);
    assert.equal(img.height, 180, `${sheet.name} is ${img.height}px tall`);
  }
});

/* Cells are 44x60 = 40x56 art + a 2px pad, so the walk sway can never clip the
   silhouette and the outline never touches a cell edge. */
check('no frame has ink on its cell border', () => {
  for (const sheet of SHEETS) {
    const img = readPng(sheet.file);
    const fw = img.width / FRAME_COLS;
    const fh = img.height / FRAME_ROWS;
    for (let row = 0; row < FRAME_ROWS; row += 1) {
      for (let col = 0; col < FRAME_COLS; col += 1) {
        for (let y = 0; y < fh; y += 1) {
          for (let x = 0; x < fw; x += 1) {
            if (x !== 0 && y !== 0 && x !== fw - 1 && y !== fh - 1) continue;
            const a = img.data[((row * fh + y) * img.width + (col * fw + x)) * 4 + 3];
            assert.equal(a, 0, `${sheet.name} frame ${row}x${col} touches its border`);
          }
        }
      }
    }
  }
});

check('the walk columns actually differ', () => {
  for (const sheet of SHEETS) {
    const img = readPng(sheet.file);
    const fw = img.width / FRAME_COLS;
    const fh = img.height / FRAME_ROWS;
    const sig = (col) => {
      let h = 0;
      for (let y = 0; y < fh; y += 1) {
        for (let x = 0; x < fw; x += 1) {
          const i = ((y) * img.width + (col * fw + x)) * 4 + 3;
          h = (h * 31 + (img.data[i] > 8 ? img.data[i - 3] + 1 : 0)) % 1000003;
        }
      }
      return h;
    };
    const a = sig(0);
    const b = sig(1);
    const c = sig(2);
    assert.ok(a !== b || b !== c, `${sheet.name} walk frames are identical`);
  }
});

/* The card used to sit on "Loading sprites…" forever when the renderer script
   failed to load or a sprite stalled: the constructor/await threw before the
   hint was hidden and nothing fell back to the strip. Keep those guards. */
const APP = path.join(__dirname, '..', 'public', 'app.js');
const INDEX = path.join(__dirname, '..', 'public', 'index.html');
const RENDERER = path.join(__dirname, '..', 'public', 'office', 'office-renderer.js');

check('app.js guards against a missing office renderer', () => {
  const src = fs.readFileSync(APP, 'utf8');
  assert.match(src, /window\.NexusOffice\s*&&\s*window\.NexusOffice\.OfficeScene/, 'no renderer existence check');
  assert.match(src, /function officeFallback\(/, 'no fallback path');
});

check('app.js bounds the sprite load with a timeout', () => {
  const src = fs.readFileSync(APP, 'utf8');
  assert.match(src, /OFFICE_LOAD_TIMEOUT_MS\s*=\s*\d+/, 'no sprite load timeout');
  assert.match(src, /withTimeout\(\s*scene\.load\(\)/, 'load() is not wrapped in the timeout');
});

check('fallback does not persist strip mode', () => {
  const src = fs.readFileSync(APP, 'utf8');
  assert.match(src, /setOfficeMode\('strip',\s*\{\s*persist:\s*false\s*\}\)/, 'fallback pins strip mode for later visits');
});

check('index.html canvas matches the renderer room height', () => {
  const html = fs.readFileSync(INDEX, 'utf8');
  const canvas = html.match(/<canvas id="office-canvas"[^>]*width="(\d+)"[^>]*height="(\d+)"/);
  assert.ok(canvas, 'office canvas not found');
  assert.equal(canvas[2], '470', `canvas height ${canvas[2]} does not match the 470px room layout`);
});

/* Fractional scaling of pixel art with smoothing off makes the browser merge
   source rows; that was the "half rendered" sprite. Keep the scale integral, and
   keep the backing store tied to the CSS box (a hidden view boots at 0px wide). */
check('renderer draws sprites at an integer scale', () => {
  const src = fs.readFileSync(RENDERER, 'utf8');
  assert.match(src, /Math\.round\(TARGET_H \/ bodyH\)/, 'sprite scale is not rounded to an integer');
});

check('canvas backing store follows its CSS box', () => {
  const src = fs.readFileSync(APP, 'utf8');
  assert.match(src, /new ResizeObserver\(\(\) => scene\.resize\(\)\)/, 'no ResizeObserver on the office canvas');
});

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
