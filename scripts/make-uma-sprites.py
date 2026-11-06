#!/usr/bin/env python3
"""
NEXUS crew — five chibi sprite sheets with a walk cycle.

Layout matches the live office renderer:

    7 columns x 3 rows, cell 44x60 (40x56 art + 2px pad)
    cols 0-2  walk          cols 3-4  typing          cols 5-6  idle
    row 0     down          row 1     up              row 2     side

Drawn at native 40x56 so the sprite is 56px tall on screen at 1x — one source
pixel per screen pixel, no resampling. Characters follow the operator's roster:
Oguri Cap, Air Groove, Maruzensky, Daiwa Scarlet, Agnes Tachyon.

    python scripts/make-uma-sprites.py            # write the five sheets
    python scripts/make-uma-sprites.py --sheet    # + contact sheet for review
"""

import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'public', 'office', 'characters')

ART_W, ART_H = 40, 56
PAD = 2
CELL_W, CELL_H = ART_W + PAD * 2, ART_H + PAD * 2
COLS, ROWS = 7, 3

OUTLINE = (36, 28, 36, 255)
SKIN = (250, 218, 198, 255)
SKIN_SHADE = (226, 176, 156, 255)
BLUSH = (243, 160, 156, 255)
WHITE = (250, 248, 244, 255)
MOUTH = (140, 78, 72, 255)


# --------------------------------------------------------------------------- #
# canvas helpers
# --------------------------------------------------------------------------- #

def canvas():
    return [[None] * ART_W for _ in range(ART_H)]


def put(g, x, y, c):
    if c is None:
        return
    x, y = int(x), int(y)
    if 0 <= x < ART_W and 0 <= y < ART_H:
        g[y][x] = c


def rect(g, x0, y0, x1, y1, c):
    for y in range(int(y0), int(y1) + 1):
        for x in range(int(x0), int(x1) + 1):
            put(g, x, y, c)


def hline(g, x0, x1, y, c):
    rect(g, x0, y, x1, y, c)


def ellipse(g, cx, cy, rx, ry, c):
    for y in range(int(cy - ry), int(cy + ry) + 1):
        for x in range(int(cx - rx), int(cx + rx) + 1):
            dx = (x - cx) / (rx + 0.25)
            dy = (y - cy) / (ry + 0.25)
            if dx * dx + dy * dy <= 1.0:
                put(g, x, y, c)


def outline(g):
    out = [row[:] for row in g]
    for y in range(ART_H):
        for x in range(ART_W):
            if g[y][x] is not None:
                continue
            for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                nx, ny = x + dx, y + dy
                if 0 <= nx < ART_W and 0 <= ny < ART_H and g[ny][nx] is not None:
                    out[y][x] = OUTLINE
                    break
    return out


# --------------------------------------------------------------------------- #
# roster
# --------------------------------------------------------------------------- #

CHARACTERS = [
    dict(
        id='oguri', name='Oguri Cap', tool='subfinder',
        hair=((222, 226, 234, 255), (185, 190, 205, 255), (150, 156, 173, 255)),
        style='long', bangs='soft', ahoge=False, ears='up',
        ear_inner=(212, 146, 146, 255),
        eyes=(58, 63, 80, 255),
        top=(196, 62, 60, 255), top_shade=(158, 45, 44, 255),
        collar=WHITE, tie=None, brim=WHITE,
        skirt=(48, 61, 104, 255), skirt_shade=(34, 44, 76, 255),
        boots=WHITE, boot_shade=(206, 202, 214, 255),
        ornament='tiara', ornament_col=(244, 197, 82, 255),
        ribbon=(74, 128, 168, 255), ribbon_side=-1,
        chest='star', chest_col=(244, 197, 82, 255),
    ),
    dict(
        id='groove', name='Air Groove', tool='dnsx',
        hair=((110, 92, 76, 255), (82, 66, 54, 255), (60, 48, 39, 255)),
        style='bob', bangs='straight', ahoge=False, ears='up',
        ear_inner=(142, 108, 96, 255),
        eyes=(78, 94, 118, 255),
        top=(76, 64, 124, 255), top_shade=(57, 48, 98, 255),
        collar=WHITE, tie=(220, 184, 92, 255), brim=(220, 184, 92, 255),
        skirt=(64, 54, 106, 255), skirt_shade=(48, 40, 82, 255),
        boots=(238, 235, 244, 255), boot_shade=(202, 197, 216, 255),
        ornament='flower', ornament_col=(220, 184, 92, 255),
        ribbon=None, ribbon_side=1,
        chest=None, chest_col=None,
    ),
    dict(
        id='maru', name='Maruzensky', tool='httpx',
        hair=((170, 108, 90, 255), (128, 78, 64, 255), (94, 55, 45, 255)),
        style='long', bangs='swept', ahoge=False, ears='up',
        ear_inner=(164, 98, 92, 255),
        eyes=(48, 152, 114, 255),
        top=(212, 86, 90, 255), top_shade=(168, 64, 70, 255),
        collar=WHITE, tie=None, brim=(244, 223, 194, 255),
        skirt=(202, 76, 84, 255), skirt_shade=(152, 51, 58, 255),
        boots=(184, 110, 60, 255), boot_shade=(124, 70, 38, 255),
        ornament='linen', ornament_col=(60, 54, 58, 255),
        ribbon=(74, 128, 168, 255), ribbon_side=-1,
        chest=None, chest_col=None,
    ),
    dict(
        id='scarlet', name='Daiwa Scarlet', tool='katana',
        hair=((60, 97, 172, 255), (43, 70, 124, 255), (31, 51, 92, 255)),
        style='twin', bangs='parted', ahoge=False, ears='up',
        ear_inner=(204, 152, 164, 255),
        eyes=(214, 66, 62, 255),
        top=WHITE, top_shade=(212, 220, 238, 255),
        collar=WHITE, tie=(212, 58, 58, 255), brim=(60, 97, 172, 255),
        skirt=(60, 97, 172, 255), skirt_shade=(43, 70, 124, 255),
        boots=(238, 235, 244, 255), boot_shade=(198, 203, 222, 255),
        ornament=None, ornament_col=None,
        ribbon=(212, 58, 58, 255), ribbon_side=1,
        chest=None, chest_col=None,
        streak=WHITE,
    ),
    dict(
        id='tachyon', name='Agnes Tachyon', tool='nuclei',
        hair=((142, 94, 64, 255), (98, 61, 43, 255), (70, 43, 30, 255)),
        style='bob', bangs='messy', ahoge=True, ears='up',
        ear_inner=(110, 63, 56, 255),
        eyes=(172, 70, 88, 255),
        top=(246, 244, 240, 255), top_shade=(212, 210, 218, 255),
        collar=(52, 71, 114, 255), tie=(52, 71, 114, 255), brim=(132, 208, 222, 255),
        skirt=(58, 58, 70, 255), skirt_shade=(40, 39, 46, 255),
        boots=(40, 39, 46, 255), boot_shade=(28, 27, 33, 255),
        ornament='pin', ornament_col=(220, 185, 92, 255),
        ribbon=None, ribbon_side=1,
        chest='pin', chest_col=(220, 185, 92, 255),
        coat=True,
    ),
]


# --------------------------------------------------------------------------- #
# head
# --------------------------------------------------------------------------- #

CX = 20
HEAD_CY = 18
HEAD_RX = 9
HEAD_RY = 11
FACE_CY = 23
FACE_RX = 5
FACE_RY = 6

EAR_TOP = 2
NECK_Y = 29
TORSO_Y0, TORSO_Y1 = 32, 42
ARM_Y0, ARM_Y1 = 33, 41
SKIRT_Y0 = 43
LEG_Y0 = 49


def draw_ears(g, spec, view, bob):
    base, shade, dark = spec['hair']
    for side in (-1, 1):
        bx = CX + side * 7
        for i in range(4):
            y = EAR_TOP + bob + i
            x = bx + (side if i < 2 else 0)
            for k in range(3):
                put(g, x + k * side, y, base)
        col = spec['ear_inner'] if view != 'up' else dark
        put(g, bx, EAR_TOP + bob + 1, col)
        put(g, bx, EAR_TOP + bob + 2, col)


def draw_back_hair(g, spec, bob):
    base, shade, dark = spec['hair']
    cy = HEAD_CY + bob
    ellipse(g, CX, cy + 2, HEAD_RX + 1, HEAD_RY + 1, base)

    style = spec['style']
    if style in ('long', 'twin'):
        bottom = (44 if style == 'long' else 38) + bob
        for side in (-1, 1):
            x = CX + side * (HEAD_RX + 1)
            for y in range(cy + 4, bottom):
                put(g, x, y, base)
                put(g, x + side, y, shade if y % 8 == 0 else base)
    elif style == 'bob':
        for side in (-1, 1):
            x = CX + side * (HEAD_RX + 1)
            for y in range(cy + 4, cy + 13):
                put(g, x, y, base)

    if style == 'twin':
        for side in (-1, 1):
            tx = CX + side * (HEAD_RX + 3)
            for y in range(cy + 5, cy + 15):
                put(g, tx, y, base)
                if y < cy + 12:
                    put(g, tx + side, y, shade)
                if y >= cy + 11:
                    put(g, tx - side, y, base)
            put(g, tx, cy + 15, dark)


def draw_head(g, spec, view, bob):
    base, shade, dark = spec['hair']
    cy = HEAD_CY + bob

    ellipse(g, CX, cy, HEAD_RX, HEAD_RY, base)

    if view != 'up':
        ellipse(g, CX, FACE_CY + bob, FACE_RX, FACE_RY, SKIN)
        hline(g, CX - 3, CX + 3, FACE_CY + bob + FACE_RY - 1, SKIN_SHADE)
    else:
        for y in range(cy - HEAD_RY + 4, cy + HEAD_RY - 1):
            for x in range(CX - HEAD_RX + 2, CX + HEAD_RX - 1):
                if g[y][x] == base and (x + y) % 7 == 0:
                    put(g, x, y, shade)
        hline(g, CX - 4, CX + 4, cy + HEAD_RY - 1, dark)

    for y in range(cy - HEAD_RY, cy + HEAD_RY + 1):
        for x in range(CX + HEAD_RX - 2, CX + HEAD_RX + 1):
            if g[y][x] == base:
                put(g, x, y, shade)

    if view == 'up':
        return

    # fringe: rows 9..18, ends two rows above the eyes
    bangs = spec['bangs']
    for x in range(CX - FACE_RX - 1, CX + FACE_RX + 2):
        t = (x - (CX - FACE_RX)) / float(FACE_RX * 2)
        if bangs == 'straight':
            d = 8
        elif bangs == 'soft':
            d = 7 + (1 if (x - CX) % 4 in (0, 1) else 0)
        elif bangs == 'swept':
            d = 5 + int(round(t * 5))
        elif bangs == 'parted':
            d = 3 if abs(t - 0.5) < 0.18 else 8
        else:
            d = 6 + (1 if (x * 3 + 1) % 5 in (0, 3) else 0)
        for y in range(9, 9 + d):
            put(g, x, y, base)
        put(g, x, 9 + d, shade)
        put(g, x, 9 + d - 3, base)

    # side locks, hugging the face down to the jaw
    for side in (-1, 1):
        x = CX + side * (FACE_RX + 1)
        for y in range(14, FACE_CY + bob + FACE_RY - 1):
            put(g, x, y, base)
        put(g, x, FACE_CY + bob + FACE_RY - 2, shade)

    if spec.get('streak'):
        for i in range(5):
            put(g, CX + 2 + (i % 2), 13 + i, spec['streak'])

    eye = spec['eyes']
    ey = 20 + bob
    if view == 'side':
        ex = CX + 1
        rect(g, ex, ey, ex + 2, ey + 4, WHITE)
        rect(g, ex + 1, ey, ex + 2, ey + 4, eye)
        put(g, ex + 2, ey + 1, WHITE)
        hline(g, ex, ex + 2, ey - 1, dark)
        put(g, CX + FACE_RX - 1, ey + 2, SKIN_SHADE)
        hline(g, CX + 2, CX + 3, ey + 5, MOUTH)
    else:
        for side in (-1, 1):
            x0 = CX + side * 4 - (1 if side < 0 else 0)
            rect(g, x0 - 1, ey, x0 + 2, ey + 4, WHITE)
            rect(g, x0 - 1, ey + 1, x0 + 2, ey + 4, eye)
            put(g, x0 + 2, ey + 1, WHITE)
            hline(g, x0 - 1, x0 + 2, ey - 1, dark)
        put(g, CX - 7, ey + 3, BLUSH)
        put(g, CX + 7, ey + 3, BLUSH)
        hline(g, CX - 1, CX + 1, ey + 6, MOUTH)

    if spec['ahoge']:
        put(g, CX, cy - HEAD_RY - 1, base)
        put(g, CX + 1, cy - HEAD_RY - 2, base)


# --------------------------------------------------------------------------- #
# body
# --------------------------------------------------------------------------- #

def draw_body(g, spec, view, bob, arm_phase, leg_phase):
    top_c, top_s = spec['top'], spec['top_shade']
    skirt_c, skirt_s = spec['skirt'], spec['skirt_shade']
    half = 5

    rect(g, CX - 2, NECK_Y + bob - 1, CX + 2, NECK_Y + bob + 1, SKIN)
    hline(g, CX - 2, CX + 2, NECK_Y + bob + 1, SKIN_SHADE)
    rect(g, CX - half, TORSO_Y0 + bob, CX + half, TORSO_Y1 + bob, top_c)

    for y in range(TORSO_Y0 + bob + 1, TORSO_Y1 + bob + 1):
        put(g, CX - half, y, top_s)
        put(g, CX + half, y, top_s)

    hline(g, CX - 3, CX + 3, TORSO_Y0 + bob, spec['collar'])
    put(g, CX - 3, TORSO_Y0 + bob + 1, spec['collar'])
    put(g, CX + 3, TORSO_Y0 + bob + 1, spec['collar'])

    if spec['tie']:
        rect(g, CX - 1, TORSO_Y0 + bob + 2, CX, TORSO_Y0 + bob + 6, spec['tie'])
        put(g, CX, TORSO_Y0 + bob + 7, spec['tie'])
    if spec.get('chest') == 'star':
        yy = TORSO_Y0 + bob + 4
        hline(g, CX - 2, CX + 2, yy, spec['chest_col'])
        put(g, CX, yy - 1, spec['chest_col'])
        put(g, CX, yy + 1, spec['chest_col'])
        put(g, CX - 1, yy, top_c)
    if spec.get('chest') == 'pin':
        rect(g, CX, TORSO_Y0 + bob + 3, CX + 1, TORSO_Y0 + bob + 5, spec['chest_col'])

    if spec.get('coat'):
        for side in (-1, 1):
            x0 = CX + side * (half + 1)
            x1 = CX + side * (half - 2)
            rect(g, min(x0, x1), TORSO_Y1 + bob - 3, max(x0, x1), SKIRT_Y0 + bob + 5, top_c)
            hline(g, min(x0, x1), max(x0, x1), SKIRT_Y0 + bob + 5, top_s)

    # arms: a dark seam separates them from the torso, otherwise a 2px sleeve
    # in the same cloth colour reads as part of the body at this scale
    for side in (-1, 1):
        if view == 'side' and side > 0:
            continue
        dx = arm_phase if side < 0 else -arm_phase
        seam = CX + side * (half + 1)
        a0 = CX + side * (half + 2)
        a1 = CX + side * (half + 3)
        rect(g, min(seam, seam), ARM_Y0 + bob, seam, ARM_Y1 + bob - 1, OUTLINE)
        rect(g, min(a0, a1) + dx, ARM_Y0 + bob, max(a0, a1) + dx, ARM_Y1 + bob - 1, top_s)
        rect(g, min(a0, a1) + dx, ARM_Y1 + bob, max(a0, a1) + dx, ARM_Y1 + bob + 1, SKIN)

    # skirt
    for i in range(6):
        grow = 0 if i < 2 else (1 if i < 4 else 2)
        w = half + grow
        rect(g, CX - w, SKIRT_Y0 + bob + i, CX + w, SKIRT_Y0 + bob + i, skirt_c)
    hline(g, CX - half - 2, CX + half + 2, SKIRT_Y0 + bob + 5, skirt_s)
    if spec['id'] == 'maru':
        for x in range(CX - half - 1, CX + half + 2, 4):
            put(g, x, SKIRT_Y0 + bob + 2, spec['brim'])
    if spec['id'] == 'scarlet':
        hline(g, CX - half, CX + half, SKIRT_Y0 + bob + 2, WHITE)

    # legs: swing forward/back rather than stretching, so the stride reads as a
    # step and both boots stay on the same ground line
    for side in (-1, 1):
        lx = CX + side * 4
        dx = -leg_phase if side < 0 else leg_phase
        y0 = LEG_Y0  # feet stay planted; the body bobs above them
        rect(g, lx - 1 + dx, y0, lx + 1 + dx, y0 + 3, SKIN)
        rect(g, lx - 1 + dx, y0 + 4, lx + 1 + dx, y0 + 4, spec['boots'])
        hline(g, lx - 1 + dx, lx + 1 + dx, y0 + 5, spec['boot_shade'])
        put(g, lx - 1 + dx, y0 + 4, spec['boot_shade'])


def draw_ornament(g, spec, bob):
    kind = spec.get('ornament')
    col = spec.get('ornament_col')
    cy = HEAD_CY + bob
    if kind == 'tiara':
        hline(g, CX - 5, CX + 5, cy - 7, col)
        for x in (CX - 5, CX, CX + 5):
            put(g, x, cy - 8, col)
    elif kind == 'flower':
        fx, fy = CX + 7, cy - 6
        rect(g, fx - 1, fy, fx + 1, fy, col)
        put(g, fx, fy - 1, col)
        put(g, fx, fy + 1, col)
    elif kind == 'linen':
        rect(g, CX + 5, cy - 6, CX + 7, cy - 5, col)
    elif kind == 'pin':
        put(g, CX - 7, cy - 5, col)
        put(g, CX - 6, cy - 4, col)
    if spec.get('ribbon'):
        side = spec['ribbon_side']
        rx = CX + side * 7
        rect(g, rx - 1, cy - 10, rx + 1, cy - 9, spec['ribbon'])
        put(g, rx, cy - 11, spec['ribbon'])


# --------------------------------------------------------------------------- #
# frames
# --------------------------------------------------------------------------- #

def build_frame(spec, view, col):
    g = canvas()
    if col < 3:
        leg_phase = (-1, 0, 1)[col]
        arm_phase = (1, 0, -1)[col]
        bob = -1 if col == 1 else 0
    elif col < 5:
        leg_phase, arm_phase, bob = 0, -1, 0
    else:
        leg_phase, arm_phase, bob = 0, 0, (-1 if col == 6 else 0)

    draw_back_hair(g, spec, bob)
    draw_body(g, spec, view, bob, arm_phase, leg_phase)
    draw_head(g, spec, view, bob)
    draw_ears(g, spec, view, bob)
    draw_ornament(g, spec, bob)
    return outline(g)


def build_sheet(spec):
    sheet = [[(0, 0, 0, 0)] * (CELL_W * COLS) for _ in range(CELL_H * ROWS)]
    for r, view in enumerate(('down', 'up', 'side')):
        for c in range(COLS):
            frame = build_frame(spec, view, c)
            ox, oy = c * CELL_W + PAD, r * CELL_H + PAD
            for y in range(ART_H):
                for x in range(ART_W):
                    px = frame[y][x]
                    if px is not None:
                        sheet[oy + y][ox + x] = px
    return sheet


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #

def write_png(px, w, h, path):
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            r, g, b, a = px[y][x]
            raw.extend((r, g, b, a))

    def chunk(tag, data):
        c = struct.pack('>I', len(data)) + tag + data
        return c + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)

    png = b'\x89PNG\r\n\x1a\n'
    png += chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0))
    png += chunk(b'IDAT', zlib.compress(bytes(raw), 9))
    png += chunk(b'IEND', b'')
    with open(path, 'wb') as fh:
        fh.write(png)


def write_contact(specs):
    scale, gap = 2, 6
    w = COLS * (CELL_W * scale + gap)
    h = len(specs) * (CELL_H * scale + gap)
    img = [[(26, 28, 34, 255)] * w for _ in range(h)]
    for i, spec in enumerate(specs):
        sheet = build_sheet(spec)
        y0 = i * (CELL_H * scale + gap)
        for y in range(CELL_H * scale):
            for x in range(COLS * CELL_W * scale):
                px = sheet[y // scale][x // scale]
                if px[3] == 0:
                    continue
                img[y0 + y][x] = px
    path = os.path.join(HERE, '..', 'logs', 'uma-contact.png')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    write_png(img, w, h, path)
    return path


def main():
    import json
    import sys
    os.makedirs(OUT, exist_ok=True)
    manifest = []
    for index, spec in enumerate(CHARACTERS):
        write_png(build_sheet(spec), CELL_W * COLS, CELL_H * ROWS,
                  os.path.join(OUT, f'char_{index}.png'))
        manifest.append(dict(index=index, file=f'char_{index}.png', id=spec['id'],
                             name=spec['name'], tool=spec['tool']))
        print(f'  char_{index}.png  {spec["id"]:8s} {spec["tool"]:10s} {CELL_W * COLS}x{CELL_H * ROWS}')

    with open(os.path.join(OUT, 'crew.json'), 'w', encoding='utf-8') as fh:
        json.dump(manifest, fh, indent=2)
        fh.write('\n')

    if '--sheet' in sys.argv:
        print('  contact sheet:', os.path.normpath(write_contact(CHARACTERS)))


if __name__ == '__main__':
    main()