#!/usr/bin/env python3
"""
NEXUS crew — five chibi sprite sheets with an authored walk cycle.
=============================================================================

Art direction comes from the operator's five reference grids (`*_grid.png`):
one chibi pose per character on an 8px pixel grid. The references are single
poses, so the walk cycle, the back view and the side view are drawn here from
scratch — only the designs and palettes come from the images, and the palettes
were sampled out of them rather than invented.

Layout matches the live office renderer (public/office/office-renderer.js):

    7 columns x 3 rows, cell 44x60 (40x56 art + 2px pad) -> sheet 308x180
    cols 0-2  walk          cols 3-4  typing          cols 5-6  idle
    row 0     down          row 1     up              row 2     side

Drawn at native 40x56 so one source pixel is one screen pixel. The renderer
measures the opaque box of frame 0 and scales the body to 64px, so the art must
never touch the cell border — tests/office-assets-test.js asserts that.

The walk cycle
--------------
The first version of this cycle was wrong in a way worth recording: the bob
was applied to *every* part, so the passing frame translated the whole figure
upward and both feet left the ground. The upper body never moved relative to
the feet, so the animation read as a 1px jitter rather than a step.

The rule that fixes it: **feet are anchored to the ground line, the body bobs
against them.**

    col 0  right foot lifted 2px, left planted, arms counter-swinged
    col 1  both feet down, body raised 1px (legs stretch), passing pose
    col 2  mirror of col 0

`bob` is applied to the head, torso, skirt and arms only. The legs are drawn
from a fixed GROUND row, so raising the body lengthens them instead of lifting
them. A lifted foot keeps its shoe shape, one row darker, so the sole reads.

Secondary motion (hair, twin-tails, skirt sway, the character's own ornaments)
lags the body by one frame via `sway`, which is why the sprite looks carried
rather than snapped.

Usage
-----
    python scripts/make-uma-sprites.py            # write the five sheets
    python scripts/make-uma-sprites.py --sheet    # + contact sheet for review
"""

import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, '..')
OUT = os.path.join(ROOT, 'public', 'office', 'characters')

ART_W, ART_H = 40, 56
PAD = 2
CELL_W, CELL_H = ART_W + PAD * 2, ART_H + PAD * 2
COLS, ROWS = 7, 3


# --------------------------------------------------------------------------- #
# palette: shared
# --------------------------------------------------------------------------- #

OUTLINE = (26, 20, 28, 255)
WHITE = (252, 250, 248, 255)
MOUTH = (150, 72, 78, 255)
BLUSH = (246, 156, 158, 255)

SKIN_LIGHT = (255, 238, 227, 255)   # oguri / maru reference skin
SKIN_WARM = (255, 224, 210, 255)    # groove / scarlet
SKIN_TAN = (255, 220, 206, 255)     # tachyon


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
    """1px contour around every opaque pixel — the references are solidly
    outlined, and it stops the sprite dissolving into a dark office."""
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


def tint(c, factor):
    """Darken (factor < 1) or lighten (factor > 1) a colour, keeping alpha.

    Named `tint`, not `shade`: the draw functions unpack a hair triple as
    `base, hair_shade, dark`, and a function called `shade` gets shadowed by
    that local and raises 'tuple is not callable' on the first eye pixel.
    """
    r, g, b, a = c
    f = max(0.0, min(2.0, factor))
    return (min(255, int(r * f)), min(255, int(g * f)), min(255, int(b * f)), a)


# --------------------------------------------------------------------------- #
# roster — designs and palettes taken from the reference grids
# --------------------------------------------------------------------------- #

CHARACTERS = [
    dict(
        id='oguri', name='Oguri Cap', tool='subfinder',
        # reference: white/silver hair under a pale grey animal hood, yellow
        # zigzag crown, blue ear clip, crimson chest with a gold star
        skin=SKIN_LIGHT,
        hair=((238, 242, 245, 255), (198, 206, 214, 255), (150, 160, 170, 255)),
        style='long', bangs='soft', ahoge=False,
        ear_inner=(214, 150, 152, 255), hood=True, hood_col=(226, 232, 238, 255),
        eyes=(72, 80, 96, 255),
        top=(196, 62, 60, 255), top_shade=(150, 42, 44, 255),
        collar=(90, 96, 104, 255), sleeve=(88, 94, 102, 255),
        skirt=(240, 236, 240, 255), skirt_shade=(198, 194, 204, 255),
        skirt_band=(232, 130, 140, 255),
        boots=(58, 60, 68, 255), boot_shade=(38, 40, 46, 255),
        shoe=(232, 230, 236, 255),
        ornament='crown', ornament_col=(255, 222, 90, 255),
        ribbon=(86, 132, 196, 255), ribbon_side=-1,
        chest='star', chest_col=(255, 214, 82, 255),
    ),
    dict(
        id='groove', name='Air Groove', tool='dnsx',
        # reference: auburn voluminous long hair, deep blue eyes, bright blue
        # dress with white ruffles, oversized blue bow with a white knot
        skin=SKIN_WARM,
        hair=((194, 106, 100, 255), (148, 68, 74, 255), (108, 40, 48, 255)),
        style='long', bangs='swept', ahoge=False,
        ear_inner=(214, 132, 126, 255),
        eyes=(70, 112, 206, 255),
        top=(74, 118, 208, 255), top_shade=(52, 86, 162, 255),
        collar=WHITE, sleeve=(74, 118, 208, 255),
        skirt=(66, 106, 194, 255), skirt_shade=(46, 76, 148, 255),
        skirt_band=WHITE,
        boots=(240, 238, 244, 255), boot_shade=(198, 196, 208, 255),
        shoe=(250, 248, 252, 255),
        ornament='bow', ornament_col=(86, 132, 208, 255),
        ribbon=(120, 168, 240, 255), ribbon_side=-1, ribbon_big=True,
        chest='ruffle', chest_col=WHITE,
    ),
    dict(
        id='maru', name='Maruzensky', tool='httpx',
        # reference: chocolate wavy long hair, teal eyes, crimson bodice with a
        # white collar, gold-striped hem, blue bow left / dark bow right
        skin=SKIN_LIGHT,
        hair=((189, 111, 96, 255), (140, 74, 68, 255), (100, 46, 46, 255)),
        style='long', bangs='wavy', ahoge=False,
        ear_inner=(178, 106, 100, 255),
        eyes=(56, 172, 142, 255),
        # deeper crimson + a bright gold hem: the reference's hem is the
        # strongest shape on the character, and without it the row read as a
        # muddy red-on-red against the dark office.
        top=(206, 70, 74, 255), top_shade=(150, 44, 52, 255),
        collar=WHITE, sleeve=(206, 70, 74, 255),
        skirt=(176, 56, 62, 255), skirt_shade=(128, 36, 44, 255),
        skirt_band=(246, 206, 96, 255), skirt_stripe=(96, 56, 40, 255),
        boots=(196, 118, 64, 255), boot_shade=(132, 74, 42, 255),
        shoe=(238, 226, 200, 255),
        ornament='bow', ornament_col=(88, 96, 140, 255),
        ribbon=(96, 108, 156, 255), ribbon_side=-1,
        second_bow=(74, 60, 62, 255), second_side=1,
        chest=None, chest_col=None,
    ),
    dict(
        id='scarlet', name='Daiwa Scarlet', tool='katana',
        # reference: auburn twintails, blue tie left and magenta right, maroon
        # eyes, white/blue uniform, silver tiara, star hairpins
        skin=SKIN_WARM,
        hair=((199, 113, 112, 255), (150, 62, 74, 255), (104, 32, 44, 255)),
        style='twin', bangs='parted', ahoge=False,
        ear_inner=(216, 158, 168, 255),
        eyes=(188, 54, 66, 255),
        top=WHITE, top_shade=(216, 222, 238, 255),
        collar=(62, 66, 78, 255), sleeve=WHITE,
        skirt=(66, 104, 190, 255), skirt_shade=(46, 76, 146, 255),
        skirt_band=WHITE,
        boots=(120, 132, 170, 255), boot_shade=(86, 96, 130, 255),
        shoe=(250, 248, 254, 255),
        ornament='tiara', ornament_col=(206, 226, 246, 255),
        ribbon=(229, 47, 98, 255), ribbon_side=-1,
        twin_ties=((82, 132, 214, 255), (229, 47, 98, 255)),
        star_pins=(150, 206, 246, 255),
        chest='cravat', chest_col=(78, 126, 208, 255),
    ),
    dict(
        id='tachyon', name='Agnes Tachyon', tool='nuclei',
        # reference: dark brown choppy bob with a tuft, burgundy half-lidded
        # eyes, white jacket + navy sailor collar + blue bow + gold buckle,
        # yellow zigzag clip with a blue gem, small tail
        skin=SKIN_TAN,
        hair=((147, 91, 77, 255), (104, 58, 50, 255), (72, 36, 34, 255)),
        style='bob', bangs='messy', ahoge=True,
        ear_inner=(226, 168, 172, 255),
        eyes=(176, 60, 76, 255), sleepy=True,
        top=(248, 246, 242, 255), top_shade=(214, 212, 220, 255),
        collar=(46, 64, 108, 255), sleeve=(248, 246, 242, 255),
        skirt=(62, 62, 74, 255), skirt_shade=(42, 42, 52, 255),
        skirt_band=(228, 196, 96, 255),
        boots=(44, 42, 50, 255), boot_shade=(30, 28, 36, 255),
        shoe=(70, 68, 78, 255),
        ornament='clip', ornament_col=(255, 214, 92, 255), gem=(92, 148, 222, 255),
        ribbon=None, ribbon_side=1,
        chest='buckle', chest_col=(255, 214, 92, 255),
        tail=True,
    ),
]


# --------------------------------------------------------------------------- #
# geometry
# --------------------------------------------------------------------------- #

CX = 20
HEAD_CY = 17
HEAD_RX = 9
HEAD_RY = 10
FACE_CY = 21
FACE_RX = 6
FACE_RY = 6

EAR_TOP = 2
NECK_Y = 29
TORSO_Y0, TORSO_Y1 = 31, 41
SKIRT_Y0 = 42
LEG_TOP = 46
GROUND = 52          # the row a planted shoe sits on
LIFT = 3             # how far a lifted shoe rises

# The art is outlined 1px on every side, so anything drawn on GROUND gains an
# outline row under it. A lifted shoe must clear GROUND+LIFT+outline or the
# outline bridges the gap and the foot looks planted. Measured, not guessed:
# tests assert the two contact frames differ in their lowest ink row.


# --------------------------------------------------------------------------- #
# head
# --------------------------------------------------------------------------- #

def draw_ears(g, spec, view, bob, sway=0):
    base, hair_shade, dark = spec['hair']
    for side in (-1, 1):
        bx = CX + side * 7 + sway
        for i in range(4):
            y = EAR_TOP + bob + i
            x = bx + (side if i < 2 else 0)
            for k in range(3):
                put(g, x + k * side, y, base)
        col = spec['ear_inner'] if view != 'up' else dark
        put(g, bx, EAR_TOP + bob + 1, col)
        put(g, bx, EAR_TOP + bob + 2, col)


def draw_hood(g, spec, bob):
    """Oguri's pale animal hood sits over the ears, not instead of them."""
    hood = spec['hood_col']
    ellipse(g, CX, HEAD_CY + bob - 1, HEAD_RX + 1, HEAD_RY, hood)
    for side in (-1, 1):
        bx = CX + side * 7
        for i in range(4):
            for k in range(3):
                put(g, bx + (side if i < 2 else 0) + k * side, EAR_TOP + bob + i, hood)


def draw_back_hair(g, spec, bob, sway=0):
    base, hair_shade, dark = spec['hair']
    cy = HEAD_CY + bob
    ellipse(g, CX, cy + 1, HEAD_RX + 1, HEAD_RY + 1, base)

    style = spec['style']
    if style in ('long', 'twin'):
        bottom = (44 if style == 'long' else 38) + bob
        for side in (-1, 1):
            x = CX + side * (HEAD_RX + 2) + sway * side
            for y in range(cy + 3, bottom):
                put(g, x, y, base)
                # a strand line every 5 rows, so hair reads as hair and not a slab
                put(g, x - side, y, hair_shade if y % 5 == 0 else base)
    elif style == 'bob':
        for side in (-1, 1):
            x = CX + side * (HEAD_RX + 1) + sway * side
            for y in range(cy + 3, cy + 12):
                put(g, x, y, base)

    if style == 'twin':
        for side in (-1, 1):
            tx = CX + side * (HEAD_RX + 4)
            for y in range(cy + 4, cy + 15):
                put(g, tx + sway * side, y, base)
                if y < cy + 11:
                    put(g, tx + sway * side + side, y, hair_shade)
                if y >= cy + 10:
                    put(g, tx + sway * side - side, y, base)
            put(g, tx + sway * side, cy + 15, dark)
            ties = spec.get('twin_ties')
            if ties:
                col = ties[0] if side < 0 else ties[1]
                rect(g, tx + sway * side - 1, cy + 3, tx + sway * side + 1, cy + 4, col)


def draw_head(g, spec, view, bob):
    base, hair_shade, dark = spec['hair']
    cy = HEAD_CY + bob

    if view == 'side':
        draw_head_side(g, spec, cy, base, hair_shade, dark)
        return

    ellipse(g, CX, cy, HEAD_RX, HEAD_RY, base)

    if view != 'up':
        ellipse(g, CX, FACE_CY + bob, FACE_RX, FACE_RY, spec['skin'])

    # bangs — the references all have a heavy fringe over the forehead
    bangs = spec['bangs']
    if view != 'up':
        hline(g, CX - HEAD_RX + 1, CX + HEAD_RX - 1, cy - 2, base)
        hline(g, CX - HEAD_RX + 2, CX + HEAD_RX - 2, cy - 1, base)
        if bangs == 'soft':
            hline(g, CX - 3, CX + 3, cy, base)
            put(g, CX - 6, cy, hair_shade)
            put(g, CX + 6, cy, hair_shade)
        elif bangs == 'straight':
            hline(g, CX - 6, CX + 6, cy, base)
            put(g, CX - 2, cy, hair_shade)
            put(g, CX + 3, cy, hair_shade)
        elif bangs == 'swept':
            hline(g, CX - 6, CX + 3, cy, base)
            put(g, CX + 4, cy, hair_shade)
            put(g, CX + 5, cy - 1, base)
            put(g, CX + 6, cy, base)
        elif bangs == 'wavy':
            hline(g, CX - 6, CX + 6, cy, base)
            put(g, CX - 4, cy + 1, base)
            put(g, CX + 2, cy + 1, base)
            put(g, CX - 1, cy, hair_shade)
        elif bangs == 'parted':
            hline(g, CX - 6, CX - 2, cy, base)
            hline(g, CX + 2, CX + 6, cy, base)
            put(g, CX, cy - 1, hair_shade)
            put(g, CX - 1, cy, hair_shade)
            put(g, CX + 1, cy, hair_shade)
        elif bangs == 'messy':
            hline(g, CX - 6, CX + 6, cy, base)
            put(g, CX - 5, cy + 1, base)
            put(g, CX + 4, cy + 1, hair_shade)
            put(g, CX + 1, cy, hair_shade)

    if spec.get('ahoge'):
        put(g, CX + 1, cy - HEAD_RY - 1, base)
        put(g, CX + 2, cy - HEAD_RY - 2, base)
        put(g, CX + 2, cy - HEAD_RY - 3, hair_shade)

    if view == 'down':
        draw_face_down(g, spec, bob)
    elif view == 'side':
        draw_face_side(g, spec, bob)


def draw_face_down(g, spec, bob):
    """Eyes 2x2 with a highlight, set wide enough to read at 40px."""
    eye = spec['eyes']
    fy = FACE_CY + bob
    for side in (-1, 1):
        ex = CX + side * 4
        if spec.get('sleepy'):
            # half-lidded: a heavy upper line and a sliver of iris
            hline(g, ex - 1, ex + 1, fy - 1, eye)
            put(g, ex - 1, fy, tint(eye, 0.55))
            put(g, ex, fy, tint(eye, 0.55))
        else:
            rect(g, ex - 1, fy - 1, ex, fy, eye)
            # highlight on the outer-upper corner: what makes an eye look alive
            put(g, ex - 1 + (0 if side < 0 else 1), fy - 1, WHITE)
    # blush
    hline(g, CX - 6, CX - 5, fy + 2, BLUSH)
    hline(g, CX + 5, CX + 6, fy + 2, BLUSH)
    # mouth: a small smile, one pixel of lip and one of shadow
    put(g, CX - 1, fy + 3, MOUTH)
    put(g, CX, fy + 4, MOUTH)
    put(g, CX + 1, fy + 3, MOUTH)


def draw_head_side(g, spec, cy, base, hair_shade, dark):
    """Profile: hair mass shifted back, a face wedge at the front, one ear."""
    # skull + hair volume, pushed 1px back from the face
    ellipse(g, CX - 1, cy, HEAD_RX, HEAD_RY, base)
    # the face is a wedge on the leading (right) edge only
    ellipse(g, CX + 3, FACE_CY + (cy - HEAD_CY), FACE_RX - 1, FACE_RY, spec['skin'])
    # fringe over the brow, angled
    hline(g, CX - 2, CX + 7, cy - 2, base)
    hline(g, CX, CX + 7, cy - 1, base)
    hline(g, CX + 3, CX + 7, cy, base)
    put(g, CX + 8, cy, hair_shade)
    # back-of-head hair mass, longer behind
    rect(g, CX - HEAD_RX - 1, cy - 3, CX - HEAD_RX + 1, cy + 9, base)
    put(g, CX - HEAD_RX, cy + 6, hair_shade)
    # nose bridge
    put(g, CX + 7, FACE_CY + (cy - HEAD_CY) + 1, spec['skin'])
    # single ear, set back on the crown
    ex = CX - 2
    for i in range(4):
        for k in range(3):
            put(g, ex + k, EAR_TOP + (cy - HEAD_CY) + i, base)
    put(g, ex + 1, EAR_TOP + (cy - HEAD_CY) + 1, spec['ear_inner'])


def draw_face_side(g, spec, bob):
    """Side view: one eye, a nose bump, mouth at the leading edge."""
    eye = spec['eyes']
    fy = FACE_CY + bob
    ex = CX + 3
    rect(g, ex, fy - 1, ex + 1, fy, eye)
    put(g, ex + 1, fy - 1, WHITE)
    put(g, CX + 6, fy + 1, spec['skin'])      # nose
    hline(g, CX + 4, CX + 5, fy + 3, MOUTH)
    hline(g, CX - 5, CX - 4, fy + 2, BLUSH)


# --------------------------------------------------------------------------- #
# body
# --------------------------------------------------------------------------- #

def draw_legs(g, spec, view, bob, leg_phase):
    """Feet are anchored to GROUND. `bob` lengthens the leg, never moves the
    foot — that is the whole fix: a raised body with planted feet is a step,
    a raised body with raised feet is a jitter."""
    boots = spec['boots']
    boot_shade = spec['boot_shade']
    shoe = spec['shoe']
    top = LEG_TOP + bob

    for side in (-1, 1):
        lifted = (leg_phase == side)
        lx = CX + side * 3
        foot = GROUND - (LIFT if lifted else 0)

        # Side view steps the lifted leg forward instead of only upward. Both
        # legs must move by the SAME amount here, or the two contact frames end
        # up different heights and the cycle limps.
        forward = 0
        if view == 'side' and lifted:
            forward = 1 if side > 0 else -1

        for y in range(top, foot + 1):
            put(g, lx + forward, y, boots)
            put(g, lx + forward + side, y, boot_shade)

        # Shoe: a 2px sole. The lifted shoe keeps the same shape -- changing it
        # hides the gap the eye is looking for.
        rect(g, lx + forward - 1, foot, lx + forward + 1, foot, shoe)
        if lifted:
            # a shadow row under the raised shoe sells the height
            hline(g, lx + forward - 1, lx + forward, foot - 1, tint(shoe, 1.0))


def draw_body(g, spec, view, bob, arm_phase, leg_phase):
    top = spec['top']
    top_shade = spec['top_shade']
    skirt = spec['skirt']
    skirt_shade = spec['skirt_shade']

    draw_legs(g, spec, view, bob, leg_phase)

    ty0, ty1 = TORSO_Y0 + bob, TORSO_Y1 + bob

    # ---- skirt (sways away from the lifted leg)
    sy0 = SKIRT_Y0 + bob
    sway = 1 if leg_phase < 0 else (-1 if leg_phase > 0 else 0)
    # 3 rows, not 4. The hem's 1px outline lands on the row above LEG_TOP, so the
    # skirt can never bridge the gap beside a lifted leg and hide the step. That
    # bridging is exactly what made the first two cycles read as jitter: the leg
    # moved, but the hem covered the 3px of air the eye needs to see.
    for y in range(sy0, sy0 + 3):
        w = 6 + (y - sy0)
        rect(g, CX - w + sway, y, CX + w + sway, y, skirt)
    hline(g, CX - 6 + sway, CX + 6 + sway, sy0 + 1, skirt_shade)
    rect(g, CX - 7 + sway, sy0 + 2, CX + 7 + sway, sy0 + 2, spec['skirt_band'])
    if spec.get('skirt_stripe'):
        for x in range(CX - 7 + sway, CX + 8 + sway, 3):
            put(g, x, sy0 + 1, spec['skirt_stripe'])

    # ---- torso
    for y in range(ty0, ty1 + 1):
        w = 6 if y < ty1 - 2 else 5
        rect(g, CX - w, y, CX + w, y, top)
    for y in range(ty0, ty1 + 1):
        put(g, CX + 5, y, top_shade)
        put(g, CX - 5, y, top_shade)

    # collar
    if view == 'side':
        # a profile torso is narrower and sits behind the face
        rect(g, CX - 4, ty0, CX + 2, ty0 + 1, spec['collar'])
    else:
        rect(g, CX - 4, ty0, CX + 4, ty0 + 1, spec['collar'])

    # ---- arms: swing opposite the lifted leg. A chibi arm is a stub, so the
    # swing has to be drawn as a vertical delta and a shoulder shift - a 1px
    # horizontal rotation is invisible at this size.
    sleeve = spec['sleeve']
    sides = (1,) if view == 'side' else (-1, 1)
    for side in sides:
        ax = CX + side * 5 if view == 'side' else CX + side * 7
        # arm_phase == side  -> this arm is forward (hand higher, shoulder rolled)
        # arm_phase == -side -> this arm is back    (hand lower, shoulder dropped)
        if arm_phase == side:
            drop, length, shoulder = 0, 6, 1
        elif arm_phase == -side:
            drop, length, shoulder = 2, 8, 0
        else:
            drop, length, shoulder = 1, 7, 0
        top_y = ty0 + 2 + drop - shoulder
        for y in range(top_y, top_y + length):
            put(g, ax, y, sleeve)
            put(g, ax + side, y, tint(sleeve, 0.82))
        hand_y = top_y + length
        put(g, ax, hand_y, spec['skin'])
        put(g, ax + side, hand_y, spec['skin'])

    # ---- chest accessory. Front only: the back view was showing the chest
    # star, which reads as a badge on the uniform's back.
    chest = None if view == 'up' else spec.get('chest')
    if chest == 'star':
        col = spec['chest_col']
        put(g, CX, ty0 + 3, col)
        hline(g, CX - 1, CX + 1, ty0 + 4, col)
        put(g, CX, ty0 + 5, col)
    elif chest == 'ruffle':
        col = spec['chest_col']
        hline(g, CX - 3, CX + 3, ty0 + 2, col)
        hline(g, CX - 2, CX + 2, ty0 + 3, col)
        put(g, CX, ty0 + 4, col)
    elif chest == 'cravat':
        col = spec['chest_col']
        rect(g, CX - 1, ty0 + 1, CX + 1, ty0 + 3, col)
        put(g, CX, ty0 + 4, tint(col, 1.25))
    elif chest == 'buckle':
        col = spec['chest_col']
        rect(g, CX - 1, ty1 - 1, CX + 1, ty1, col)

    # ---- tail (tachyon)
    if spec.get('tail'):
        tail_col = spec['hair'][1]
        put(g, CX + 8 + sway, sy0 + 2, tail_col)
        put(g, CX + 9 + sway, sy0 + 3, tail_col)
        put(g, CX + 9 + sway, sy0 + 4, spec['hair'][2])


# --------------------------------------------------------------------------- #
# accessories
# --------------------------------------------------------------------------- #

def draw_ornament(g, spec, bob, sway=0):
    kind = spec.get('ornament')
    col = spec.get('ornament_col')
    cy = HEAD_CY + bob

    if kind == 'crown':
        # yellow zigzag sitting on the bangs
        y = cy - 8
        for x in range(CX - 6, CX + 7):
            if (x - CX) % 2 == 0:
                put(g, x, y, col)
                put(g, x, y - 1, col)
            else:
                put(g, x, y, tint(col, 0.8))
    elif kind == 'tiara':
        y = cy - 8
        hline(g, CX - 3, CX + 3, y, col)
        put(g, CX, y - 1, col)
        put(g, CX - 3, y - 1, tint(col, 0.85))
        put(g, CX + 3, y - 1, tint(col, 0.85))
        if spec.get('star_pins'):
            for side in (-1, 1):
                px = CX + side * 10
                put(g, px, cy + 2, spec['star_pins'])
                put(g, px, cy + 3, spec['star_pins'])
    elif kind == 'bow':
        side = spec.get('ribbon_side', -1)
        bx = CX + side * 8
        big = spec.get('ribbon_big')
        w = 2 if big else 1
        # anchored to the ear base, not floating beside it
        rect(g, bx - w, cy - 4, bx + w, cy - 3, col)
        put(g, bx, cy - 4, WHITE if big else tint(col, 1.3))
        put(g, bx, cy - 5, col)
    elif kind == 'clip':
        # yellow zigzag clip with a blue gem, viewer's left
        bx = CX - 7
        for i, x in enumerate(range(bx - 1, bx + 3)):
            put(g, x, cy - 5 + (i % 2), col)
        put(g, bx + 1, cy - 4, spec.get('gem', col))

    sc = spec.get('second_bow')
    if sc:
        side = spec.get('second_side', 1)
        bx = CX + side * 8
        rect(g, bx - 1, cy - 4, bx + 1, cy - 3, sc)
        put(g, bx, cy - 5, sc)

    # ear ribbon, sat on the ear itself so it cannot read as debris
    rb = spec.get('ribbon')
    if rb and spec.get('ornament') != 'bow':
        side = spec.get('ribbon_side', -1)
        bx = CX + side * 7
        rect(g, bx, EAR_TOP + bob + 1, bx + 2 * side, EAR_TOP + bob + 2, rb)
        put(g, bx + side, EAR_TOP + bob, rb)


# --------------------------------------------------------------------------- #
# frames
# --------------------------------------------------------------------------- #

def build_frame(spec, view, col):
    """col 0-2 walk, 3-4 typing, 5-6 idle."""
    g = canvas()

    if col < 3:
        # three-frame walk: right lifted -> passing -> left lifted
        leg_phase = (1, 0, -1)[col]
        arm_phase = (-1, 0, 1)[col]
        # Contact frames sit DOWN 1px, the passing frame pushes UP 1px - a 2px
        # total travel, which is what makes the bob read at 40px. Y grows
        # downward, so +1 is lower. The feet stay anchored to GROUND either way
        # (see draw_legs), so this lengthens the legs instead of lifting them.
        bob = 1 if col != 1 else -1
    elif col < 5:
        # typing: shoulders down, hands up on the desk, alternating
        leg_phase, arm_phase = 0, 0
        bob = 0 if col == 3 else -1
    else:
        # idle: a breath, then a settle
        leg_phase, arm_phase = 0, 0
        bob = 0 if col == 5 else -1

    sway = 1 if col == 1 else 0

    if spec.get('hood'):
        draw_hood(g, spec, bob)
    draw_back_hair(g, spec, bob, sway)
    draw_body(g, spec, view, bob, arm_phase, leg_phase)
    draw_head(g, spec, view, bob)
    if view == 'side':
        # the profile's eye/mouth sit on the leading edge of the face and must
        # be painted after the fringe, or the hair covers them
        draw_face_side(g, spec, bob)
    draw_ears(g, spec, view, bob, sway)
    draw_ornament(g, spec, bob, sway)

    if col < 5:
        # typing pose: forearms reach forward onto the desk
        for side in (-1, 1):
            ax = CX + side * 7
            put(g, ax, TORSO_Y1 + bob + 2, spec['skin'])
            put(g, ax + side, TORSO_Y1 + bob + 2, spec['skin'])
            put(g, ax, TORSO_Y1 + bob + 3, spec['sleeve'])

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
    with open(path, 'wb') as f:
        f.write(png)


def write_contact(specs):
    """One PNG with every sheet side by side, scaled 2x, for eyeballing."""
    SC = 2
    gap = 6
    sheets = [build_sheet(s) for s in specs]
    W = len(sheets) * (CELL_W * COLS * SC + gap)
    H = CELL_H * ROWS * SC + 16
    bg = (28, 30, 38, 255)
    g = [[bg] * W for _ in range(H)]
    for i, sheet in enumerate(sheets):
        ox = i * (CELL_W * COLS * SC + gap)
        for y in range(CELL_H * ROWS):
            for x in range(CELL_W * COLS):
                v = sheet[y][x]
                if v[3] == 0:
                    v = (46, 48, 58, 255) if ((x // 4 + y // 4) % 2) else (56, 58, 70, 255)
                for dy in range(SC):
                    for dx in range(SC):
                        g[y * SC + dy][ox + x * SC + dx] = v
    write_png(g, W, H, os.path.join(OUT, '_contact.png'))


def main():
    os.makedirs(OUT, exist_ok=True)
    for i, spec in enumerate(CHARACTERS):
        sheet = build_sheet(spec)
        path = os.path.join(OUT, 'char_%d.png' % i)
        write_png(sheet, CELL_W * COLS, CELL_H * ROWS, path)
        print('wrote %s  (%s, %dx%d)' % (
            os.path.relpath(path, ROOT), spec['name'],
            CELL_W * COLS, CELL_H * ROWS))

    if '--sheet' in sys.argv:
        write_contact(CHARACTERS)
        print('wrote %s' % os.path.relpath(os.path.join(OUT, '_contact.png'), ROOT))


if __name__ == '__main__':
    main()