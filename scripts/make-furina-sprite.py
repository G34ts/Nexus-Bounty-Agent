#!/usr/bin/env python3
"""
Bake the Furina sprite sheet from the bead-pattern reference.

The reference is a 57x87 Perler/Hama bead chart: every cell is a solid bead
colour with a small text code printed over it, so the art can be recovered
exactly by sampling each cell's edges (the label only sits in the middle).

This script carries that extracted grid as compact palette indices, so the
sheet can be regenerated from the repository alone -- the source PNG is not
redistributed. Output layout matches the rest of public/office/characters:

    7 cells (61x86 each) x 3 rows  ->  427 x 258 px sheet
    (57x82 art plus a 2px transparent pad, so the walk sway cannot clip it)

    cols 0-2  walk
    cols 3-4  typing (seated at a desk)
    cols 5-6  reading (idle at a lounge/arcade)

    row 0  down (facing the viewer)
    row 1  up   (back to the viewer)
    row 2  side

Usage:  python scripts/make-furina-sprite.py
"""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'public', 'office', 'characters', 'char_0.png')

# Palette recovered from the chart legend (index -> rgb). Index 0 is the sheet
# background, which becomes transparent.
PALETTE = [
    (255, 255, 255),  # .
    (0x00, 0x00, 0x00),  # 1 outline
    (0x50, 0xa9, 0xf0),  # 2 hair light blue
    (0x30, 0x54, 0xaf),  # 3 hair mid blue
    (0x01, 0x88, 0xd3),  # 4 hair vivid
    (0x17, 0x57, 0xa8),  # 5 hair shadow / eyes
    (0xc4, 0xd4, 0xf6),  # 6 pale blue trim
    (0xff, 0xf5, 0xed),  # 7 white cloth
    (0xe0, 0xc5, 0x93),  # 8 gold
    (0x2c, 0x2c, 0x2c),  # 9 near black
    (0xce, 0xcd, 0xd5),  # a light grey
    (0x2f, 0x1f, 0x90),  # b deep indigo
    (0x6f, 0x20, 0x1f),  # c dark red
    (0xff, 0xd1, 0xba),  # d skin
    (0xa5, 0x87, 0x67),  # e leather / dark gold
    (0xfc, 0xdd, 0xd2),  # f skin light
    (0xa0, 0xe2, 0xfb),  # g highlight
    (0xb9, 0xba, 0xe1),  # h lavender grey
    (0xa7, 0x4d, 0x22),  # i brown
    (0xd6, 0xd8, 0xdb),  # j grey
]

# Rows are palette indices; '.' is background. 57 wide x 82 tall, cropped to
# the artwork's bounding box (the chart's last four rows are a caption).
GRID = """
.......................................0.................
......................................070................
.....................................0700................
....................................0d070.......00.......
.................................0000dd0......00d78......
.................................0d077d0.00..07770.......
..........000000.................07077000dd.070070.......
.........0..11110...............032070722000007070.......
..........11100011..............320d022322707770.........
......05.1110...000.00333300...032002232220d7700.0.....00
......0..110.......00a0000330.0322022312220dd0720d0.00070
......0..10........0aaaaaa03300002222112220d02272000777d0
......0..10........0aaaaaaa033099002222220d0222772000070.
......0...0........0aaaaaaaa0303339002222002222327077070.
......05..10.......0aaaaaaaaa04033339022222222122277700..
.......0...50......0aaa00000004043333..022222112207700...
.......05...50....00a55..11111030933333.0222212207d00.000
........01...500005.....1111111030093333.0222220d027a0dd0
.........01....1333333.111.....03020933339022220022270d0.
..........001....33...3.1.......03020093339022222222700..
............00333...33....3333..030222093339000220000008.
............053....3113..111113..0302220933303300......0.
...........053....311.3.1.....13.0302222093033390.00..00.
..........053....31..3..14......3.0302222030332900d0.0...
.........01.3...31..31..1.4......3.04022220933d2770..0...
.........0.3....1...3.....4.......104022222003d737000....
........0135...3...31....1.4......1.030222099873172230...
.......0131...3....3......1.4.........020203322dd2330....
.......053....1....3......11.4......1.103003339223290....
.......035...1.....3.......11.44.....1.103803909233090...
......0131...5.....3.......111..4....1..103300209330990..
......053....5.4...3........111..44...3..550338803099..0.
.....0141...1..4...3.........111...44.54..551033309.9..0.
....01141...1.4...33....5.....1111...44444441100009..9.0.
.0001114....1.4...33....1......11111.......4.10..099..9.0
.0111141...1.4...44c4...4.......11111111114...10..0.9...0
..000001...1.4...4c64...44........11111144.....10.0.....0
.....01...154...4c664...4c4.....9...4444554.....100..9..0
.....0....14....4c6994...4c4..99.9.94.....14.....0.0..990
....0.44444....4c6b664...4cc44..9999.333...444....00...90
...01.4......414bbbbb64...466649999999.3....4144..10...90
...0...44444454bb9444b64..466b222444441.....41114..09..90
..0..4414545.54bc.4434b64..46622f22.b333.....41114.00.9.0
..0.3111435..54bc.353f3664..462gfg2.cb5.54...411141009..0
..0.31154...4.4bc.15ff366644.46ggg.c4353.54..411180.09.0.
....01114..314...4cce6666e66666eccc44483..4141100...0..0.
.....00114.411444ccce6666666666eccbb0013..41400.....0.0..
.......0114511154bbe666666h66666bb141113.4110.......090..
.....00011441113.41bb66666666bbb114.311.4011000.....00...
.....0111.0.0013..411bbbbbbb001114..31481001110..........
......0000...02...4111000a000a0004...44510.000...........
.............0....41107aa010a0aaa4....41.50..............
.............0...411005507120a71a24...411.0..............
............051.441020502272203d3211.4111150.............
..........005114440220130220031022228111111500...........
........0005111100222023.0063520222000111111500..........
......0055511110702020233.201220222207011111.550.........
....005....1110877010020.0302220022207011111..5500.......
...0555...11000880337100003072200277778011111..5550......
..0555....110a088035917330.022220078778001111..55550.....
.05.55...110808088027d3340..02220777880a01111...55550....
.0..555..1110808001330030..7.0209407808080111...555.50...
.0..555..1110080013300.0.....10.9040080800011..5555.50...
..0..555..10022a05300...........20aa4000..01..5555..50...
...0.555551002aa03309.888888888.70aaa400..0555555..550...
....0.555550.02022302....2....2260aaaaa0.0555555..500....
00..01.55550.000723062222222226680aaaa0..05555.5000......
010011.5550004002270866666b6668880aaa00..0555.10.........
011111.5500340..002b688888b8888668aa0....055.110000......
.0111..50.000.....0b666666b666666ba00.....05.111110......
..015500.00......002b66666b666666b00.......05111110......
...000...0.....00330b666666b6cc66b0.........011100.......
..........0000003333b66ccc6becce66b..........000.........
.............00344444b6cccebbeee66b0.....................
...........0044444444b6eee6b0666668.0....................
..........08444444000b66666b0b6662..0....................
...........0000000..0066662.0.222..80....................
....................0.2222..00...8830....................
....................02......000888880....................
.....................00888880.039380.....................
.....................03033380.00880......................
......................0088880..000.......................
"""

INDEX_CHARS = "0123456789abcdefghij"

FRAME_W, FRAME_H = 57, 82
SHEET_COLS, SHEET_ROWS = 7, 3

# The bead chart is cropped to the artwork's bounding box, so the drawing's own
# outline sits exactly on the frame border. Two consequences: the walk cycle's
# +/-1px sway sliced a full column off the hair, and the sprite read as chopped
# even when it was standing still. Pad every cell by PAD transparent pixels so
# nothing the animator moves can hit the edge. Cells stay a fixed size, so the
# sheet is still an exact 7x3 grid and the renderer needs no change.
PAD = 2
CELL_W, CELL_H = FRAME_W + PAD * 2, FRAME_H + PAD * 2


def load_native():
    rows = [r for r in GRID.strip('\n').split('\n')]
    rows = [r for r in rows if r]
    w = max(len(r) for r in rows)
    rows = [r.ljust(w, '.') for r in rows]
    return rows, w, len(rows)


def to_rgba(rows, w, h):
    """Palette indices -> RGBA, with the sheet background flood-filled out."""
    pix = [[None] * w for _ in range(h)]
    for y, row in enumerate(rows):
        for x, ch in enumerate(row):
            if ch == '.':
                pix[y][x] = None
            else:
                # indices run 0-9 then a-j, so hex parsing would stop at 'g'
                r, g, b = PALETTE[INDEX_CHARS.index(ch)]
                pix[y][x] = (r, g, b, 255)

    # Flood fill from the border so interior white cloth stays opaque: the coat
    # and cuffs are the same white as the sheet background.
    seen = [[False] * w for _ in range(h)]
    stack = []
    for x in range(w):
        stack.append((x, 0))
        stack.append((x, h - 1))
    for y in range(h):
        stack.append((0, y))
        stack.append((w - 1, y))
    while stack:
        x, y = stack.pop()
        if x < 0 or y < 0 or x >= w or y >= h or seen[y][x]:
            continue
        seen[y][x] = True
        if pix[y][x] is not None:
            continue
        pix[y][x] = (0, 0, 0, 0)
        stack.extend(((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)))

    for y in range(h):
        for x in range(w):
            if pix[y][x] is None:
                pix[y][x] = (0, 0, 0, 0)
    return pix


def downscale(pix, w, h, tw, th):
    """Area-majority downscale in palette space, so colours stay exact.

    Averaging RGBA would invent colours that are not in the palette and turn
    crisp pixel art into mush; picking the most common opaque source pixel per
    target cell keeps the original 20 colours and only drops detail.
    """
    out = []
    for ty in range(th):
        row = []
        y0 = ty * h / th
        y1 = (ty + 1) * h / th
        for tx in range(tw):
            x0 = tx * w / tw
            x1 = (tx + 1) * w / tw
            counts = {}
            for sy in range(int(y0), max(int(y0) + 1, int(y1 + 0.999))):
                if sy >= h:
                    continue
                for sx in range(int(x0), max(int(x0) + 1, int(x1 + 0.999))):
                    if sx >= w:
                        continue
                    c = pix[sy][sx]
                    if c[3] == 0:
                        continue
                    counts[c] = counts.get(c, 0) + 1
            if not counts:
                row.append((0, 0, 0, 0))
            else:
                row.append(max(counts.items(), key=lambda kv: kv[1])[0])
        out.append(row)
    return out


def blit(dst, dw, dh, src, sw, sh, ox=0, oy=0, flip=False, keep_below=None, dx=0):
    """Copy src into dst at (ox, oy); below keep_below apply a horizontal shift."""
    for y in range(sh):
        for x in range(sw):
            c = src[y][sw - 1 - x] if flip else src[y][x]
            if c[3] == 0:
                continue
            tx = ox + x + (dx if (keep_below is not None and y >= keep_below) else 0)
            ty = oy + y
            if 0 <= tx < dw and 0 <= ty < dh:
                dst[ty][tx] = c


def to_back_view(pix, w, h):
    """Paint over the face so the sprite reads as facing away.

    Only the head is touched (the top 46% of the figure): hands and the outfit
    below keep their colours. The face area is filled with the hair tone that
    borders it, which keeps the hat brim and side locks intact.
    """
    hair_tones = [(0x50, 0xa9, 0xf0, 255), (0x30, 0x54, 0xaf, 255), (0x01, 0x88, 0xd3, 255)]
    skin = {(0xff, 0xd1, 0xba, 255), (0xfc, 0xdd, 0xd2, 255), (0xff, 0xf5, 0xed, 255)}
    eyes = {(0x17, 0x57, 0xa8, 255), (0x2c, 0x2c, 0x2c, 255), (0x6f, 0x20, 0x1f, 255)}

    out = [[c for c in row] for row in pix]
    head_bottom = int(h * 0.46)

    # bounding box of the head: everything above head_bottom
    xs = [x for y in range(head_bottom) for x in range(w) if pix[y][x][3] > 0]
    if not xs:
        return out
    x0, x1 = min(xs), max(xs)

    # first pass: skin + features inside the head box become "face"
    face = set()
    for y in range(head_bottom):
        for x in range(x0, x1 + 1):
            c = pix[y][x]
            if c in skin or c in eyes:
                face.add((x, y))

    # second pass: fill each face pixel with the nearest hair tone around it,
    # falling back to the mid blue so no gaps appear
    for (x, y) in face:
        fill = None
        for r in (1, 2, 3):
            ring = [(x + dx, y + dy) for dx in range(-r, r + 1) for dy in range(-r, r + 1)]
            for (nx, ny) in ring:
                if 0 <= nx < w and 0 <= ny < h:
                    c = pix[ny][nx]
                    if c in hair_tones:
                        fill = c
                        break
            if fill:
                break
        out[y][x] = fill or hair_tones[1]
    return out


def main():
    rows, w, h = load_native()
    pix = to_rgba(rows, w, h)
    # No resampling: 57x82 is already the right size on screen (the other four
    # characters are 16x32 drawn at 2.5x = 80px tall, so heights line up).
    # Downscaling the grid to ~42x64 was what turned the art to mush.
    small = pix if (w, h) == (FRAME_W, FRAME_H) else downscale(pix, w, h, FRAME_W, FRAME_H)

    # Horizontal extent of the legs, used to animate a walk cycle.
    hip = int(FRAME_H * 0.76)
    empty = (0, 0, 0, 0)
    leg_cols = [x for y in range(hip, FRAME_H) for x in range(FRAME_W) if small[y][x] != empty]
    leg_cx = (min(leg_cols) + max(leg_cols)) // 2 if leg_cols else FRAME_W // 2

    sheet = [[(0, 0, 0, 0)] * (CELL_W * SHEET_COLS) for _ in range(CELL_H * SHEET_ROWS)]

    # Walk cycle. Translating the whole figure rather than shearing the legs:
    # the earlier per-leg shift tore the silhouette and left stray fragments.
    # A 1px sway plus a 1px bob reads as a walk at this size and never distorts.
    walk = [(1, 0), (0, -1), (-1, 0)]
    back = to_back_view(small, FRAME_W, FRAME_H)
    for row_i in range(SHEET_ROWS):
        for col_i in range(SHEET_COLS):
            # PAD is the safety margin, so the sway lands inside the cell instead
            # of eating the outermost hair column.
            ox = col_i * CELL_W + PAD
            oy = row_i * CELL_H + PAD
            if col_i < 3:
                dx, bob = walk[col_i]
            elif col_i < 5:
                dx, bob = 0, (-1 if col_i == 3 else 0)
            else:
                dx, bob = 0, (-1 if col_i == 6 else 0)
            # row 1 is the back view: she sits facing the monitor, so the desk
            # side that faces away from the camera shows the back of her head.
            body = back if row_i == 1 else small
            blit(sheet, CELL_W * SHEET_COLS, CELL_H * SHEET_ROWS, body, FRAME_W, FRAME_H,
                 ox=ox + dx, oy=oy + bob)

    write_png(sheet, CELL_W * SHEET_COLS, CELL_H * SHEET_ROWS, OUT)
    print(f'wrote {os.path.normpath(OUT)}  {CELL_W * SHEET_COLS}x{CELL_H * SHEET_ROWS}')
    print(f'source {w}x{h} -> cell {CELL_W}x{CELL_H} (art {FRAME_W}x{FRAME_H} + {PAD}px pad), hip row {hip}, leg centre {leg_cx}')


def write_png(px, w, h, path):
    import struct
    import zlib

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


if __name__ == '__main__':
    main()
