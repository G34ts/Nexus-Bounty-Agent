#!/usr/bin/env python3
"""
NEXUS crew — 112x96 character sheets in Pixel Agents' native format.

Pixel Agents slices each character PNG as 3 direction rows (down, up, right)
x 7 frames of 16x32: walk 0-2, typing 3-4, reading 5-6 (see
core/src/assets/pngDecoder.ts and constants.ts). Producing that layout means the
live office can use the upstream renderer rules unchanged instead of a bespoke
sprite system.

Designs are original: palette + silhouette only, no ripped game art.
"""

from PIL import Image, ImageDraw
import os

OUT = os.path.join(os.path.dirname(__file__), "..", "public", "office", "characters")
os.makedirs(OUT, exist_ok=True)

FW, FH = 16, 32
COLS = 7
ROWS = 3  # down, up, right
OUTLINE = (16, 16, 26, 255)
SHADOW = (8, 10, 18, 90)

CHARS = [
    dict(id="furina", name="Furina", tool="subfinder",
         hair=(233, 241, 255, 255), hair2=(184, 205, 240, 255),
         skin=(247, 217, 196, 255), cloth=(38, 64, 122, 255),
         accent=(127, 178, 255, 255), hat=(22, 35, 74, 255),
         eye=(63, 111, 216, 255), style="long", head="tophat"),
    dict(id="zhuyuan", name="Zhu Yuan", tool="dnsx",
         hair=(29, 39, 64, 255), hair2=(47, 61, 94, 255),
         skin=(242, 207, 174, 255), cloth=(22, 48, 94, 255),
         accent=(217, 75, 75, 255), hat=(15, 28, 51, 255),
         eye=(106, 75, 42, 255), style="bob", head="cap"),
    dict(id="iuno", name="Iuno", tool="httpx",
         hair=(242, 244, 251, 255), hair2=(201, 207, 230, 255),
         skin=(248, 220, 200, 255), cloth=(59, 42, 86, 255),
         accent=(180, 140, 255, 255), hat=(46, 34, 70, 255),
         eye=(138, 107, 209, 255), style="twin", head="tiara"),
    dict(id="kitasan", name="Kitasan Black", tool="katana",
         hair=(20, 20, 32, 255), hair2=(42, 42, 60, 255),
         skin=(245, 211, 184, 255), cloth=(244, 244, 248, 255),
         accent=(209, 59, 69, 255), hat=(30, 30, 42, 255),
         eye=(122, 59, 46, 255), style="pony", head="none"),
    dict(id="firefly", name="Firefly", tool="nuclei",
         hair=(223, 233, 236, 255), hair2=(169, 195, 201, 255),
         skin=(246, 216, 198, 255), cloth=(31, 58, 58, 255),
         accent=(95, 227, 192, 255), hat=(24, 44, 44, 255),
         eye=(63, 174, 155, 255), style="short", head="band"),
]


def draw_frame(spec, direction, frame):
    """One 16x32 frame. Poses: 0-2 walk, 3-4 typing (seated), 5-6 reading."""
    img = Image.new("RGBA", (FW, FH), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    p = spec
    back = direction == "up"
    side = direction == "right"

    bob = 1 if frame == 1 else 0
    seated = frame >= 3
    typing = frame in (3, 4)

    top = 3 + (0 if seated else bob)
    hx, hy = 4, top + 1  # head 8 wide, 7 tall

    # ---- head
    d.rectangle([hx, hy, hx + 7, hy + 6], fill=p["skin"])
    for x in range(hx - 1, hx + 9):
        d.point((x, hy - 1), fill=OUTLINE)
    for y in range(hy, hy + 7):
        d.point((hx - 1, y), fill=OUTLINE)
        d.point((hx + 8, y), fill=OUTLINE)

    # ---- hair (front/back differ so facing reads)
    style = p["style"]
    if back:
        d.rectangle([hx - 1, hy - 1, hx + 8, hy + 5], fill=p["hair"])
        if style in ("long", "twin", "pony"):
            d.rectangle([hx - 1, hy + 5, hx + 8, hy + 10], fill=p["hair2"])
    else:
        d.rectangle([hx - 1, hy - 1, hx + 8, hy + 1], fill=p["hair"])
        d.rectangle([hx - 1, hy + 1, hx, hy + 4], fill=p["hair"])
        d.rectangle([hx + 7, hy + 1, hx + 8, hy + 4], fill=p["hair"])
        if style == "long":
            d.rectangle([hx - 2, hy + 4, hx - 1, hy + 12], fill=p["hair2"])
            d.rectangle([hx + 8, hy + 4, hx + 9, hy + 12], fill=p["hair2"])
        elif style == "twin":
            d.rectangle([hx - 3, hy + 3, hx - 1, hy + 10], fill=p["hair"])
            d.rectangle([hx + 8, hy + 3, hx + 10, hy + 10], fill=p["hair"])
        elif style == "pony":
            d.rectangle([hx + 8, hy + 2, hx + 11, hy + 9], fill=p["hair"])
            d.point((hx + 10, hy + 4), fill=p["accent"])
            d.point((hx + 10, hy + 5), fill=p["accent"])
        elif style == "bob":
            d.rectangle([hx - 2, hy + 2, hx - 1, hy + 5], fill=p["hair2"])
            d.rectangle([hx + 8, hy + 2, hx + 9, hy + 5], fill=p["hair2"])

    # ---- headwear
    head = p["head"]
    if head == "tophat":
        d.rectangle([hx - 1, hy - 3, hx + 8, hy - 2], fill=p["hat"])
        d.rectangle([hx + 1, hy - 7, hx + 6, hy - 3], fill=p["hat"])
        d.rectangle([hx + 1, hy - 5, hx + 6, hy - 4], fill=p["accent"])
    elif head == "cap":
        d.rectangle([hx - 1, hy - 2, hx + 8, hy], fill=p["hat"])
        if not back and not side:
            d.rectangle([hx - 2, hy, hx + 1, hy + 1], fill=p["hat"])
    elif head == "tiara":
        d.rectangle([hx + 1, hy - 2, hx + 6, hy - 1], fill=p["accent"])
        d.point((hx + 3, hy - 3), fill=p["accent"])
        d.point((hx + 4, hy - 3), fill=p["accent"])
    elif head == "band":
        d.rectangle([hx - 1, hy, hx + 8, hy + 1], fill=p["accent"])

    # ---- face
    if not back:
        ey = hy + 3
        if side:
            d.point((hx + 5, ey), fill=p["eye"])
            d.point((hx + 5, ey + 1), fill=p["eye"])
            d.point((hx + 6, ey + 4), fill=(214, 138, 122, 255))
        else:
            d.point((hx + 2, ey), fill=p["eye"])
            d.point((hx + 2, ey + 1), fill=p["eye"])
            d.point((hx + 5, ey), fill=p["eye"])
            d.point((hx + 5, ey + 1), fill=p["eye"])
            d.point((hx + 3, ey + 4), fill=(214, 138, 122, 255))
            d.point((hx + 4, ey + 4), fill=(214, 138, 122, 255))

    # ---- torso
    by = hy + 8
    d.rectangle([hx - 1, by, hx + 8, by + 7], fill=p["cloth"])
    d.rectangle([hx + 1, by + 1, hx + 6, by + 2], fill=p["accent"])
    d.rectangle([hx + 3, by + 2, hx + 4, by + 6], fill=p["accent"])

    if seated:
        # ---- seated: legs fold, arms reach forward toward the desk
        d.rectangle([hx - 1, by + 7, hx + 8, by + 9], fill=p["cloth"])
        if typing:
            lift = 1 if frame == 4 else 0
            d.rectangle([hx - 3, by + 3 - lift, hx - 1, by + 5 - lift], fill=p["cloth"])
            d.rectangle([hx + 8, by + 3 - lift, hx + 10, by + 5 - lift], fill=p["cloth"])
            d.rectangle([hx - 3, by + 5 - lift, hx - 1, by + 6 - lift], fill=p["skin"])
            d.rectangle([hx + 8, by + 5 - lift, hx + 10, by + 6 - lift], fill=p["skin"])
        else:
            # reading: hands together in front, book block
            d.rectangle([hx - 3, by + 5, hx - 1, by + 7], fill=p["cloth"])
            d.rectangle([hx + 8, by + 5, hx + 10, by + 7], fill=p["cloth"])
            d.rectangle([hx + 2, by + 5, hx + 6, by + 7], fill=(226, 232, 244, 255))
            d.point((hx + 4, by + 6), fill=p["accent"])
    else:
        # ---- standing: legs alternate for the walk cycle
        stride = [0, 1, 0][frame]
        d.rectangle([hx + 1, by + 8, hx + 3, by + 10 - stride], fill=p["cloth"])
        d.rectangle([hx + 5, by + 8, hx + 7, by + 9 + stride], fill=p["cloth"])
        d.rectangle([hx + 1, by + 10 - stride, hx + 3, by + 11 - stride], fill=OUTLINE)
        d.rectangle([hx + 5, by + 9 + stride, hx + 7, by + 10 + stride], fill=OUTLINE)
        # arms swing opposite the legs
        swing = 1 if frame == 1 else 0
        d.rectangle([hx - 2, by + 1 + swing, hx - 1, by + 5 + swing], fill=p["cloth"])
        d.rectangle([hx + 8, by + 1 - swing + 1, hx + 9, by + 5 - swing + 1], fill=p["cloth"])
        d.point((hx - 2, by + 5 + swing), fill=p["skin"])
        d.point((hx + 9, by + 5 - swing + 1), fill=p["skin"])

    # ---- contact shadow so the sprite plants on the tile
    d.rectangle([hx, FH - 2, hx + 7, FH - 2], fill=SHADOW)
    return img


def build(spec):
    sheet = Image.new("RGBA", (FW * COLS, FH * ROWS), (0, 0, 0, 0))
    for row, direction in enumerate(("down", "up", "right")):
        for col in range(COLS):
            sheet.paste(draw_frame(spec, direction, col), (col * FW, row * FH))
    return sheet


def main():
    import json
    manifest = []
    for index, spec in enumerate(CHARS):
        sheet = build(spec)
        name = f"char_{index}.png"
        sheet.save(os.path.join(OUT, name))
        manifest.append({"index": index, "file": name, "id": spec["id"], "name": spec["name"], "tool": spec["tool"]})
        print(f"  char_{index}.png  {spec['id']:9s} {spec['tool']:10s} 112x96")

    with open(os.path.join(OUT, "crew.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    print(f"\n  {len(manifest)} sheets written to {os.path.normpath(OUT)}")


if __name__ == "__main__":
    main()