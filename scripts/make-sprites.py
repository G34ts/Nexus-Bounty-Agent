#!/usr/bin/env python3
"""
NEXUS pixel crew — original 32x32 sprite sheets for the five tool agents.

These are original pixel-art designs built from primitives, not ripped game
assets: each character is defined by a palette plus a hair/hat silhouette so
the five silhouettes stay readable at 32px. Four frames per character:

  0,1  idle    (breathing bob, tiny 1px shift)
  2,3  typing  (hands on the desk, alternating)

Output: public/sprites/<id>-<frame>.png
"""

from PIL import Image, ImageDraw
import os

OUT = os.path.join(os.path.dirname(__file__), "..", "public", "sprites")
os.makedirs(OUT, exist_ok=True)

W = H = 32
OUTLINE = (18, 18, 28, 255)

CHARACTERS = [
    {
        "id": "furina",
        "name": "Furina",
        "tool": "subfinder",
        "palette": {
            "hair": (233, 241, 255, 255),
            "hair2": (184, 205, 240, 255),
            "skin": (247, 217, 196, 255),
            "cloth": (38, 64, 122, 255),
            "accent": (127, 178, 255, 255),
            "hat": (22, 35, 74, 255),
            "eye": (63, 111, 216, 255),
        },
        "hair": "long",
        "hat": "tophat",
    },
    {
        "id": "zhuyuan",
        "name": "Zhu Yuan",
        "tool": "dnsx",
        "palette": {
            "hair": (29, 39, 64, 255),
            "hair2": (47, 61, 94, 255),
            "skin": (242, 207, 174, 255),
            "cloth": (22, 48, 94, 255),
            "accent": (217, 75, 75, 255),
            "hat": (15, 28, 51, 255),
            "eye": (106, 75, 42, 255),
        },
        "hair": "bob",
        "hat": "cap",
    },
    {
        "id": "iuno",
        "name": "Iuno",
        "tool": "httpx",
        "palette": {
            "hair": (242, 244, 251, 255),
            "hair2": (201, 207, 230, 255),
            "skin": (248, 220, 200, 255),
            "cloth": (59, 42, 86, 255),
            "accent": (180, 140, 255, 255),
            "hat": (46, 34, 70, 255),
            "eye": (138, 107, 209, 255),
        },
        "hair": "twin",
        "hat": "tiara",
    },
    {
        "id": "kitasan",
        "name": "Kitasan Black",
        "tool": "katana",
        "palette": {
            "hair": (20, 20, 32, 255),
            "hair2": (42, 42, 60, 255),
            "skin": (245, 211, 184, 255),
            "cloth": (244, 244, 248, 255),
            "accent": (209, 59, 69, 255),
            "hat": (30, 30, 42, 255),
            "eye": (122, 59, 46, 255),
        },
        "hair": "ponytail",
        "hat": "none",
    },
    {
        "id": "firefly",
        "name": "Firefly",
        "tool": "nuclei",
        "palette": {
            "hair": (223, 233, 236, 255),
            "hair2": (169, 195, 201, 255),
            "skin": (246, 216, 198, 255),
            "cloth": (31, 58, 58, 255),
            "accent": (95, 227, 192, 255),
            "hat": (24, 44, 44, 255),
            "eye": (63, 174, 155, 255),
        },
        "hair": "short",
        "hat": "headband",
    },
]


def px(d, x, y, color):
    if 0 <= x < W and 0 <= y < H:
        d.point((x, y), fill=color)


def rect(d, x0, y0, x1, y1, color):
    d.rectangle([x0, y0, x1, y1], fill=color)


def draw_character(spec, frame):
    p = spec["palette"]
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    bob = 1 if frame in (1, 3) else 0
    typing = frame in (2, 3)
    top = 4 - bob

    # ---- head (10 wide, 10 tall)
    hx, hy = 11, top + 2
    rect(d, hx, hy, hx + 9, hy + 9, p["skin"])
    # outline the jaw so the head reads against the dark card
    rect(d, hx, hy + 9, hx + 9, hy + 9, p["skin"])
    for x in range(hx, hx + 10):
        px(d, x, hy - 1, OUTLINE)
        px(d, x, hy + 10, OUTLINE)
    for y in range(hy, hy + 10):
        px(d, hx - 1, y, OUTLINE)
        px(d, hx + 10, y, OUTLINE)

    # ---- hair
    style = spec["hair"]
    if style == "long":
        rect(d, hx - 1, hy - 1, hx + 10, hy + 2, p["hair"])
        rect(d, hx - 2, hy + 2, hx - 1, hy + 12, p["hair"])
        rect(d, hx + 10, hy + 2, hx + 11, hy + 12, p["hair"])
        rect(d, hx + 1, hy - 1, hx + 7, hy, p["hair2"])
    elif style == "bob":
        rect(d, hx - 1, hy - 1, hx + 10, hy + 2, p["hair"])
        rect(d, hx - 2, hy + 1, hx - 1, hy + 6, p["hair"])
        rect(d, hx + 10, hy + 1, hx + 11, hy + 6, p["hair"])
        rect(d, hx + 1, hy - 1, hx + 6, hy, p["hair2"])
    elif style == "twin":
        rect(d, hx - 1, hy - 1, hx + 10, hy + 2, p["hair"])
        rect(d, hx - 3, hy + 3, hx - 1, hy + 11, p["hair"])
        rect(d, hx + 10, hy + 3, hx + 12, hy + 11, p["hair"])
        rect(d, hx + 1, hy - 1, hx + 7, hy, p["hair2"])
    elif style == "ponytail":
        rect(d, hx - 1, hy - 1, hx + 10, hy + 2, p["hair"])
        rect(d, hx + 10, hy + 1, hx + 13, hy + 9, p["hair"])
        rect(d, hx + 12, hy + 2, hx + 13, hy + 7, p["accent"])
        rect(d, hx + 1, hy - 1, hx + 7, hy, p["hair2"])
    else:  # short
        rect(d, hx - 1, hy - 1, hx + 10, hy + 1, p["hair"])
        rect(d, hx - 1, hy + 1, hx, hy + 3, p["hair"])
        rect(d, hx + 9, hy + 1, hx + 10, hy + 3, p["hair"])

    # ---- hats / headwear
    hat = spec["hat"]
    if hat == "tophat":
        rect(d, hx - 1, hy - 6, hx + 10, hy - 5, p["hat"])
        rect(d, hx + 1, hy - 11, hx + 8, hy - 6, p["hat"])
        rect(d, hx + 1, hy - 8, hx + 8, hy - 7, p["accent"])
    elif hat == "cap":
        rect(d, hx - 1, hy - 3, hx + 10, hy - 1, p["hat"])
        rect(d, hx - 3, hy - 1, hx + 2, hy, p["hat"])
        rect(d, hx + 4, hy - 3, hx + 6, hy - 2, p["accent"])
    elif hat == "tiara":
        rect(d, hx + 2, hy - 3, hx + 7, hy - 2, p["accent"])
        px(d, hx + 4, hy - 4, p["accent"])
        px(d, hx + 5, hy - 4, p["accent"])
    elif hat == "headband":
        rect(d, hx - 1, hy - 2, hx + 10, hy - 1, p["accent"])
        px(d, hx - 2, hy - 2, p["accent"])
        px(d, hx - 2, hy - 3, p["accent"])

    # ---- face
    ey = hy + 4
    rect(d, hx + 2, ey, hx + 2, ey + 1, p["eye"])
    rect(d, hx + 7, ey, hx + 7, ey + 1, p["eye"])
    rect(d, hx + 4, ey + 4, hx + 5, ey + 4, (214, 138, 122, 255))  # mouth

    # ---- body
    by = hy + 11
    rect(d, hx - 1, by, hx + 9, by + 8, p["cloth"])
    rect(d, hx + 1, by + 1, hx + 6, by + 2, p["accent"])          # collar accent
    rect(d, hx + 3, by + 3, hx + 5, by + 7, p["accent"])          # placket

    # ---- arms: typing drops the hands onto a keyboard, alternating per frame
    arm_y = by + (0 if typing else 2)
    rect(d, hx - 3, arm_y, hx - 1, arm_y + 4, p["cloth"])
    rect(d, hx + 9, arm_y, hx + 11, arm_y + 4, p["cloth"])
    left_up = 0 if frame == 3 else 1
    right_up = 0 if frame == 2 else 1
    rect(d, hx - 3, arm_y + 4 - left_up, hx - 1, arm_y + 5 - left_up, p["skin"])
    rect(d, hx + 9, arm_y + 4 - right_up, hx + 11, arm_y + 5 - right_up, p["skin"])

    # ---- desk + keyboard: only while typing, so the pose reads as work
    if typing:
        desk = (26, 26, 38, 255)
        rect(d, hx - 6, by + 10, hx + 15, by + 10, desk)
        rect(d, hx - 5, by + 11, hx + 14, by + 11, (44, 44, 60, 255))
        for kx in range(hx - 4, hx + 13, 3):
            px(d, kx, by + 11, (140, 168, 255, 255))
        px(d, hx - 2, by + 10, p["accent"])
        px(d, hx + 10, by + 10, p["accent"])

    # ---- rim light: 1px cool edge on the dark silhouette so it reads on navy
    rim = (120, 150, 220, 90)
    for x in range(hx - 3, hx + 12):
        px(d, x, by + 8, rim)
    px(d, hx - 4, by + 2, rim)
    px(d, hx + 12, by + 2, rim)

    return img


def main():
    manifest = []
    for spec in CHARACTERS:
        frames = []
        for frame in range(4):
            img = draw_character(spec, frame)
            name = f"{spec['id']}-{frame}.png"
            img.save(os.path.join(OUT, name))
            frames.append(name)
        manifest.append({"id": spec["id"], "name": spec["name"], "tool": spec["tool"], "frames": frames})
        print(f"  {spec['id']:10s} {spec['tool']:10s} -> {len(frames)} frames")

    import json
    with open(os.path.join(OUT, "crew.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    print(f"\n  wrote {len(manifest) * 4} sprites + crew.json to {os.path.normpath(OUT)}")


if __name__ == "__main__":
    main()