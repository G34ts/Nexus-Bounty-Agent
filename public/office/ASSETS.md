# Office assets

Everything in this directory is either generated here or copied from a
permissively licensed source, so the provenance is auditable.

## Characters — generated

`characters/char_0.png` … `char_4.png` are produced by
`scripts/make-uma-sprites.py`. They are original designs built from
primitives (palette + silhouette): no ripped game art, no traced assets.

The five follow the operator's roster choice — Oguri Cap, Air Groove, Maruzensky,
Daiwa Scarlet and Agnes Tachyon — drawn as original chibi pixel sprites in one
shared style: oversized head, horse ears, uniform, single-pixel outline, flat cel
shading. Palette, hair silhouette and accessories are per character.

Cell layout (the renderer indexes it directly):

    44 x 60 px cells = 40 x 56 art + a 2px transparent pad
    7 columns x 3 rows -> 308 x 180 px sheet
    rows: 0 = down, 1 = up, 2 = side   (left is the mirrored side row)
    cols: 0-2 walk, 3-4 typing (seated), 5-6 idle

Regenerate with:

    python scripts/make-uma-sprites.py            # the five sheets
    python scripts/make-uma-sprites.py --sheet    # + contact sheet in logs/

## Furniture, floors, walls — copied

`furniture/`, `floors/`, `walls/` come from **Pixel Agents**
(<https://github.com/pixel-agents-hq/pixel-agents>), MIT License, from
`webview-ui/public/assets/`. Only the subset the office uses is vendored:
DESK, PC, CUSHIONED_CHAIR, PLANT, LARGE_PLANT, CLOCK, BOOKSHELF, WHITEBOARD,
BIN, COFFEE_TABLE, nine floor tiles and one wall tile.

The furniture manifests are kept verbatim so the upstream format stays intact
(`type: asset` or `type: group` with rotation/state/animation members).

## Renderer

`office-renderer.js` is a small canvas renderer written for this console. It
reads the same sprite layout as upstream but does not depend on the Pixel
Agents server, its hooks or its WebSocket protocol — the office here is driven by
the scan pipeline's own `stage-state` frames.

## Burp tool names

The MCP tool names used by `lib/burp.js` are verified against
**PortSwigger/mcp-server** (GPL-3.0, the Burp MCP Server extension). Names are
derived in `tools/McpTool.kt` as
`I::class.simpleName.toLowerSnakeCase()`, so `SendToIntruder` is
`send_to_intruder` and `GetProxyHttpHistory` is `get_proxy_http_history`.

The extension must be installed in Burp (BApp Store → MCP Server) and its SSE
server enabled, default `http://127.0.0.1:9876`.
