#!/usr/bin/env python3
"""Print outlined glyph paths for the wordmark as JSON.

Instantiates the Bricolage Grotesque display font at weight 800, then emits each
glyph's SVG path (font units, y up) and advance width, so the lockup contains no
live text.
Usage: lockup_paths.py <bricolage-grotesque-latin-wght-display.woff2> <text>
"""
import json
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

font = TTFont(sys.argv[1])
font = instancer.instantiateVariableFont(font, {"wght": 800})
glyphs = font.getGlyphSet()
cmap = font.getBestCmap()
upm = font["head"].unitsPerEm

out = {"upm": upm, "capHeight": font["OS/2"].sCapHeight, "glyphs": []}
for ch in sys.argv[2]:
    name = cmap[ord(ch)]
    pen = SVGPathPen(glyphs)
    glyphs[name].draw(pen)
    out["glyphs"].append({"ch": ch, "d": pen.getCommands(), "adv": font["hmtx"][name][0]})
print(json.dumps(out))
