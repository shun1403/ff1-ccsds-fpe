#!/usr/bin/env python3
"""render_oled_preview.py — 펌웨어와 같은 글꼴 표(common/font5x7.h)와 같은 배치(6x8 칸, 21열 x 8줄)로
128x64 화면을 PNG 로 그린다. 글꼴 오타 확인과 화면 미리보기용이며, 측정과는 무관하다.

    python3 render_oled_preview.py out.png "줄1" "줄2" ... (최대 8줄)
"""
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw

FONT_H = Path(__file__).resolve().parent.parent / "common" / "font5x7.h"


def load_font():
    rows = re.findall(r"\{(0x[0-9A-Fa-f]{2}(?:,0x[0-9A-Fa-f]{2}){4})\}", FONT_H.read_text())
    if len(rows) != 95:
        raise SystemExit(f"font5x7.h: expected 95 glyphs, found {len(rows)}")
    return [[int(v, 16) for v in r.split(",")] for r in rows]


def render(lines, scale=5, pad=12):
    font = load_font()
    fb = [[0] * 128 for _ in range(64)]
    for row, text in enumerate(lines[:8]):
        for col, ch in enumerate(text[:21]):
            g = font[ord(ch) - 0x20] if 0x20 <= ord(ch) <= 0x7E else font[ord("?") - 0x20]
            for k, colbits in enumerate(g):
                for bit in range(8):
                    if colbits >> bit & 1:
                        fb[row * 8 + bit][col * 6 + k] = 1
    w, h = 128 * scale + 2 * pad, 64 * scale + 2 * pad
    img = Image.new("RGB", (w, h), (24, 24, 28))
    d = ImageDraw.Draw(img)
    d.rectangle([pad - 2, pad - 2, w - pad + 1, h - pad + 1], fill=(0, 0, 0))
    for y in range(64):
        for x in range(128):
            if fb[y][x]:
                x0, y0 = pad + x * scale, pad + y * scale
                d.rectangle([x0, y0, x0 + scale - 2, y0 + scale - 2], fill=(235, 240, 255))
    return img


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    render(sys.argv[2:]).save(sys.argv[1])
    print("wrote", sys.argv[1])
