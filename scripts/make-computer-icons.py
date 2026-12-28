"""Makes the computer icons in crates/vfs/assets/computers/ (ADR 0112).

Run with Python 3 and Pillow, from anywhere:

    python engine/scripts/make-computer-icons.py [FOLDER FOR THE APPS' PNGs]...

Line drawings in the colours of Hopdir's logo, without the logo of any company:
`pc` (a monitor), `laptop`, `mini` (a small box), `server` (a rack), `penguin`, and
`unknown`, a grey monitor. For each: `.ico` for Explorer, `.icns` for Finder and `.png` for Linux
file managers. A folder given as an argument (the assets of the
desktop, phone and TV apps) gets 192-pixel PNGs.

Everything is drawn here with lines, 8 times larger and scaled down. In small
sizes the straight lines are moved to whole pixels, so they stay sharp.
"""

import io
import re
import struct
import sys
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "crates" / "vfs" / "assets" / "computers"
SCALE = 8
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
# Type and pixels of the PNG images in an .icns file.
ICNS = ((b"icp4", 16), (b"icp5", 32), (b"ic11", 32), (b"ic12", 64),
        (b"ic07", 128), (b"ic13", 256), (b"ic08", 256), (b"ic09", 512))

# From the top left to the bottom right, as the arrow in the logo.
FROM, TO = (0x7C, 0x5C, 0xFF), (0x22, 0xD3, 0xEE)
GREY = (0x8E, 0x97, 0xA6)

# The penguin, in a 96 x 96 square: the two sides, the line between the feet,
# and the feet.
PENGUIN = (
    "M48 9C36 9 31 17 31 27C31 37 28 42 23 50C18 58 16 66 17 73",
    "M48 9C60 9 65 17 65 27C65 37 68 42 73 50C78 58 80 66 79 73",
    "M37 85C44 85 52 85 59 85",
    "M35 86C27 90 15 87 14 80C13 72 24 68 30 74C34 78 38 82 35 86",
    "M61 86C69 90 81 87 82 80C83 72 72 68 66 74C62 78 58 82 61 86",
)


def curve(path: str) -> list[tuple[float, float]]:
    """The points of an SVG path of one absolute M and then C."""
    points = []
    for cmd, args in re.findall(r"([MC])([^MC]*)", path):
        n = [float(x) for x in args.split()]
        if cmd == "M":
            points = [(n[0], n[1])]
            continue
        (x0, y0), (x1, y1, x2, y2, x3, y3) = points[-1], n
        for i in range(1, 33):
            t = i / 32
            a, b, c, d = (1 - t) ** 3, 3 * t * (1 - t) ** 2, 3 * t * t * (1 - t), t ** 3
            points.append((a * x0 + b * x1 + c * x2 + d * x3, a * y0 + b * y1 + c * y2 + d * y3))
    return points


class Pen:
    """Draws in a 96 x 96 square on the enlarged mask of a `px` icon."""

    def __init__(self, px: int) -> None:
        self.px = px
        self.k = px * SCALE / 96
        self.mask = Image.new("L", (px * SCALE, px * SCALE), 0)
        self.d = ImageDraw.Draw(self.mask)

    def at(self, v: float) -> float:
        """`v`, on a whole pixel when small."""
        return round(v * self.px / 96) * SCALE if self.px <= 48 else v * self.k

    def width(self, v: float) -> float:
        return max(1, round(v * self.px / 96)) * SCALE if self.px <= 48 else v * self.k

    def frame(self, x0: float, y0: float, x1: float, y1: float, radius: float) -> None:
        """A rounded rectangle, by its outer edges."""
        w, r = self.width(6.5), radius * self.k
        a, b, c, d = self.at(x0), self.at(y0), self.at(x1), self.at(y1)
        self.d.rounded_rectangle((a, b, c - 1, d - 1), radius=r, fill=255)
        self.d.rounded_rectangle((a + w, b + w, c - w - 1, d - w - 1), radius=max(0, r - w), fill=0)

    def bar(self, x0: float, y0: float, x1: float, thick: float) -> None:
        """A flat line with round ends, by its outer edges."""
        h, y = self.width(thick), self.at(y0)
        self.d.rounded_rectangle((self.at(x0), y, self.at(x1) - 1, y + h - 1), radius=h / 2, fill=255)

    def post(self, y0: float, y1: float) -> None:
        """An upright line in the middle."""
        w = self.width(6.5)
        if self.px <= 48 and (self.px - w / SCALE) % 2:  # keeps it in the middle
            w += SCALE
        x = (self.px * SCALE - w) / 2
        self.d.rectangle((x, self.at(y0), x + w - 1, self.at(y1) - 1), fill=255)

    def dot(self, x: float, y: float, radius: float) -> None:
        if self.px <= 24:  # one or two whole pixels
            side = max(1, round(1.6 * radius * self.px / 96)) * SCALE
            a, b = (int(v * self.px / 96) * SCALE for v in (x, y))
            self.d.rectangle((a, b, a + side - 1, b + side - 1), fill=255)
            return
        x, y, r = x * self.k, y * self.k, radius * self.k
        self.d.ellipse((x - r, y - r, x + r, y + r), fill=255)

    def line(self, points: list[tuple[float, float]], thick: float) -> None:
        r = max(thick * self.k, SCALE * 1.2) / 2
        at = [(x * self.k, y * self.k) for x, y in points]
        self.d.line(at, fill=255, width=round(2 * r))
        for x, y in at:
            self.d.ellipse((x - r, y - r, x + r, y + r), fill=255)


def monitor(p: Pen) -> None:
    p.post(68, 84)
    p.frame(4, 9, 92, 71, 12)
    p.bar(27, 82, 69, 6.5)


def laptop(p: Pen) -> None:
    p.frame(14, 14, 82, 66, 11)
    p.bar(2, 72, 94, 8)


def mini(p: Pen) -> None:
    p.frame(3, 27, 93, 73, 15)
    for x0, x1 in ((21, 33), (40, 52)):
        p.bar(x0, 47, x1, 6)
    p.dot(73, 50, 4.5)
    p.bar(26, 78, 70, 5.5)


def rack(p: Pen) -> None:
    p.frame(14, 5, 82, 91, 11)
    for y in (31.5, 58):
        p.bar(16, y, 80, 6.5)
    for y in (21.5, 48, 74.5):
        p.dot(32, y, 4.2)
        if p.px >= 24:
            p.bar(47, y - 2.5, 66, 5)


def penguin(p: Pen) -> None:
    for i, path in enumerate(PENGUIN):
        p.line(curve(path), 6.5 if i < 3 else 6)
    if p.px >= 24:
        for x in (42, 54):
            r = 3.6 * p.k
            p.d.ellipse((x * p.k - r, 25 * p.k - r, x * p.k + r, 25 * p.k + r), fill=255)
    p.d.polygon([(x * p.k, y * p.k) for x, y in ((38.5, 32.5), (57.5, 32.5), (48, 43.5))], fill=255)


KINDS = {
    "pc": monitor,
    "laptop": laptop,
    "mini": mini,
    "server": rack,
    "penguin": penguin,
    "unknown": monitor,
}


def colours(px: int) -> Image.Image:
    """FROM to TO across a square of `px`."""
    im = Image.new("RGBA", (px, px))
    for y in range(px):
        for x in range(px):
            # How far along the line from (10, 20) to (86, 76) of 96.
            a, b = (x + 0.5) * 96 / px - 10, (y + 0.5) * 96 / px - 20
            t = ((a * 76 + b * 56) / (76 ** 2 + 56 ** 2) - 0.1) / 0.85
            t = min(1, max(0, t))
            im.putpixel((x, y), tuple(round(f + (g - f) * t) for f, g in zip(FROM, TO)) + (255,))
    return im


def icon(kind: str, px: int) -> Image.Image:
    pen = Pen(px)
    KINDS[kind](pen)
    im = Image.new("RGBA", (px, px), GREY) if kind == "unknown" else colours(px)
    im.putalpha(pen.mask.resize((px, px), Image.BOX if px <= 48 else Image.LANCZOS))
    return im


def png(im: Image.Image) -> bytes:
    b = io.BytesIO()
    im.save(b, "PNG", optimize=True)
    return b.getvalue()


def ico(images: list[bytes]) -> bytes:
    head = struct.pack("<HHH", 0, 1, len(images))
    at = len(head) + 16 * len(images)
    for px, data in zip(ICO_SIZES, images, strict=True):
        head += struct.pack("<BBBBHHII", px % 256, px % 256, 0, 0, 1, 32, len(data), at)
        at += len(data)
    return head + b"".join(images)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for kind in KINDS:
        made = {px: png(icon(kind, px)) for px in {*ICO_SIZES, *(px for _, px in ICNS), 192}}
        (OUT / f"{kind}.ico").write_bytes(ico([made[px] for px in ICO_SIZES]))
        parts = b"".join(t + struct.pack(">I", len(made[px]) + 8) + made[px] for t, px in ICNS)
        (OUT / f"{kind}.icns").write_bytes(b"icns" + struct.pack(">I", len(parts) + 8) + parts)
        (OUT / f"{kind}.png").write_bytes(made[256])
        for folder in map(Path, sys.argv[1:]):
            folder.mkdir(parents=True, exist_ok=True)
            (folder / f"computer-{kind}.png").write_bytes(made[192])


if __name__ == "__main__":
    main()
