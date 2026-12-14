#!/usr/bin/env python3
"""Generate the LanDrop app icon (writes into <repo>/assets/; dark-cyan, two transfer arrows).

Outputs landrop.png (512x512), landrop.ico (16/32/48/64/128/256 PNG-encoded layers,
each rendered natively at its size) and landrop.icns (for the macOS app bundle).
Requires Pillow (build-time only)."""
import io, os, struct, sys
from PIL import Image, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))   # <repo>
OUT = os.path.join(ROOT, "assets")
os.makedirs(OUT, exist_ok=True)
SS = 4  # supersampling


def render(size):
    S = size * SS
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # background: rounded square with vertical dark-navy gradient
    bg = Image.new("RGBA", (S, S))
    px = bg.load()
    top, bot = (16, 30, 48), (7, 12, 22)
    for y in range(S):
        t = y / (S - 1)
        c = tuple(int(top[i] + (bot[i] - top[i]) * t) for i in range(3)) + (255,)
        for x in range(S):
            px[x, y] = c
    mask = Image.new("L", (S, S), 0)
    r = int(S * 0.22)
    pad = int(S * 0.03)
    ImageDraw.Draw(mask).rounded_rectangle([pad, pad, S - pad - 1, S - pad - 1], r, fill=255)
    img.paste(bg, (0, 0), mask)
    # inner cyan rim
    rim = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(rim).rounded_rectangle([pad, pad, S - pad - 1, S - pad - 1], r,
                                          outline=(34, 211, 238, 200), width=max(1, int(S * 0.018)))
    img = Image.alpha_composite(img, rim)

    # arrows (right arrow on top, left arrow below); bolder at tiny sizes
    thick = 0.105 if size >= 48 else 0.15
    cyan = (34, 211, 238, 255)
    light = (150, 240, 255, 255)

    def arrow(y_c, direction, color):
        x0, x1 = 0.21, 0.79
        head = 0.20
        th = thick
        L = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        d = ImageDraw.Draw(L)
        if direction > 0:
            sx, ex = x0, x1
            d.rectangle([sx * S, (y_c - th / 2) * S, (ex - head * 0.6) * S, (y_c + th / 2) * S], fill=color)
            d.polygon([(ex * S, y_c * S), ((ex - head) * S, (y_c - head * 0.95) * S),
                       ((ex - head) * S, (y_c + head * 0.95) * S)], fill=color)
        else:
            sx, ex = x1, x0
            d.rectangle([(ex + head * 0.6) * S, (y_c - th / 2) * S, sx * S, (y_c + th / 2) * S], fill=color)
            d.polygon([(ex * S, y_c * S), ((ex + head) * S, (y_c - head * 0.95) * S),
                       ((ex + head) * S, (y_c + head * 0.95) * S)], fill=color)
        return L

    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    a1, a2 = arrow(0.36, 1, cyan), arrow(0.64, -1, light)
    for a in (a1, a2):
        glow = Image.alpha_composite(glow, a)
    if size >= 32:
        g = glow.filter(ImageFilter.GaussianBlur(S * 0.03))
        img = Image.alpha_composite(img, g)
    img = Image.alpha_composite(img, a1)
    img = Image.alpha_composite(img, a2)
    return img.resize((size, size), Image.LANCZOS)


def png_bytes(im):
    b = io.BytesIO()
    im.save(b, "PNG", optimize=True)
    return b.getvalue()


def dib_bytes(im):
    """32-bit BGRA DIB (BITMAPINFOHEADER, bottom-up) + 1-bit AND mask: the classic ICO layer format."""
    w, h = im.size
    px = im.convert("RGBA").load()
    xor = bytearray()
    for y in range(h - 1, -1, -1):
        for x in range(w):
            r, g, b, a = px[x, y]
            xor += bytes((b, g, r, a))
    row = ((w + 31) // 32) * 4
    andmask = bytes(row * h)  # alpha channel does the masking
    hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, len(xor) + len(andmask), 0, 0, 0, 0)
    return hdr + bytes(xor) + andmask


def write_ico(path, sizes):
    """Layers below 256px are BMP/DIB (maximum compatibility with Windows + PyInstaller); 256px is PNG."""
    blobs = [(s, png_bytes(render(s)) if s >= 256 else dib_bytes(render(s))) for s in sizes]
    head = struct.pack("<HHH", 0, 1, len(blobs))
    off = 6 + 16 * len(blobs)
    entries, data = b"", b""
    for s, blob in blobs:
        entries += struct.pack("<BBBBHHII", 0 if s >= 256 else s, 0 if s >= 256 else s, 0, 0, 1, 32,
                               len(blob), off + len(data))
        data += blob
    with open(path, "wb") as f:
        f.write(head + entries + data)


def write_icns(path):
    types = [(b"icp4", 16), (b"icp5", 32), (b"icp6", 64), (b"ic07", 128), (b"ic08", 256),
             (b"ic09", 512), (b"ic10", 1024)]
    body = b""
    for code, s in types:
        blob = png_bytes(render(s))
        body += code + struct.pack(">I", len(blob) + 8) + blob
    with open(path, "wb") as f:
        f.write(b"icns" + struct.pack(">I", len(body) + 8) + body)


if __name__ == "__main__":
    render(512).save(os.path.join(OUT, "landrop.png"), optimize=True)
    write_ico(os.path.join(OUT, "landrop.ico"), [16, 32, 48, 64, 128, 256])
    write_icns(os.path.join(OUT, "landrop.icns"))
    print("icons written to", OUT)
