"""PhotoBeam's icon and launch images.

Icon: an iOS 6 era tile that matches the app. A dark brown leather case with a stitched edge holds a brushed
aluminum plate; on the plate sits a photo print with a white border (a sunset over the sea), tilted a little, and
three glowing red-orange "beam" arcs radiate from its top corner like Wi-Fi waves. Rounded corners and the soft
top gloss are baked in (UIPrerenderedIcon = YES; SpringBoard doesn't round /Applications apps).
Launch images: the main screen's empty look (iOS 6 navigation bar, pinstripes, the address card and two empty
cells), with no text and the status bar area left black.

    py -3 tools/make_art.py            app/Resources/Icon.png (57), Icon@2x.png (114), Icon-Small.png (29),
                                       Icon-Small@2x.png (58), Default.png, Default@2x.png, Default-568h@2x.png,
                                       build/icon-preview-512.png
    py -3 tools/make_art.py slopkit    SlopKit/art/png/com.mbucc9000.photobeam_{29,58,57,114,128,32}.png only
"""
import math
import os
import random
import sys

from PIL import Image, ImageChops, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..'))
OUT = os.path.join(ROOT, 'app', 'Resources')
PREVIEW = os.path.join(ROOT, 'build')
BUNDLE_ID = 'com.mbucc9000.photobeam'

S = 512                 # master units
SS = 4                  # supersampling
W = S * SS


def u(v):
    return int(round(v * SS))


def lerp(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(len(a)))


def stops_at(stops, t):
    if t <= stops[0][0]:
        return stops[0][1]
    for i in range(len(stops) - 1):
        t0, c0 = stops[i]
        t1, c1 = stops[i + 1]
        if t <= t1:
            return lerp(c0, c1, (t - t0) / max(1e-9, t1 - t0))
    return stops[-1][1]


def vgrad(w, h, stops, y0=0, y1=None):
    """RGBA image w x h; the stops run from row y0 to row y1 (default: the whole height)."""
    y1 = h if y1 is None else y1
    col = Image.new('RGBA', (1, h))
    col.putdata([stops_at(stops, (y - y0) / max(1, y1 - y0)) for y in range(h)])
    return col.resize((w, h), Image.NEAREST)


def layer(w=W, h=W):
    return Image.new('RGBA', (w, h), (0, 0, 0, 0))


def lmask(w=W, h=W):
    return Image.new('L', (w, h), 0)


def paint(dst, src, mask=None, opacity=1.0):
    """Composites a colour or an RGBA image onto dst in place, through an optional L mask."""
    if isinstance(src, tuple):
        src = Image.new('RGBA', dst.size, src[:3] + (255,))
    else:
        src = src.copy()
    a = src.getchannel('A')
    if mask is not None:
        a = ImageChops.multiply(a, mask)
    if opacity < 1.0:
        a = a.point(lambda v: int(v * opacity + 0.5))
    src.putalpha(a)
    dst.alpha_composite(src)


def blur(im, r):
    return im.filter(ImageFilter.GaussianBlur(r)) if r > 0 else im


def moved(im, dx, dy):
    out = Image.new(im.mode, im.size, 0)
    out.paste(im, (int(round(dx)), int(round(dy))))
    return out


def rr_mask(x, y, w, h, r, size=(W, W)):
    m = Image.new('L', size, 0)
    ImageDraw.Draw(m).rounded_rectangle([u(x), u(y), u(x + w) - 1, u(y + h) - 1], radius=u(r), fill=255)
    return m


def rr_path(x, y, w, h, r, step):
    """Points (px, py, tx, ty) every `step` units along a rounded rectangle, with the unit tangent."""
    segs = []
    # straight sides and quarter arcs, clockwise from the top-left corner's end
    segs.append(('L', (x + r, y), (x + w - r, y)))
    segs.append(('A', (x + w - r, y + r), -90, 0))
    segs.append(('L', (x + w, y + r), (x + w, y + h - r)))
    segs.append(('A', (x + w - r, y + h - r), 0, 90))
    segs.append(('L', (x + w - r, y + h), (x + r, y + h)))
    segs.append(('A', (x + r, y + h - r), 90, 180))
    segs.append(('L', (x, y + h - r), (x, y + r)))
    segs.append(('A', (x + r, y + r), 180, 270))
    lengths = []
    for s in segs:
        if s[0] == 'L':
            lengths.append(math.hypot(s[2][0] - s[1][0], s[2][1] - s[1][1]))
        else:
            lengths.append(math.radians(s[3] - s[2]) * r)
    total = sum(lengths)
    n = max(4, int(round(total / step)))
    pts = []
    for k in range(n):
        d = (k + 0.5) * total / n
        for s, ln in zip(segs, lengths):
            if d <= ln:
                if s[0] == 'L':
                    t = d / ln
                    (ax, ay), (bx, by) = s[1], s[2]
                    pts.append((ax + (bx - ax) * t, ay + (by - ay) * t, (bx - ax) / ln, (by - ay) / ln))
                else:
                    a = math.radians(s[2] + (s[3] - s[2]) * d / ln)
                    cx, cy = s[1]
                    pts.append((cx + r * math.cos(a), cy + r * math.sin(a), -math.sin(a), math.cos(a)))
                break
            d -= ln
    return pts


def noise_l(w, h, seed, lo=0, hi=255):
    rnd = random.Random(seed)
    im = Image.new('L', (w, h))
    im.putdata([rnd.randint(lo, hi) for _ in range(w * h)])
    return im


# ---------------------------------------------------------------------------------------------------------------
# icon

LEATHER = (66, 42, 28)
THREAD = (226, 206, 166)


def leather_texture(w, h):
    path = os.path.join(HERE, 'art', 'leather.png')   # the leather tile the icon's case is cut from
    tile = Image.open(path).convert('RGBA') if os.path.exists(path) else None
    if tile is None:   # a stand-in: brown with a soft pebble grain
        g = noise_l(64, 64, 7).resize((256, 256), Image.BICUBIC).filter(ImageFilter.GaussianBlur(2))
        tile = Image.merge('RGBA', [g.point(lambda v, k=k: int(LEATHER[k] * (0.8 + 0.4 * v / 255))) for k in range(3)] +
                           [Image.new('L', g.size, 255)])
    tile = tile.resize((tile.width * 2, tile.height * 2), Image.BICUBIC)
    out = Image.new('RGBA', (w, h))
    for y in range(0, h, tile.height):
        for x in range(0, w, tile.width):
            out.paste(tile, (x, y))
    return out


def brushed_metal(w, h, seed, stops):
    """Horizontal brushed aluminum: a light-to-dark gradient with fine streaks."""
    base = vgrad(w, h, stops).convert('RGB')
    streak = noise_l(max(8, w // 40), h, seed).resize((w, h), Image.BICUBIC)
    fine = noise_l(max(8, w // 6), h, seed + 1).resize((w, h), Image.BICUBIC)
    n = ImageChops.blend(streak, fine, 0.45).point(lambda v: int(128 + (v - 128) * 0.30))
    out = ImageChops.overlay(base, Image.merge('RGB', [n, n, n]))
    return out.convert('RGBA')


def stitches(img, x, y, w, h, r, step, length, thick, clip):
    """A row of thread stitches along a rounded rectangle (units), with the holes and a shadow under them."""
    thread = lmask()
    holes = lmask()
    dt, dh = ImageDraw.Draw(thread), ImageDraw.Draw(holes)
    for px, py, tx, ty in rr_path(x, y, w, h, r, step):
        ax, ay = px - tx * length / 2, py - ty * length / 2
        bx, by = px + tx * length / 2, py + ty * length / 2
        dt.line([(u(ax), u(ay)), (u(bx), u(by))], fill=255, width=u(thick))
        for ex, ey in ((ax, ay), (bx, by)):
            dh.ellipse([u(ex - thick * 0.62), u(ey - thick * 0.62), u(ex + thick * 0.62), u(ey + thick * 0.62)],
                       fill=255)
    paint(img, (0, 0, 0), ImageChops.multiply(blur(holes, u(0.6)), clip), 0.55)
    paint(img, (0, 0, 0), ImageChops.multiply(blur(moved(thread, 0, u(1.6)), u(1.2)), clip), 0.65)
    paint(img, THREAD, ImageChops.multiply(thread, clip))
    # a little roundness on each stitch: lighter on top
    top = ImageChops.subtract(thread, moved(thread, 0, u(thick * 0.45)))
    paint(img, (255, 250, 236), ImageChops.multiply(blur(top, u(0.5)), clip), 0.55)


def screw(img, cx, cy, r, angle):
    m = lmask()
    ImageDraw.Draw(m).ellipse([u(cx - r), u(cy - r), u(cx + r), u(cy + r)], fill=255)
    paint(img, (0, 0, 0), blur(moved(m, 0, u(1.2)), u(1.2)), 0.45)
    paint(img, vgrad(W, W, [(0, (238, 240, 242, 255)), (1, (128, 132, 138, 255))], u(cy - r), u(cy + r)), m)
    rim = ImageChops.subtract(m, moved(m, 0, u(1.2)))
    paint(img, (255, 255, 255), rim, 0.6)
    slot = lmask()
    a = math.radians(angle)
    dx, dy = math.cos(a) * r * 0.78, math.sin(a) * r * 0.78
    ImageDraw.Draw(slot).line([(u(cx - dx), u(cy - dy)), (u(cx + dx), u(cy + dy))], fill=255, width=u(r * 0.34))
    paint(img, (255, 255, 255), moved(slot, 0, u(0.8)), 0.5)
    paint(img, (60, 62, 66), slot, 0.9)


def sunset(w, h):
    """The picture on the print: a sunset over the sea, with hills and a few clouds (w x h master pixels)."""
    hz = int(h * 0.62)
    pic = vgrad(w, h, [(0, (38, 34, 98, 255)), (0.30, (112, 50, 124, 255)), (0.62, (226, 88, 70, 255)),
                       (0.86, (252, 156, 70, 255)), (1.0, (255, 212, 122, 255))], 0, hz)
    # the sun and its glow
    sx, sy, sr = w * 0.60, hz, h * 0.15
    glow = Image.new('L', (w, h), 0)
    ImageDraw.Draw(glow).ellipse([sx - sr * 3.2, sy - sr * 2.6, sx + sr * 3.2, sy + sr * 2.6], fill=255)
    paint(pic, (255, 196, 110), blur(glow, sr * 1.4), 0.75)
    disc = Image.new('L', (w, h), 0)
    ImageDraw.Draw(disc).ellipse([sx - sr, sy - sr, sx + sr, sy + sr], fill=255)
    paint(pic, (255, 246, 206), disc)
    # thin clouds across the sky
    clouds = Image.new('L', (w, h), 0)
    dc = ImageDraw.Draw(clouds)
    for cx, cy, cw, ch in ((0.30, 0.24, 0.36, 0.035), (0.70, 0.34, 0.42, 0.03), (0.22, 0.44, 0.30, 0.025)):
        dc.ellipse([w * (cx - cw), h * (cy - ch), w * (cx + cw), h * (cy + ch)], fill=255)
    paint(pic, (255, 176, 150), blur(clouds, h * 0.012), 0.55)
    # the sea, darker toward the bottom, with the sun's reflection
    sea = vgrad(w, h, [(0, (150, 70, 96, 255)), (0.35, (78, 40, 84, 255)), (1, (30, 22, 56, 255))], hz, h)
    seam = Image.new('L', (w, h), 0)
    ImageDraw.Draw(seam).rectangle([0, hz, w, h], fill=255)
    paint(pic, sea, seam)
    refl = Image.new('L', (w, h), 0)
    dr = ImageDraw.Draw(refl)
    rnd = random.Random(3)
    rows = 7
    for i in range(rows):
        t = i / (rows - 1)
        yy = hz + (h - hz) * (0.10 + 0.80 * t)
        half = sr * (1.15 - 0.6 * t) * rnd.uniform(0.75, 1.1)
        off = sr * rnd.uniform(-0.12, 0.12)
        th = h * (0.009 + 0.006 * t)
        dr.rounded_rectangle([sx + off - half, yy - th, sx + off + half, yy + th], radius=th,
                             fill=int(255 * (1 - 0.5 * t)))
    paint(pic, (255, 214, 140), blur(refl, h * 0.012), 0.85)
    # hills on both sides, in front of the horizon
    hills = Image.new('L', (w, h), 0)
    dh = ImageDraw.Draw(hills)
    dh.polygon([(0, hz - h * 0.20), (w * 0.10, hz - h * 0.26), (w * 0.22, hz - h * 0.16), (w * 0.34, hz - h * 0.06),
                (w * 0.44, hz + h * 0.02), (w * 0.44, hz + h * 0.06), (0, hz + h * 0.10)], fill=255)
    dh.polygon([(w, hz - h * 0.10), (w * 0.88, hz - h * 0.08), (w * 0.80, hz - h * 0.02), (w * 0.76, hz + h * 0.03),
                (w, hz + h * 0.04)], fill=255)
    paint(pic, (54, 28, 64), hills)
    # a soft vignette like a real print
    vig = Image.new('L', (w, h), 0)
    ImageDraw.Draw(vig).rectangle([0, 0, w, h], outline=255, width=int(h * 0.08))
    paint(pic, (20, 10, 30), blur(vig, h * 0.08), 0.35)
    return pic


def photo_print(pw, ph, border):
    """A photo print (pw x ph units) with a white border, unrotated, in master pixels."""
    w, h, b = u(pw), u(ph), u(border)
    card = vgrad(w, h, [(0, (252, 252, 249, 255)), (1, (232, 231, 226, 255))])
    pic = sunset(w - 2 * b, h - 2 * b)
    card.paste(pic, (b, b))
    d = ImageDraw.Draw(card)
    d.rectangle([b - 1, b - 1, w - b, h - b], outline=(120, 110, 110, 90), width=max(1, u(0.6)))
    # a gloss across the print
    gl = Image.new('L', (w, h), 0)
    ImageDraw.Draw(gl).polygon([(0, 0), (w * 0.62, 0), (w * 0.34, h), (0, h)], fill=255)
    gl = ImageChops.multiply(gl, vgrad(w, h, [(0, (0, 0, 0, 255)), (1, (0, 0, 0, 0))]).getchannel('A'))
    white = Image.new('RGBA', (w, h), (255, 255, 255, 255))
    white.putalpha(gl.point(lambda v: int(v * 0.16)))
    card.alpha_composite(white)
    return card


def arc_mask(cx, cy, r, thick, a0, a1):
    """A thick arc (units, PIL angles: 0 = 3 o'clock, clockwise) with round ends."""
    m = lmask()
    d = ImageDraw.Draw(m)
    ro, ri = r + thick / 2, r - thick / 2
    d.pieslice([u(cx - ro), u(cy - ro), u(cx + ro), u(cy + ro)], a0, a1, fill=255)
    d.pieslice([u(cx - ri), u(cy - ri), u(cx + ri), u(cy + ri)], a0 - 1, a1 + 1, fill=0)
    for a in (a0, a1):
        ex, ey = cx + r * math.cos(math.radians(a)), cy + r * math.sin(math.radians(a))
        d.ellipse([u(ex - thick / 2), u(ey - thick / 2), u(ex + thick / 2), u(ey + thick / 2)], fill=255)
    return m


def beams(img, cx, cy, clip):
    """Three glowing red-orange arcs, like the ON AIR lamp, radiating up and to the right from (cx, cy)."""
    mask = lmask()
    for r, thick in ((46, 30), (94, 30), (142, 30)):
        mask = ImageChops.lighter(mask, arc_mask(cx, cy, r, thick, -82, -8))
    mask = ImageChops.multiply(mask, clip)
    paint(img, (255, 84, 30), blur(mask, u(14)), 0.55)                           # glow on the plate
    paint(img, (60, 8, 0), blur(moved(mask, u(1), u(5)), u(4)), 0.55)            # drop shadow
    body = vgrad(W, W, [(0, (255, 132, 70, 255)), (1, (198, 36, 18, 255))], u(cy - 200), u(cy + 10))
    paint(img, body, mask)
    # a darker rim and a glossy highlight along the top of each arc, like red glass
    inner = blur(mask, u(3)).point(lambda v: 255 if v > 200 else 0)
    paint(img, (120, 14, 6), ImageChops.subtract(mask, inner), 0.55)
    top = ImageChops.subtract(inner, moved(inner, u(-2), u(9)))
    paint(img, (255, 236, 200), blur(top, u(2.2)), 0.75)
    core = blur(inner, u(6)).point(lambda v: 255 if v > 250 else 0)     # the middle of each arc glows warmer
    paint(img, (255, 170, 110), blur(core, u(5)), 0.35)


def icon_master():
    radius = S * 10 / 57
    tile = rr_mask(0, 0, S, S, radius)
    c = layer()
    # the leather case, darker toward the edges and the bottom
    paint(c, leather_texture(W, W), tile)
    paint(c, vgrad(W, W, [(0, (255, 255, 255, 26)), (0.45, (0, 0, 0, 0)), (1, (0, 0, 0, 110))]), tile)
    edge = ImageChops.subtract(tile, blur(rr_mask(10, 10, S - 20, S - 20, radius - 10), u(10)))
    paint(c, (0, 0, 0), edge, 0.45)
    stitches(c, 17, 17, S - 34, S - 34, radius - 15, 15.5, 9.5, 4.2, tile)
    # the brushed aluminum plate set into it
    px, py, pw, ph, pr = 35, 35, S - 70, S - 70, radius - 33
    plate = rr_mask(px, py, pw, ph, pr)
    paint(c, (0, 0, 0), blur(moved(plate, 0, u(6)), u(7)), 0.75)
    paint(c, (0, 0, 0), plate)
    inner = rr_mask(px + 2, py + 2, pw - 4, ph - 4, pr - 2)
    metal = brushed_metal(W, W, 11, [(0, (236, 238, 240, 255)), (0.5, (204, 207, 211, 255)),
                                     (1, (166, 170, 176, 255))])
    paint(c, metal, inner)
    paint(c, (255, 255, 255), ImageChops.subtract(inner, moved(inner, 0, u(2.5))), 0.9)    # lit top edge
    paint(c, (0, 0, 0), ImageChops.subtract(inner, moved(inner, 0, u(-2.5))), 0.25)       # shaded bottom edge
    for sx, sy, a in ((px + 20, py + 20, 30), (px + pw - 20, py + 20, -20), (px + 20, py + ph - 20, 70),
                      (px + pw - 20, py + ph - 20, 10)):
        screw(c, sx, sy, 8.5, a)
    # the photo print, tilted, with a soft shadow on the metal
    card_w, card_h = 252, 190
    card = photo_print(card_w, card_h, 13)
    rot = card.convert('RGBa').rotate(9, resample=Image.BICUBIC, expand=True).convert('RGBA')
    cx, cy = 190, 322
    ox, oy = u(cx) - rot.width // 2, u(cy) - rot.height // 2
    sh = lmask()
    sh.paste(rot.getchannel('A'), (ox, oy))
    paint(c, (20, 22, 28), ImageChops.multiply(blur(moved(sh, u(3), u(9)), u(9)), inner), 0.6)
    paint(c, (20, 22, 28), ImageChops.multiply(blur(moved(sh, 0, u(2)), u(2)), inner), 0.35)
    pl = layer()
    pl.paste(rot, (ox, oy))
    c.alpha_composite(pl)
    # the beam, from the print's top right corner
    a = math.radians(9)
    hx, hy = card_w / 2 - 5, -card_h / 2 + 5
    bx, by = cx + hx * math.cos(a) + hy * math.sin(a), cy - hx * math.sin(a) + hy * math.cos(a)
    beams(c, bx, by, inner)
    # the gloss: a soft light over the top
    g = lmask()
    ImageDraw.Draw(g).ellipse([u(-150), u(-420), u(S + 150), u(236)], fill=255)
    g = ImageChops.multiply(blur(g, u(5)), vgrad(W, W, [(0, (0, 0, 0, 96)), (1, (0, 0, 0, 18))], 0,
                                                    u(236)).getchannel('A'))
    paint(c, (255, 255, 255), ImageChops.multiply(g, tile))
    # keep everything inside the rounded tile (a straight alpha cut, so the corner pixels keep their colour)
    c.putalpha(ImageChops.multiply(c.getchannel('A'), tile))
    return c


def icon_sizes(master):
    """The master reduced to S x S on premultiplied pixels (no dark fringe at the rounded corners)."""
    return master.convert('RGBa').resize((S, S), Image.LANCZOS).convert('RGBA')


def icon_at(m512, size):
    return m512.convert('RGBa').resize((size, size), Image.LANCZOS).convert('RGBA')


# ---------------------------------------------------------------------------------------------------------------
# launch images: the empty main screen (DESIGN.md section 6 positions, the way PBMainViewController lays it out)

STATUS_PT = 20
VIGNETTE = [(0.0, 0.0), (0.45, 0.0), (0.75, 0.18), (1.0, 0.55)]   # SHARED with PBSkin.m PBLeatherBackground


def pinstripes(w, h):
    """The iOS 6 grouped-table background: fine vertical stripes on blue-gray (at @2x)."""
    img = Image.new('RGBA', (w, h), (197, 204, 212, 255))
    d = ImageDraw.Draw(img)
    for x in range(0, w, 14):
        d.rectangle([x + 8, 0, x + 13, h - 1], fill=(203, 210, 217, 255))
    return img


def rounded_card(img, x_pt, y_pt, w_pt, h_pt, r_pt=10):
    """A white grouped cell (light edge underneath, faint border), drawn at @2x."""
    x, y, w, h, r = (int(round(v * 2)) for v in (x_pt, y_pt, w_pt, h_pt, r_pt))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([x, y + 2, x + w - 1, y + h + 1], r, fill=(255, 255, 255, 200))
    d.rounded_rectangle([x, y, x + w - 1, y + h - 1], r, fill=(255, 255, 255, 255), outline=(171, 175, 181, 255),
                        width=2)


def launch_2x(h_pt):
    """The launch image for a 320 x h_pt screen at @2x: the main screen's empty look (status bar black, the
    default iOS 6 navigation bar with no title, the address card and the Sharing and Recent cells, no text)."""
    w_pt = 320
    img = Image.new('RGBA', (w_pt * 2, h_pt * 2), (0, 0, 0, 255))
    top = STATUS_PT + 44
    img.alpha_composite(pinstripes(w_pt * 2, (h_pt - top) * 2), (0, top * 2))
    bar = vgrad(w_pt * 2, 88, [(0.0, (176, 188, 205, 255)), (0.5, (139, 156, 182, 255)), (1.0, (109, 132, 162, 255))])
    d = ImageDraw.Draw(bar)
    d.line([0, 0, w_pt * 2, 0], fill=(205, 213, 223, 255), width=2)
    d.line([0, 86, w_pt * 2, 86], fill=(47, 54, 66, 255), width=2)
    img.alpha_composite(bar, (0, STATUS_PT * 2))
    rounded_card(img, 10, top + 18, 300, 106)
    rounded_card(img, 10, top + 128 + 10, 300, 44)
    rounded_card(img, 10, top + 128 + 10 + 44 + 36 + 38, 300, 44)
    ImageDraw.Draw(img).rectangle([0, 0, w_pt * 2 - 1, STATUS_PT * 2 - 1], fill=(0, 0, 0, 255))
    return img.convert('RGB')


def main():
    if sys.argv[1:] not in ([], ['slopkit']):
        sys.exit(__doc__)
    m = icon_sizes(icon_master())
    if sys.argv[1:] == ['slopkit']:
        root = HERE
        while not os.path.isdir(os.path.join(root, 'SlopKit')) and os.path.dirname(root) != root:
            root = os.path.dirname(root)
        art = os.path.join(root, 'SlopKit', 'art', 'png')
        if not os.path.isdir(art):
            sys.exit('SlopKit/art/png not found above ' + HERE)
        for size in (29, 58, 57, 114, 128, 32):
            icon_at(m, size).save(os.path.join(art, f'{BUNDLE_ID}_{size}.png'), optimize=True)
        print('slopkit art written to', os.path.normpath(art))
        return
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(PREVIEW, exist_ok=True)
    m.save(os.path.join(PREVIEW, 'icon-preview-512.png'), optimize=True)
    for size, name in ((57, 'Icon.png'), (114, 'Icon@2x.png'), (29, 'Icon-Small.png'), (58, 'Icon-Small@2x.png')):
        icon_at(m, size).save(os.path.join(OUT, name), optimize=True)
    tall = launch_2x(568)
    tall.save(os.path.join(OUT, 'Default-568h@2x.png'), optimize=True)
    short = launch_2x(480)
    short.save(os.path.join(OUT, 'Default@2x.png'), optimize=True)
    small = short.resize((320, 480), Image.LANCZOS)
    ImageDraw.Draw(small).rectangle([0, 0, 319, STATUS_PT - 1], fill=(0, 0, 0))   # no filter ringing in the bar
    small.save(os.path.join(OUT, 'Default.png'), optimize=True)
    print('icons + launch images written')


if __name__ == '__main__':
    main()
