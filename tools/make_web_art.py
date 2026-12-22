#!/usr/bin/env python3
"""Generates the icons the PhotoBeam web portal uses (Pillow only, deterministic). The page uses no textures.

Writes into app/Resources/web/:
  favicon.png            32 x 32 page icon
  apple-touch-icon.png   180 x 180 icon

Run: py -3 tools/make_web_art.py
"""
import os

from PIL import Image, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'app', 'Resources', 'web')


def save(img, name, **kw):
    path = os.path.join(OUT, name)
    img.save(path, optimize=True, **kw)
    print('%-22s %6d bytes' % (name, os.path.getsize(path)))


def rounded_mask(size, radius):
    m = Image.new('L', (size, size), 0)
    ImageDraw.Draw(m).rounded_rectangle((0, 0, size - 1, size - 1), radius=radius, fill=255)
    return m


def vertical_gradient(size, top, bottom):
    g = Image.new('RGB', (1, 256))
    for y in range(256):
        t = y / 255.0
        g.putpixel((0, y), tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)))
    return g.resize(size, Image.BILINEAR)


def icon(size):
    s = 4 * size  # draw big, then downsample
    radius = int(s * 0.225)
    base = vertical_gradient((s, s), (122, 190, 247), (22, 92, 186))
    img = Image.new('RGBA', (s, s), (0, 0, 0, 0))
    img.paste(base, (0, 0), rounded_mask(s, radius))
    d = ImageDraw.Draw(img)

    # beam of light fanning up from the bottom
    beam = Image.new('L', (s, s), 0)
    ImageDraw.Draw(beam).polygon([(s * 0.42, s), (s * 0.58, s), (s * 0.95, s * 0.05), (s * 0.05, s * 0.05)], fill=70)
    beam = beam.filter(ImageFilter.GaussianBlur(s * 0.03))
    white = Image.new('RGBA', (s, s), (255, 255, 255, 255))
    clip = Image.new('L', (s, s), 0)
    clip.paste(beam, (0, 0), rounded_mask(s, radius))
    img = Image.composite(white, img, clip)
    d = ImageDraw.Draw(img)

    # the slide mount, slightly tilted
    m = int(s * 0.62)
    mount = Image.new('RGBA', (m, m), (0, 0, 0, 0))
    md = ImageDraw.Draw(mount)
    md.rounded_rectangle((0, 0, m - 1, m - 1), radius=int(m * 0.1), fill=(250, 244, 228, 255),
                         outline=(200, 186, 150, 255), width=max(1, m // 60))
    ww, wh = int(m * 0.66), int(m * 0.46)
    wx, wy = (m - ww) // 2, int(m * 0.2)
    sunset = vertical_gradient((ww, wh), (255, 168, 70), (230, 74, 92))
    sd = ImageDraw.Draw(sunset)
    r = int(wh * 0.28)
    sd.ellipse((ww // 2 - r, int(wh * 0.62) - r, ww // 2 + r, int(wh * 0.62) + r), fill=(255, 236, 150))
    sd.rectangle((0, int(wh * 0.66), ww, wh), fill=(52, 70, 120))
    sd.rectangle((0, int(wh * 0.66), ww, int(wh * 0.70)), fill=(255, 200, 120))
    mount.paste(sunset, (wx, wy))
    md.rectangle((wx, wy, wx + ww - 1, wy + wh - 1), outline=(120, 104, 80, 255), width=max(1, m // 90))
    if size >= 64:
        md.rounded_rectangle((int(m * 0.28), int(m * 0.78), int(m * 0.72), int(m * 0.83)),
                             radius=int(m * 0.02), fill=(214, 200, 168, 255))
    mount = mount.rotate(-8, resample=Image.BICUBIC, expand=True)
    shadow = Image.new('RGBA', mount.size, (0, 0, 0, 0))
    shadow.putalpha(mount.getchannel('A').point(lambda a: a * 0.45))
    shadow = shadow.filter(ImageFilter.GaussianBlur(s * 0.02))
    ox = (s - mount.size[0]) // 2
    oy = int((s - mount.size[1]) * 0.42)
    img.alpha_composite(shadow, (ox, oy + int(s * 0.025)))
    img.alpha_composite(mount, (ox, oy))

    # glossy top highlight like an iOS 6 icon
    gloss = Image.new('L', (s, s), 0)
    ImageDraw.Draw(gloss).ellipse((-s * 0.35, -s * 0.62, s * 1.35, s * 0.5), fill=58)
    clip = Image.new('L', (s, s), 0)
    clip.paste(gloss, (0, 0), rounded_mask(s, radius))
    img = Image.composite(Image.new('RGBA', (s, s), (255, 255, 255, 255)), img, clip)
    img.putalpha(Image.composite(img.getchannel('A'), Image.new('L', (s, s), 0), rounded_mask(s, radius)))
    return img.resize((size, size), Image.LANCZOS)


def main():
    os.makedirs(OUT, exist_ok=True)
    save(icon(32), 'favicon.png')
    save(icon(180), 'apple-touch-icon.png')


if __name__ == '__main__':
    main()
