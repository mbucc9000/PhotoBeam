#!/usr/bin/env python3
"""A stand-in for the PhotoBeam server on the iPhone (DESIGN.md section 3), for working on the web portal on a PC.

It serves the real files from app/Resources/web and a synthetic library: about 120 generated photos (Pillow:
sunsets, mountains, beaches, city lights...), 4 short videos (ffmpeg, when it is installed; otherwise fake .MOV
entries), spread over the last 10 days, plus a synced Photo Library, 3 albums and My Photo Stream. No real photos
are used. Generated media are cached in tools/.mock_media (delete the folder to regenerate).

Usage:
  py -3 tools/mock_portal.py [--port 8765] [--approval auto|manual|off] [--uploads on|off]
                             [--access allowed|denied|unknown] [--rate KBPS] [--dev] [--control] [--lan]
                             [--extra N] [--pair-expire SECONDS] [--slow-thumbs MS] [--max-upload BYTES]
                             [--slow-save] [--no-deletes] [--delete-deny] [--delete-timeout] [--delete-fail N]
                             [--tls-port N] [--tls-delay SECONDS] [--first-byte MS]

  --approval auto     pair requests are allowed after 2.5 s (default; or set PB_MOCK_APPROVAL)
             manual   type "allow" or "deny" in this console (or GET /__mock/allow with --control)
             off      "Ask Before Connecting" is off: no pairing, everything is open (POST /api/pair -> 409)
  --rate KBPS         throttle originals, ZIPs and uploads to look like phone Wi-Fi (e.g. 2500)
  --max-upload BYTES  pretend the iPhone has room for files up to this size ("maxUpload" in /api/status, 507 above
                      it); default: worked out from this PC's free space like the app does
  --slow-save         uploads answer 202 {"ok":true,"saving":true} (the Camera Roll outlived the wait) and the item
                      shows up a few seconds later
  --no-deletes        "Allow Deleting" is off on the iPhone ("deletes": false, POST /api/delete -> 403)
  --delete-deny       a delete request gets Cancel on the iPhone after 3 s (default: Delete after 3 s, then the
                      items go over about 2 s)
  --delete-timeout    nobody answers a delete request: it stays "pending" until it expires, after 15 s with this
                      flag (120 s otherwise, like the app); "delete allow|deny" in the console still answers it
  --delete-fail N     the first N items of each delete can't be deleted (they count as "failed")
  --tls-port N        also serve the page over TLS on port N, like the app's secure address (443, else 8443-8449),
                      with a throwaway self-signed CA certificate made by the openssl CLI (cached in .mock_media/tls).
                      /api/tls then says https:true on that port; no browser trusts the certificate, so the page's
                      probe fails and its setup flow shows (Chrome with --ignore-certificate-errors lets it pass).
                      Without it /api/tls says https:false and /PhotoBeam.mobileconfig answers 503.
  --tls-delay S       the certificate takes S seconds to make (https:false and 503 until then), like an iPhone 5
  --first-byte MS     each original waits this long before its first byte (the iPhone 5 opening the asset), to
                      see how much the page's parallel downloads hide; combine with --rate
  --dev               static files are sent with Cache-Control: no-store (handy while editing the page)
  --control           enables GET /__mock/<command>[/<arg>] from localhost (same commands as the console)
  --lan               listen on all interfaces (default: 127.0.0.1 only) and accept this PC's LAN address as Host
  --extra N           adds N more Camera Roll items (copies, spread over two years) to try a big library

Console commands: allow, deny, forget, uploads on|off, access allowed|denied|unknown, approval auto|manual|off,
                  add (a new photo arrives in the Camera Roll), edit (the newest Camera Roll photo is edited on the
                  phone: same id, new picture, its "rev" moves), jobs on|off (list finished downloads in /api/status
                  "done", like the app; off acts like an app that doesn't), room BYTES|auto (the upload room),
                  slowsave on|off, deletes on|off ("Allow Deleting"), delete allow|deny (answers the waiting
                  delete request like the iPhone's alert), delmode auto|deny|wait (how later delete requests
                  get answered), delfail N (the first N items of each delete fail), bump (library version moves), status, help, quit

Open routes added for the secure address (DESIGN.md 4.7): GET /api/tls and GET /PhotoBeam.mobileconfig; the plain
page gets the app's Content-Security-Policy header with the secure origin in img-src.
Matches the app's contract: /api/hello tells a computer that isn't connected only app, version, device, auth and
approval; one pending pair request per address (asking again gets the same request and code), "Don't Allow" holds
for 2 minutes per address, at most 3 pending; POST /api/pair answers {"request","code"}; only the address that asked
can collect the answer; the library version is launch-unique and every item carries "rev". Deleting: only Camera
Roll items (others are skipped), one delete request at a time (409 while one is waiting or running), only the address
that asked can poll it, and the items leave the library (version bump) when it is done.
"""
import argparse
import collections
import email.utils
import hashlib
import http.cookies
import http.server
import io
import json
import math
import os
import random
import re
import secrets
import select
import shutil
import socket
import plistlib
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile

from PIL import Image, ImageDraw, ImageFilter, ImageOps

HERE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.normpath(os.path.join(HERE, '..', 'app', 'Resources', 'web'))
MEDIA = os.path.join(HERE, '.mock_media')
MEDIA_VERSION = 3

MIME = {
    'html': 'text/html; charset=utf-8', 'js': 'application/javascript; charset=utf-8', 'css': 'text/css; charset=utf-8',
    'png': 'image/png', 'jpg': 'image/jpeg', 'jpeg': 'image/jpeg', 'gif': 'image/gif', 'svg': 'image/svg+xml',
    'json': 'application/json; charset=utf-8', 'ico': 'image/x-icon', 'mov': 'video/quicktime', 'mp4': 'video/mp4',
    'm4v': 'video/x-m4v', 'woff': 'font/woff', 'woff2': 'font/woff2', 'txt': 'text/plain; charset=utf-8',
    'caf': 'audio/x-caf', 'wav': 'audio/wav',
}
UPLOAD_EXTS = {'jpg', 'jpeg', 'png', 'gif', 'mov', 'mp4', 'm4v'}
PHOTO_EXTS = {'jpg', 'jpeg', 'png', 'gif'}
JOB_RE = re.compile(r'[0-9a-f]{8,32}')
MAX_UPLOAD = 4 * 1024 ** 3             # the app's limits (PBServer.m)
MAX_PHOTO = 64 * 1024 ** 2
FREE_MARGIN = 100 * 1024 ** 2
DENY_HOLD = 120.0
PUBLIC = ('/', '/favicon.ico', '/api/hello', '/api/pair', '/api/tls', '/PhotoBeam.mobileconfig')
LOG_QUIET = ('/api/status', '/api/thumb/', '/api/preview/', '/static/', '/favicon.ico')
CSP = ("default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; "
       "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")      # PBServer's kPBCSP


def say(msg):
    sys.stdout.write(time.strftime('%H:%M:%S ') + msg + '\n')
    sys.stdout.flush()


def human(n):
    for unit in ('bytes', 'KB', 'MB', 'GB'):
        if n < 1000 or unit == 'GB':
            return ('%d %s' % (n, unit)) if unit == 'bytes' else ('%.1f %s' % (n, unit))
        n /= 1000.0
    return str(n)


# ---------------------------------------------------------------------------------------------------- synthetic media
def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def vgrad(w, h, stops, horizontal=False):
    """Gradient through (pos, color) stops, built as a 1 x 256 strip and stretched."""
    strip = Image.new('RGB', (1, 256))
    for y in range(256):
        t = y / 255.0
        for k in range(len(stops) - 1):
            p0, c0 = stops[k]
            p1, c1 = stops[k + 1]
            if p0 <= t <= p1:
                strip.putpixel((0, y), lerp(c0, c1, (t - p0) / max(1e-6, p1 - p0)))
                break
        else:
            strip.putpixel((0, y), stops[-1][1] if t > stops[-1][0] else stops[0][1])
    if horizontal:
        return strip.rotate(90, expand=True).transpose(Image.FLIP_LEFT_RIGHT).resize((w, h), Image.BILINEAR)
    return strip.resize((w, h), Image.BILINEAR)


def soft_layer(w, h, draw_fn, blur, scale=4):
    """Draws on a small RGBA layer, blurs it and scales it up (cheap soft glows)."""
    sw, sh = max(1, w // scale), max(1, h // scale)
    layer = Image.new('RGBA', (sw, sh), (0, 0, 0, 0))
    draw_fn(ImageDraw.Draw(layer), sw, sh)
    if blur:
        layer = layer.filter(ImageFilter.GaussianBlur(blur / scale))
    return layer.resize((w, h), Image.BILINEAR)


def ridge(rng, w, base, rough, steps=48):
    pts = []
    y = base
    for i in range(steps + 1):
        x = w * i / steps
        y += rng.uniform(-rough, rough)
        y = 0.7 * y + 0.3 * base
        pts.append((x, y))
    return pts


def scene_sunset(rng, w, h):
    top = rng.choice([(38, 30, 92), (52, 36, 110), (20, 40, 100)])
    mid = rng.choice([(222, 92, 120), (240, 110, 90), (200, 80, 140)])
    low = rng.choice([(255, 186, 92), (255, 170, 70), (255, 205, 120)])
    hz = rng.uniform(0.58, 0.68)
    img = vgrad(w, h, [(0, top), (hz * 0.6, mid), (hz, low), (hz + 0.001, (40, 52, 98)), (1, (12, 18, 44))])
    sx, sy, sr = rng.uniform(0.3, 0.7) * w, hz * h - rng.uniform(0.02, 0.12) * h, min(w, h) * rng.uniform(0.06, 0.09)

    def glow(d, sw, sh):
        k = sw / w
        d.ellipse((sx * k - sr * 4 * k, sy * k - sr * 4 * k, sx * k + sr * 4 * k, sy * k + sr * 4 * k), fill=(255, 210, 140, 120))
    img = img.convert('RGBA')
    img.alpha_composite(soft_layer(w, h, glow, min(w, h) * 0.12))
    d = ImageDraw.Draw(img)
    d.ellipse((sx - sr, sy - sr, sx + sr, sy + sr), fill=(255, 238, 170, 255))
    # hills on the horizon
    pts = ridge(rng, w, hz * h - h * 0.015, h * 0.01)
    d.polygon(pts + [(w, hz * h + 2), (0, hz * h + 2)], fill=(58, 36, 70, 255))
    # sun's reflection
    for i in range(40):
        y = hz * h + 4 + i * (h * (1 - hz) / 40)
        half = sr * (1.3 - i / 40) * rng.uniform(0.6, 1.2)
        a = int(200 * (1 - i / 40))
        d.line((sx - half, y, sx + half, y), fill=(255, 214, 150, a), width=max(1, int(h * 0.004)))
    return img.convert('RGB')


def scene_mountains(rng, w, h):
    sky_top = rng.choice([(96, 150, 214), (120, 170, 220), (70, 120, 190)])
    img = vgrad(w, h, [(0, sky_top), (0.55, (214, 228, 240)), (1, (230, 236, 240))]).convert('RGBA')
    d = ImageDraw.Draw(img)
    far, near = (170, 186, 208), rng.choice([(36, 66, 70), (40, 56, 84), (52, 70, 52)])
    layers = 4
    for k in range(layers):
        t = k / (layers - 1)
        base = h * (0.42 + 0.14 * k)
        pts = ridge(rng, w, base, h * (0.06 - 0.01 * k), steps=24 + 8 * k)
        d.polygon(pts + [(w, h), (0, h)], fill=lerp(far, near, t) + (255,))
        if k == 0:
            for x, y in pts[::3]:
                if y < base - h * 0.03:
                    d.polygon([(x - w * 0.02, y + h * 0.03), (x, y), (x + w * 0.02, y + h * 0.03)], fill=(245, 248, 252, 255))

    def mist(dd, sw, sh):
        dd.rectangle((0, sh * 0.5, sw, sh * 0.58), fill=(255, 255, 255, 90))
    img.alpha_composite(soft_layer(w, h, mist, h * 0.05))
    return img.convert('RGB')


def scene_beach(rng, w, h):
    hz = rng.uniform(0.45, 0.55)
    img = vgrad(w, h, [(0, (88, 160, 226)), (hz, (200, 228, 246)), (hz + 0.001, (30, 140, 170)),
                       (hz + 0.18, (80, 196, 200)), (hz + 0.181, (236, 220, 180)), (1, (214, 190, 140))]).convert('RGBA')
    d = ImageDraw.Draw(img)
    for i in range(6):
        y = h * (hz + 0.03 + i * 0.025)
        d.line((0, y, w, y + rng.uniform(-4, 4)), fill=(255, 255, 255, 70), width=max(1, h // 300))
    shore = [(x, h * (hz + 0.18) + math.sin(x / w * 9 + rng.random()) * h * 0.01) for x in range(0, w + 40, 40)]
    d.line(shore, fill=(255, 255, 255, 200), width=max(2, h // 160))
    # umbrella
    ux, uy, ur = w * rng.uniform(0.2, 0.8), h * (hz + 0.3), w * 0.09
    colors = [(230, 70, 70), (255, 255, 255), (60, 120, 220), (255, 210, 60)]
    for k in range(6):
        d.pieslice((ux - ur, uy - ur, ux + ur, uy + ur), 180 + k * 30, 180 + (k + 1) * 30, fill=colors[k % 4] + (255,))
    d.line((ux, uy, ux, uy + ur * 1.3), fill=(90, 70, 50, 255), width=max(2, w // 300))
    d.ellipse((ux - ur * 0.7, uy + ur * 1.25, ux + ur * 0.7, uy + ur * 1.45), fill=(160, 130, 90, 120))
    # a few clouds
    def clouds(dd, sw, sh):
        for _ in range(4):
            cx, cy = rng.uniform(0, sw), rng.uniform(0.08, hz * 0.7) * sh
            for j in range(4):
                r = sw * rng.uniform(0.03, 0.06)
                dd.ellipse((cx + j * r * 0.8 - r, cy - r * 0.6, cx + j * r * 0.8 + r, cy + r * 0.6), fill=(255, 255, 255, 200))
    img.alpha_composite(soft_layer(w, h, clouds, w * 0.01))
    return img.convert('RGB')


def scene_bokeh(rng, w, h):
    img = vgrad(w, h, [(0, (20, 16, 30)), (1, (52, 30, 40))]).convert('RGBA')
    palette = [(255, 190, 90), (255, 140, 80), (255, 220, 150), (240, 120, 160), (150, 200, 255)]

    def dots(d, sw, sh):
        for _ in range(38):
            r = rng.uniform(0.02, 0.08) * sw
            x, y = rng.uniform(0, sw), rng.uniform(0, sh)
            c = rng.choice(palette)
            d.ellipse((x - r, y - r, x + r, y + r), fill=c + (rng.randint(60, 170),))
    img.alpha_composite(soft_layer(w, h, dots, min(w, h) * 0.012))
    img.alpha_composite(soft_layer(w, h, dots, min(w, h) * 0.05))
    return img.convert('RGB')


def scene_abstract(rng, w, h):
    bg = rng.choice([(244, 236, 222), (226, 236, 240), (240, 230, 236)])
    img = Image.new('RGBA', (w, h), bg + (255,))
    palette = [(232, 93, 74), (244, 180, 64), (54, 110, 160), (64, 150, 130), (30, 40, 60), (220, 120, 160)]
    for _ in range(rng.randint(5, 8)):
        c = rng.choice(palette)
        x, y = rng.uniform(0, w), rng.uniform(0, h)
        s = rng.uniform(0.12, 0.35) * min(w, h)
        box = (x - s, y - s, x + s, y + s)

        def shadow(d, sw, sh, box=box):
            k = sw / w
            d.ellipse(tuple(v * k + 6 * k for v in box), fill=(0, 0, 0, 70))
        img.alpha_composite(soft_layer(w, h, shadow, min(w, h) * 0.03))
        d = ImageDraw.Draw(img)
        if rng.random() < 0.5:
            d.ellipse(box, fill=c + (235,))
        else:
            d.rounded_rectangle(box, radius=int(s * 0.25), fill=c + (235,))
    return img.convert('RGB')


def scene_city(rng, w, h):
    img = vgrad(w, h, [(0, (10, 14, 40)), (0.65, (60, 40, 90)), (1, (20, 16, 30))]).convert('RGBA')
    d = ImageDraw.Draw(img)
    for _ in range(140):
        x, y = rng.uniform(0, w), rng.uniform(0, h * 0.5)
        d.point((x, y), fill=(255, 255, 255, rng.randint(80, 220)))
    mx, my, mr = w * rng.uniform(0.6, 0.85), h * 0.18, min(w, h) * 0.05

    def moon(dd, sw, sh):
        k = sw / w
        dd.ellipse((mx * k - mr * 3 * k, my * k - mr * 3 * k, mx * k + mr * 3 * k, my * k + mr * 3 * k), fill=(200, 210, 255, 70))
    img.alpha_composite(soft_layer(w, h, moon, min(w, h) * 0.08))
    d = ImageDraw.Draw(img)
    d.ellipse((mx - mr, my - mr, mx + mr, my + mr), fill=(244, 240, 220, 255))
    x = 0
    while x < w:
        bw = rng.uniform(0.05, 0.12) * w
        bh = rng.uniform(0.25, 0.6) * h
        top = h - bh
        d.rectangle((x, top, x + bw, h), fill=(16, 18, 30, 255))
        wx = x + bw * 0.12
        while wx < x + bw * 0.85:
            wy = top + bh * 0.06
            while wy < h - bh * 0.05:
                if rng.random() < 0.45:
                    d.rectangle((wx, wy, wx + bw * 0.08, wy + bh * 0.025), fill=(255, 214, 120, rng.randint(150, 255)))
                wy += bh * 0.06
            wx += bw * 0.16
        x += bw + rng.uniform(0, 0.01) * w
    return img.convert('RGB')


def scene_lake(rng, w, h):
    hz = 0.55
    img = vgrad(w, h, [(0, (120, 170, 220)), (hz, (230, 236, 240)), (1, (60, 100, 130))]).convert('RGBA')
    d = ImageDraw.Draw(img)
    pts = ridge(rng, w, h * 0.38, h * 0.05, 30)
    d.polygon(pts + [(w, h * hz), (0, h * hz)], fill=(110, 130, 160, 255))
    x = -10
    while x < w:
        th = rng.uniform(0.08, 0.2) * h
        tw = th * 0.38
        d.polygon([(x, h * hz), (x + tw / 2, h * hz - th), (x + tw, h * hz)], fill=(24, 60, 46, 255))
        x += tw * rng.uniform(0.35, 0.8)
    top = img.crop((0, int(h * (2 * hz - 1)), w, int(h * hz)))
    refl = ImageOps.flip(top).filter(ImageFilter.GaussianBlur(2))
    tint = Image.new('RGBA', refl.size, (40, 80, 120, 110))
    refl.alpha_composite(tint)
    img.paste(refl, (0, int(h * hz)))
    d = ImageDraw.Draw(img)
    for i in range(12):
        y = h * hz + (i + 1) * h * 0.035
        d.line((0, y, w, y), fill=(255, 255, 255, 25), width=1)
    return img.convert('RGB')


def scene_desert(rng, w, h):
    img = vgrad(w, h, [(0, (90, 160, 220)), (0.5, (250, 220, 180)), (1, (250, 220, 180))]).convert('RGBA')
    d = ImageDraw.Draw(img)
    sr = min(w, h) * 0.07
    sx = w * rng.uniform(0.2, 0.8)
    d.ellipse((sx - sr, h * 0.2 - sr, sx + sr, h * 0.2 + sr), fill=(255, 246, 220, 255))
    tones = [(230, 170, 100), (214, 140, 80), (190, 110, 60), (160, 86, 46)]
    for k, c in enumerate(tones):
        base = h * (0.5 + k * 0.13)
        ph = rng.uniform(0, 6)
        pts = [(x, base + math.sin(x / w * (2.5 + k) + ph) * h * 0.05) for x in range(0, w + 20, 20)]
        d.polygon(pts + [(w, h), (0, h)], fill=c + (255,))
    return img.convert('RGB')


def scene_flower(rng, w, h):
    img = vgrad(w, h, [(0, (60, 110, 60)), (1, (20, 50, 30))]).convert('RGBA')

    def blobs(d, sw, sh):
        for _ in range(20):
            r = rng.uniform(0.04, 0.12) * sw
            x, y = rng.uniform(0, sw), rng.uniform(0, sh)
            d.ellipse((x - r, y - r, x + r, y + r), fill=(120, 180, 90, rng.randint(40, 110)))
    img.alpha_composite(soft_layer(w, h, blobs, min(w, h) * 0.04))
    petal = rng.choice([(240, 90, 120), (250, 200, 60), (250, 250, 250), (180, 110, 230)])
    cx, cy, R = w / 2 + rng.uniform(-0.1, 0.1) * w, h / 2, min(w, h) * 0.3
    layer = Image.new('RGBA', (w, h), (0, 0, 0, 0))
    n = rng.randint(7, 12)
    for i in range(n):
        ang = 2 * math.pi * i / n
        pl = Image.new('RGBA', (int(R * 2), int(R * 2)), (0, 0, 0, 0))
        pd = ImageDraw.Draw(pl)
        pd.ellipse((R * 0.85, R * 0.62, R * 2, R * 1.38), fill=petal + (235,))
        pd.ellipse((R * 0.9, R * 0.7, R * 1.6, R * 1.0), fill=(255, 255, 255, 50))
        pl = pl.rotate(-math.degrees(ang), resample=Image.BICUBIC)
        layer.alpha_composite(pl, (int(cx - R), int(cy - R)))
    img.alpha_composite(layer)
    d = ImageDraw.Draw(img)
    cr = R * 0.22
    d.ellipse((cx - cr, cy - cr, cx + cr, cy + cr), fill=(250, 200, 50, 255))
    d.ellipse((cx - cr * 0.6, cy - cr * 0.7, cx + cr * 0.2, cy - cr * 0.1), fill=(255, 240, 150, 160))
    return img.convert('RGB')


def scene_aurora(rng, w, h):
    img = vgrad(w, h, [(0, (6, 10, 30)), (1, (14, 30, 50))]).convert('RGBA')
    d = ImageDraw.Draw(img)
    for _ in range(220):
        d.point((rng.uniform(0, w), rng.uniform(0, h * 0.8)), fill=(255, 255, 255, rng.randint(60, 230)))

    def bands(dd, sw, sh):
        for k, c in enumerate([(80, 255, 160), (120, 220, 255), (190, 120, 255)]):
            ph = rng.uniform(0, 6)
            pts = [(x, sh * (0.3 + 0.1 * k) + math.sin(x / sw * 5 + ph) * sh * 0.08) for x in range(0, sw + 4, 4)]
            dd.line(pts, fill=c + (150,), width=max(2, sh // 10))
    img.alpha_composite(soft_layer(w, h, bands, h * 0.06))
    d = ImageDraw.Draw(img)
    pts = ridge(rng, w, h * 0.85, h * 0.03)
    d.polygon(pts + [(w, h), (0, h)], fill=(4, 8, 14, 255))
    return img.convert('RGB')


def scene_screenshot(rng, w, h):
    img = vgrad(w, h, [(0, (40, 70, 120)), (1, (120, 70, 110))]).convert('RGBA')
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, w, 40), fill=(0, 0, 0, 255))
    colors = [(76, 217, 100), (255, 149, 0), (0, 122, 255), (255, 59, 48), (88, 86, 214), (255, 204, 0),
              (90, 200, 250), (255, 45, 85), (142, 142, 147)]
    size = w * 0.18
    gap = (w - size * 4) / 5
    for row in range(5):
        for col in range(4):
            x = gap + col * (size + gap)
            y = 80 + row * (size + gap * 1.6)
            c = rng.choice(colors)
            d.rounded_rectangle((x, y, x + size, y + size), radius=int(size * 0.2), fill=c + (255,))
            d.rounded_rectangle((x, y, x + size, y + size * 0.5), radius=int(size * 0.2), fill=(255, 255, 255, 60))
            d.rectangle((x + size * 0.15, y + size + 8, x + size * 0.85, y + size + 16), fill=(255, 255, 255, 150))
    d.rectangle((0, h - 190, w, h), fill=(200, 210, 225, 110))
    for col in range(4):
        x = gap + col * (size + gap)
        d.rounded_rectangle((x, h - 160, x + size, h - 160 + size), radius=int(size * 0.2), fill=rng.choice(colors) + (255,))
    return img.convert('RGB')


SCENES = [scene_sunset, scene_mountains, scene_beach, scene_bokeh, scene_abstract, scene_city, scene_lake,
          scene_desert, scene_flower, scene_aurora]


def add_grain(img, rng, amount=0.06):
    noise = Image.effect_noise(img.size, 40).convert('RGB')
    return Image.blend(img, noise, amount * rng.uniform(0.6, 1.2))


def gen_photo(rng, scene, w, h, path, fmt='JPEG'):
    img = scene(rng, w, h)
    if fmt == 'JPEG':
        img = add_grain(img, rng)
        img.save(path, 'JPEG', quality=88)
    else:
        img.save(path, 'PNG', optimize=True)


def ffmpeg_path():
    return shutil.which('ffmpeg')


def gen_video(spec, path, poster):
    ff = ffmpeg_path()
    if not ff:
        return False
    cmd = [ff, '-hide_banner', '-loglevel', 'error', '-y', '-f', 'lavfi', '-i', spec['src'],
           '-f', 'lavfi', '-i', 'anullsrc=r=44100:cl=mono', '-shortest',
           '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '30', '-pix_fmt', 'yuv420p', '-profile:v', 'main',
           '-c:a', 'aac', '-b:a', '32k', '-movflags', '+faststart', '-f', 'mov', path]
    try:
        subprocess.run(cmd, check=True, timeout=120)
        subprocess.run([ff, '-hide_banner', '-loglevel', 'error', '-y', '-ss', '1', '-i', path, '-frames:v', '1',
                        '-q:v', '3', poster], check=True, timeout=60)
        return True
    except (subprocess.SubprocessError, OSError):
        return False


VIDEOS = [
    {'src': 'gradients=s=640x360:c0=0x2b1e5c:c1=0xff8a50:c2=0xffd27a:n=3:speed=0.015:d=8:r=30', 'w': 640, 'h': 360, 'dur': 8.0},
    {'src': 'gradients=s=360x640:c0=0x0f4c75:c1=0x3fc1c9:c2=0xf5f5f5:n=3:speed=0.02:d=5:r=30', 'w': 360, 'h': 640, 'dur': 5.0},
    {'src': 'mandelbrot=s=640x360:r=30:end_scale=0.002,trim=duration=6', 'w': 640, 'h': 360, 'dur': 6.0},
    {'src': 'life=s=320x180:mold=10:r=30:ratio=0.12:death_color=#203050:life_color=#7ad7ff,scale=640:360:flags=neighbor,'
            'trim=duration=4', 'w': 640, 'h': 360, 'dur': 4.0},
]


def build_media():
    """Generates the synthetic library once (cached in tools/.mock_media)."""
    manifest_path = os.path.join(MEDIA, 'manifest.json')
    if os.path.exists(manifest_path):
        try:
            m = json.load(open(manifest_path, encoding='utf-8'))
            if m.get('v') == MEDIA_VERSION:
                return m
        except (OSError, ValueError):
            pass
    say('Generating sample photos and videos in %s (one time)...' % MEDIA)
    if os.path.isdir(MEDIA):
        shutil.rmtree(MEDIA)
    os.makedirs(os.path.join(MEDIA, 'files'))
    rng = random.Random(20261207)

    def new_id():
        return str(uuid.UUID(int=rng.getrandbits(128))).upper()

    entries = []      # camera roll, in date order later
    # ~10 days, some skipped, Today and Yesterday always present
    days = [0, 1, 2, 3, 5, 6, 8, 9, 10]
    per_day = {0: 9, 1: 14, 2: 12, 3: 10, 5: 16, 6: 8, 8: 15, 9: 11, 10: 12}
    shapes = ['l'] * 14 + ['p'] * 4 + ['s']
    t0 = time.time()
    for day in days:
        n = per_day[day]
        times = sorted(rng.uniform(8 * 3600, 21.5 * 3600) for _ in range(n))
        theme = rng.sample(SCENES, 3)
        for sec in times:
            entries.append({'day': day, 'sec': sec, 'kind': 'photo', 'scene': rng.choice(theme), 'shape': rng.choice(shapes)})
    # a panorama, three screenshots, four videos
    entries.append({'day': 5, 'sec': 17.2 * 3600, 'kind': 'photo', 'scene': scene_mountains, 'shape': 'pano'})
    for day in (0, 3, 8):
        entries.append({'day': day, 'sec': rng.uniform(9, 20) * 3600, 'kind': 'shot'})
    for k, day in enumerate((0, 2, 6, 9)):
        entries.append({'day': day, 'sec': rng.uniform(10, 20) * 3600, 'kind': 'video', 'spec': VIDEOS[k]})
    entries.sort(key=lambda e: (-e['day'], e['sec']))

    items = []
    num = 4120
    have_ff = bool(ffmpeg_path())
    for e in entries:
        num += 1
        iid = new_id()
        rec = {'id': iid, 'day': e['day'], 'sec': round(e['sec'], 1)}
        if e['kind'] == 'video':
            spec = e['spec']
            rec.update(name='IMG_%04d.MOV' % num, type='video', w=spec['w'], h=spec['h'], dur=spec['dur'])
            path = os.path.join(MEDIA, 'files', iid + '.MOV')
            poster = os.path.join(MEDIA, 'files', iid + '.poster.jpg')
            if have_ff and gen_video(spec, path, poster):
                rec['dur'] = spec['dur']
            else:
                gen_photo(rng, scene_aurora, spec['w'], spec['h'], poster)
                shutil.copyfile(poster, path)     # a fake .MOV: any small file
                rec['fake'] = True
            rec['file'] = os.path.basename(path)
            rec['poster'] = os.path.basename(poster)
        elif e['kind'] == 'shot':
            rec.update(name='IMG_%04d.PNG' % num, type='photo', w=640, h=1136)
            path = os.path.join(MEDIA, 'files', iid + '.PNG')
            gen_photo(rng, scene_screenshot, 640, 1136, path, 'PNG')
            rec['file'] = os.path.basename(path)
        else:
            w, h = {'l': (1632, 1224), 'p': (1224, 1632), 's': (1224, 1224), 'pano': (2800, 900)}[e['shape']]
            rec.update(name='IMG_%04d.JPG' % num, type='photo', w=w, h=h, scene=e['scene'].__name__)
            path = os.path.join(MEDIA, 'files', iid + '.JPG')
            gen_photo(rng, e['scene'], w, h, path)
            rec['file'] = os.path.basename(path)
        items.append(rec)
    roll_ids = [r['id'] for r in items]

    # Photo Library (synced from a computer): older, one name clashes with the Camera Roll
    lib_items = []
    for k in range(10):
        iid = new_id()
        name = 'IMG_%04d.JPG' % (231 + k) if k else items[3]['name']
        w, h = (1632, 1224) if k % 3 else (1224, 1632)
        path = os.path.join(MEDIA, 'files', iid + '.JPG')
        gen_photo(rng, rng.choice(SCENES), w, h, path)
        lib_items.append({'id': iid, 'day': 120 + k * 9, 'sec': 14 * 3600 + k * 600, 'name': name, 'type': 'photo',
                          'w': w, 'h': h, 'file': os.path.basename(path)})
    # My Photo Stream: smaller copies of some Camera Roll photos (same names) plus two from "another device"
    stream_items = []
    photos = [r for r in items if r['type'] == 'photo' and r['name'].endswith('.JPG')]
    for src in photos[-6:]:
        iid = new_id()
        path = os.path.join(MEDIA, 'files', iid + '.JPG')
        im = Image.open(os.path.join(MEDIA, 'files', src['file']))
        im.thumbnail((2048, 1536))
        im.save(path, 'JPEG', quality=80)
        stream_items.append({'id': iid, 'day': src['day'], 'sec': src['sec'] + 20, 'name': src['name'], 'type': 'photo',
                             'w': im.size[0], 'h': im.size[1], 'file': os.path.basename(path)})
    for k in range(2):
        iid = new_id()
        path = os.path.join(MEDIA, 'files', iid + '.JPG')
        gen_photo(rng, scene_flower, 1536, 2048, path)
        stream_items.append({'id': iid, 'day': 4 + k * 3, 'sec': 12 * 3600, 'name': 'IMG_%04d.JPG' % (812 + k),
                             'type': 'photo', 'w': 1536, 'h': 2048, 'file': os.path.basename(path)})

    def pick(pred, limit):
        return [r['id'] for r in items if pred(r)][:limit]
    albums = [
        {'id': 'camera-roll', 'name': 'Camera Roll', 'kind': 'camera-roll', 'items': roll_ids},
        {'id': 'library', 'name': 'Photo Library', 'kind': 'library', 'items': [r['id'] for r in lib_items]},
        {'id': 'a-' + new_id(), 'name': 'Beach Day', 'kind': 'album',
         'items': pick(lambda r: r.get('scene') in ('scene_beach', 'scene_sunset'), 18)},
        {'id': 'a-' + new_id(), 'name': 'Favorites', 'kind': 'album', 'items': sorted(rng.sample(roll_ids, 12),
                                                                                     key=roll_ids.index)},
        {'id': 'a-' + new_id(), 'name': 'Night Sky', 'kind': 'album',
         'items': pick(lambda r: r.get('scene') in ('scene_aurora', 'scene_city'), 15)},
        {'id': 'photo-stream', 'name': 'My Photo Stream', 'kind': 'photo-stream', 'items': [r['id'] for r in stream_items]},
    ]
    manifest = {'v': MEDIA_VERSION, 'deviceId': secrets.token_hex(8), 'items': items + lib_items + stream_items,
                'albums': albums}
    with open(manifest_path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(manifest, f, indent=1)
    say('Generated %d items in %.1f s.' % (len(manifest['items']), time.time() - t0))
    return manifest


# ---------------------------------------------------------------------------------------------------- the mock phone
class Phone:
    def __init__(self, args):
        self.args = args
        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)
        self.approval = args.approval
        self.uploads = args.uploads == 'on'
        self.access = args.access
        self.device = args.device
        self.tokens = {}          # token -> computer name
        self.pairs = {}           # request id -> dict
        self.thumbs = {}
        self.previews = {}
        m = build_media()
        self.device_id = m['deviceId']
        midnight = time.mktime(time.localtime()[:3] + (0, 0, 0, 0, 0, -1))
        self.items = {}
        for r in m['items']:
            it = dict(r)
            it['date'] = int((midnight - r['day'] * 86400 + r['sec']) * 1000)
            if it['date'] > time.time() * 1000:          # today's photos can't be in the future
                it['date'] = int(time.time() * 1000) - (len(self.items) % 50) * 60000
            it['path'] = os.path.join(MEDIA, 'files', r['file'])
            it['size'] = os.path.getsize(it['path'])
            self.items[it['id']] = it
        self.albums = m['albums']
        # like a real user album: one picture in it comes from the synced Photo Library, not the Camera Roll
        lib = [a for a in self.albums if a['kind'] == 'library']
        night = [a for a in self.albums if a['name'] == 'Night Sky']
        if lib and night and lib[0]['items'] and lib[0]['items'][0] not in night[0]['items']:
            night[0]['items'] = night[0]['items'] + [lib[0]['items'][0]]
        if args.extra:
            # a big library for stress tests: copies of the generated photos spread over two years
            rng = random.Random(7)
            photos = [it for it in self.items.values() if it['type'] == 'photo' and it['id'] in self.albums[0]['items']]
            roll = list(self.albums[0]['items'])
            for k in range(args.extra):
                src = rng.choice(photos)
                it = dict(src)
                it['id'] = str(uuid.UUID(int=rng.getrandbits(128))).upper()
                it['name'] = 'IMG_%04d.JPG' % (k % 9999 + 1)
                it['date'] = int((time.time() - rng.uniform(11, 730) * 86400) * 1000)
                self.items[it['id']] = it
                roll.append(it['id'])
            self.albums[0]['items'] = roll
        # launch-unique like the app (seconds since 1970); every item is first seen now, so its rev is this version
        self.version = int(time.time())
        for it in self.items.values():
            it['rev'] = self.version
        self.lib_cache = None
        self.max_upload = args.max_upload      # None: from this PC's free space
        self.slow_save = args.slow_save
        self.reserved = 0                      # bytes promised to uploads in flight (twice each file, like the app)
        self.jobs = True                                  # list finished download jobs in /api/status
        self.done_jobs = collections.deque(maxlen=64)     # the last finished download jobs, oldest first
        self.next_num = 4400
        self.deletes = not args.no_deletes             # "Allow Deleting"
        self.del_mode = 'deny' if args.delete_deny else 'wait' if args.delete_timeout else 'auto'
        self.del_expire = 15.0 if args.delete_timeout else 120.0
        self.dels = {}                                 # delete request id -> dict
        self.del_fail = args.delete_fail               # the first N items of each delete fail
        os.makedirs(os.path.join(MEDIA, 'incoming'), exist_ok=True)
        os.makedirs(os.path.join(MEDIA, 'uploaded'), exist_ok=True)

    # library
    def bump(self):
        """The version moves on, never below the clock (like PBLibrary); returns the new version."""
        with self.lock:
            self.version = max(self.version + 1, int(time.time()))
            self.lib_cache = None
            return self.version

    def upload_room(self):
        """/api/status "maxUpload": (free - uploads in flight - 100 MB) / 2, at most 4 GB, never negative."""
        with self.lock:
            if self.max_upload is not None:
                return max(0, min(MAX_UPLOAD, self.max_upload - self.reserved // 2))
            free = shutil.disk_usage(MEDIA).free
            return max(0, min(MAX_UPLOAD, (free - self.reserved - FREE_MARGIN) // 2))

    def library_json(self):
        with self.lock:
            if self.lib_cache is None:
                items = {}
                for it in self.items.values():
                    j = {'name': it['name'], 'type': it['type'], 'date': it['date'], 'w': it['w'], 'h': it['h'],
                         'size': it['size']}
                    if it['type'] == 'video':
                        j['dur'] = it.get('dur', 0)
                    j['rev'] = it['rev']
                    items[it['id']] = j
                albums = []
                for a in self.albums:
                    ids = [i for i in a['items'] if i in self.items]
                    ids.sort(key=lambda i: self.items[i]['date'])     # Photos app order: oldest first
                    albums.append({'id': a['id'], 'name': a['name'], 'kind': a['kind'], 'count': len(ids),
                                   'cover': ids[-1] if ids else '', 'items': ids})
                body = {'version': self.version, 'albums': albums, 'items': items}
                self.lib_cache = json.dumps(body, separators=(',', ':')).encode('utf-8')
            return self.lib_cache

    def add_item(self, path, filename, kind, w, h, dur=0.0, poster=None):
        with self.lock:
            self.next_num += 1
            iid = str(uuid.uuid4()).upper()
            ext = os.path.splitext(filename)[1].upper() or ('.MOV' if kind == 'video' else '.JPG')
            if ext == '.JPEG':
                ext = '.JPG'
            it = {'id': iid, 'name': 'IMG_%04d%s' % (self.next_num, ext), 'type': kind, 'w': w, 'h': h, 'dur': dur,
                  'date': int(time.time() * 1000), 'path': path, 'size': os.path.getsize(path)}
            if poster:
                it['poster'] = poster
            self.items[iid] = it
            self.albums[0]['items'].append(iid)
            it['rev'] = self.bump()
            return it

    def job_done(self, job):
        if job:
            with self.lock:
                self.done_jobs.append(job)

    def edit_newest(self):
        """Like an edit in the Photos app: same id and fields, a new picture (grey, or back to color), rev + 1."""
        with self.lock:
            roll = [self.items[i] for i in self.albums[0]['items'] if i in self.items]
            photos = [it for it in roll if it['type'] == 'photo']
            if not photos:
                return None
            it = max(photos, key=lambda x: x['date'])
            it['edited'] = not it.get('edited')
            self.thumbs.pop(it['id'], None)
            self.previews.pop(it['id'], None)
            it['rev'] = self.bump()
        return it

    def add_sample_photo(self):
        rng = random.Random()
        path = os.path.join(MEDIA, 'uploaded', secrets.token_hex(6) + '.JPG')
        w, h = rng.choice([(1632, 1224), (1224, 1632)])
        gen_photo(rng, rng.choice(SCENES), w, h, path)
        return self.add_item(path, 'new.jpg', 'photo', w, h)

    def image_for(self, it):
        src = it['path']
        if it['type'] == 'video':
            poster = it.get('poster')
            src = os.path.join(MEDIA, 'files', poster) if poster and not os.path.isabs(poster) else poster
        if not src or not os.path.exists(src):
            return None
        im = Image.open(src)
        im = ImageOps.exif_transpose(im)
        if it.get('edited'):
            im = ImageOps.grayscale(im)
        return im.convert('RGB')

    def jpeg(self, it, cache, longest, quality):
        with self.lock:
            if it['id'] in cache:
                return cache[it['id']]
        im = self.image_for(it)
        if im is None:
            return None
        im.thumbnail((longest, longest), Image.LANCZOS)
        buf = io.BytesIO()
        im.save(buf, 'JPEG', quality=quality)
        data = buf.getvalue()
        with self.lock:
            cache[it['id']] = data
        return data

    # deleting
    def roll_ids(self):
        for a in self.albums:
            if a['kind'] == 'camera-roll':
                return set(a['items'])
        return set()

    def _expire_dels(self):
        now = time.time()
        for d in self.dels.values():
            if d['state'] == 'pending' and now - d['created'] > self.del_expire:
                d['state'] = 'expired'
                self.cond.notify_all()

    def new_delete(self, ids, ip):
        """Like the app: (request, None), or (None, 'busy') while another delete waits or runs, or (None, 'none')
        when no Camera Roll item is left. Skipped ids (not in the Camera Roll, unknown) are counted."""
        with self.cond:
            self._expire_dels()
            if any(d['state'] in ('pending', 'deleting') for d in self.dels.values()):
                return None, 'busy'
            roll = self.roll_ids()
            uniq = list(dict.fromkeys(ids))
            keep = [i for i in uniq if i in roll and i in self.items]
            if not keep:
                return None, 'none'
            rid = secrets.token_hex(8)
            d = {'id': rid, 'ip': ip, 'ids': keep, 'skipped': len(uniq) - len(keep), 'state': 'pending',
                 'created': time.time(), 'done': 0, 'deleted': [], 'failed': 0}
            self.dels[rid] = d
        say('Delete request %s: Delete %d item%s? They will be removed from the Camera Roll.%s' % (
            rid[:6], len(keep), '' if len(keep) == 1 else 's',
            {'auto': '  (Delete in 3 s)', 'deny': '  (Cancel in 3 s)',
             'wait': '  (nobody answers; type delete allow or delete deny)'}[self.del_mode]))
        if self.del_mode in ('auto', 'deny'):
            threading.Timer(3.0, self.answer_delete, args=(rid, self.del_mode == 'auto')).start()
        return d, None

    def answer_delete(self, rid, ok):
        """The person's tap on the iPhone's alert: Delete (ok) or Cancel."""
        with self.cond:
            self._expire_dels()
            d = self.dels.get(rid) if rid else None
            if d is None:
                waiting = sorted((x for x in self.dels.values() if x['state'] == 'pending'), key=lambda x: x['created'])
                d = waiting[0] if waiting else None
            if d is None or d['state'] != 'pending':
                return False
            d['state'] = 'deleting' if ok else 'denied'
            self.cond.notify_all()
        say('%s on the iPhone for delete request %s.' % ('Delete' if ok else 'Cancel', d['id'][:6]))
        if ok:
            threading.Thread(target=self._run_delete, args=(d,), daemon=True).start()
        return True

    def _run_delete(self, d):
        ids = d['ids']
        step = min(0.6, 2.0 / max(1, len(ids)))     # about 2 s in all
        fail = set(ids[:self.del_fail])
        for k, iid in enumerate(ids):
            time.sleep(step)
            with self.cond:
                if iid in fail or iid not in self.items:
                    d['failed'] += 1
                else:
                    del self.items[iid]
                    for a in self.albums:
                        if iid in a['items']:
                            a['items'] = [x for x in a['items'] if x != iid]
                    self.thumbs.pop(iid, None)
                    self.previews.pop(iid, None)
                    d['deleted'].append(iid)
                d['done'] = k + 1
                self.cond.notify_all()
        with self.cond:
            if d['deleted']:
                self.bump()
            d['state'] = 'done'
            self.cond.notify_all()
        say('Deleted %d item%s from the Camera Roll%s.' % (len(d['deleted']), '' if len(d['deleted']) == 1 else 's',
                                                          ', %d failed' % d['failed'] if d['failed'] else ''))

    def delete_answer(self, d):
        if d is None:
            return {'state': 'expired'}
        if d['state'] == 'deleting':
            return {'state': 'deleting', 'done': d['done'], 'total': len(d['ids'])}
        if d['state'] == 'done':
            out = {'state': 'done', 'deleted': list(d['deleted']), 'failed': d['failed']}
            if d['failed']:
                out['error'] = "Some items are in use on the iPhone and couldn't be deleted."
            return out
        return {'state': d['state']}

    def wait_delete(self, rid, ip, timeout, gone):
        """Long-polls a delete request: answers as soon as its state or progress moves (or at the timeout)."""
        end = time.time() + timeout
        with self.cond:
            d = self.dels.get(rid)
            if d is None or d['ip'] != ip:       # only the address that asked; unknown ids are "expired"
                return {'state': 'expired'}
            seen = (d['state'], d['done'])
            while True:
                self._expire_dels()
                if gone():
                    return None
                if d['state'] in ('done', 'denied', 'expired') or (d['state'], d['done']) != seen:
                    return self.delete_answer(d)
                left = end - time.time()
                if left <= 0:
                    return self.delete_answer(d)
                self.cond.wait(min(left, 1.0))

    # pairing
    def new_pair(self, name, ip):
        """Like PBTrust: the address's pending request if it has one (same id, same code), its recent "Don't Allow"
        within 2 minutes, else a new request with a fresh 4-digit code (None when 3 are already waiting)."""
        with self.lock:
            now = time.time()
            for p in self.pairs.values():
                if p['state'] == 'pending' and now - p['created'] > self.args.pair_expire:
                    p['state'] = 'expired'
            pending = [p for p in self.pairs.values() if p['state'] == 'pending']
            mine = [p for p in pending if p['ip'] == ip]
            if mine:
                return mine[0]
            held = [p for p in self.pairs.values() if p['state'] == 'denied' and p['ip'] == ip and
                    now - p['answered'] < DENY_HOLD]
            if held:
                return max(held, key=lambda p: p['answered'])
            if len(pending) >= 3:
                return None
            rid = secrets.token_hex(8)
            p = {'id': rid, 'name': name, 'ip': ip, 'created': now, 'state': 'pending', 'token': None, 'given': False,
                 'code': '%04d' % secrets.randbelow(10000), 'answered': 0.0}
            self.pairs[rid] = p
        say('Pair request %s: Allow "%s"? This computer (%s) wants to see and download your photos and videos. Its '
            'screen shows code %s.%s' % (rid[:6], name, ip, p['code'],
                                         '' if self.approval != 'manual' else '  (type allow or deny)'))
        if self.approval == 'auto':
            threading.Timer(2.5, self.resolve, args=(rid, True)).start()
        return p

    def resolve(self, rid, allowed):
        with self.cond:
            p = self.pairs.get(rid) if rid else None
            if p is None:
                waiting = sorted((x for x in self.pairs.values() if x['state'] == 'pending'), key=lambda x: x['created'])
                p = waiting[0] if waiting else None
            if p is None or p['state'] != 'pending':
                return False
            if allowed:
                p['state'] = 'allowed'
                p['token'] = secrets.token_hex(32)
                self.tokens[p['token']] = p['name']
            else:
                p['state'] = 'denied'
            p['answered'] = time.time()
            self.cond.notify_all()
        say('%s "%s".' % ('Allowed' if allowed else "Didn't allow", p['name']))
        return True

    def wait_pair(self, rid, ip, timeout, gone):
        """Long-polls a request; gone() says the computer hung up (a reloaded page), checked every second like the
        app does."""
        end = time.time() + timeout
        with self.cond:
            while True:
                p = self.pairs.get(rid)
                if p is None or p['ip'] != ip:      # only the address that asked collects the answer
                    return 'expired', None
                if p['state'] == 'pending' and time.time() - p['created'] > self.args.pair_expire:
                    p['state'] = 'expired'
                if gone():
                    return None, None
                if p['state'] != 'pending':
                    # like the app: every "allowed" answer within 60 s of the Allow tap carries the cookie, so a
                    # poll lost to a reload (or another page at the same address) can't use it up
                    if p['state'] == 'allowed' and time.time() - p['answered'] <= 60 and p['token'] in self.tokens:
                        p['given'] = True
                        return 'allowed', p['token']
                    return p['state'], None
                left = end - time.time()
                if left <= 0:
                    return 'pending', None
                self.cond.wait(min(left, 1.0))

    def command(self, line):
        parts = line.strip().split()
        if not parts:
            return 'ok'
        cmd, arg = parts[0].lower(), (parts[1].lower() if len(parts) > 1 else '')
        if cmd in ('allow', 'deny'):
            return 'ok' if self.resolve(arg or None, cmd == 'allow') else 'nothing is waiting'
        if cmd == 'forget':
            with self.lock:
                self.tokens.clear()
            return 'forgot every computer'
        if cmd == 'uploads' and arg in ('on', 'off'):
            self.uploads = arg == 'on'
            return 'uploads ' + arg
        if cmd == 'access' and arg in ('allowed', 'denied', 'unknown'):
            self.access = arg
            return 'access ' + arg
        if cmd == 'approval' and arg in ('auto', 'manual', 'off'):
            self.approval = arg
            return 'approval ' + arg
        if cmd == 'add':
            it = self.add_sample_photo()
            return 'added ' + it['name']
        if cmd == 'edit':
            it = self.edit_newest()
            return 'edited %s (rev %d)' % (it['name'], it['rev']) if it else 'no photo to edit'
        if cmd == 'jobs' and arg in ('on', 'off'):
            self.jobs = arg == 'on'
            return 'jobs ' + arg
        if cmd == 'room' and (arg == 'auto' or arg.isdigit()):
            self.max_upload = None if arg == 'auto' else int(arg)
            return 'upload room %s' % human(self.upload_room())
        if cmd == 'slowsave' and arg in ('on', 'off'):
            self.slow_save = arg == 'on'
            return 'slow save ' + arg
        if cmd == 'deletes' and arg in ('on', 'off'):
            self.deletes = arg == 'on'
            return 'deletes ' + arg
        if cmd == 'delmode' and arg in ('auto', 'deny', 'wait'):
            self.del_mode = arg
            return 'delete requests: ' + {'auto': 'Delete after 3 s', 'deny': 'Cancel after 3 s',
                                          'wait': 'nobody answers'}[arg]
        if cmd == 'delfail' and arg.isdigit():
            self.del_fail = int(arg)
            return 'the first %d items of each delete fail' % self.del_fail
        if cmd == 'delete' and arg in ('allow', 'deny'):
            return 'ok' if self.answer_delete(None, arg == 'allow') else 'no delete request is waiting'
        if cmd == 'bump':
            return 'version %d' % self.bump()
        if cmd == 'status':
            return ('version %d, access %s, uploads %s, deletes %s, approval %s, %d trusted, %d items, upload room %s' %
                    (self.version, self.access, 'on' if self.uploads else 'off', 'on' if self.deletes else 'off',
                     self.approval, len(self.tokens), len(self.items), human(self.upload_room())))
        if cmd == 'help':
            return __doc__.split('Console commands:')[1].strip()
        return 'unknown command (try help)'


def guess_computer(ua):
    b = 'A browser'
    for key, name in (('Edg/', 'Edge'), ('OPR/', 'Opera'), ('Firefox/', 'Firefox'), ('Chrome/', 'Chrome'),
                      ('Safari/', 'Safari')):
        if key in ua:
            b = name
            break
    for key, name in (('Windows', 'Windows'), ('iPhone', 'iPhone'), ('iPad', 'iPad'), ('Mac OS X', 'Mac'),
                      ('CrOS', 'Chromebook'), ('Android', 'Android'), ('Linux', 'Linux')):
        if key in ua:
            return '%s on %s' % (b, name)
    return b


def safe_filename(name):
    out = []
    for ch in name:
        if ch.isalnum() or ch in " ._-()',":
            out.append(ch)
        else:
            out.append('_')
    s = ''.join(out).lstrip('. ')
    while len(s.encode('utf-8')) > 120:
        s = s[:-1]
    return s or 'file'


def unique_names(names):
    seen = set()
    out = []
    for n in names:
        cand = n
        stem, ext = os.path.splitext(n)
        k = 2
        while cand.lower() in seen:
            cand = '%s (%d)%s' % (stem, k, ext)
            k += 1
        seen.add(cand.lower())
        out.append(cand)
    return out


def job_id(value):
    """A download's job id from the page (random lowercase hex), or '' when it isn't one."""
    value = (value or '').strip()
    return value if JOB_RE.fullmatch(value) else ''


def parse_range(value, size):
    """Mirrors pb_http_range: (1, a, b) for one satisfiable range, (0,...) to ignore, (-1,...) for 416."""
    if not value or not value.strip().lower().startswith('bytes='):
        return 0, 0, 0
    spec = value.strip()[6:].strip()
    if ',' in spec or '-' not in spec:
        return 0, 0, 0
    a, b = spec.split('-', 1)
    a, b = a.strip(), b.strip()
    if a == '':
        if not b.isdigit():
            return 0, 0, 0
        n = int(b)
        if n == 0 or size == 0:
            return -1, 0, 0
        return 1, max(0, size - n), size - 1
    if not a.isdigit() or (b and not b.isdigit()):
        return 0, 0, 0
    start = int(a)
    end = int(b) if b else size - 1
    if b and end < start:
        return 0, 0, 0
    if start >= size:
        return -1, 0, 0
    return 1, start, min(end, size - 1)


def versioned_link(m):
    """/static/<name>?v=<old> -> /static/<name>?v=<first 12 hex of the file's SHA-1>."""
    f = os.path.join(WEB, m.group(2).decode('ascii'))
    if not os.path.isfile(f):
        return m.group(0)
    with open(f, 'rb') as fh:
        return m.group(1) + b'?v=' + hashlib.sha1(fh.read()).hexdigest()[:12].encode('ascii')


# ---------------------------------------------------------------------------------------------------- secure address
def find_openssl():
    found = shutil.which('openssl')
    if found:
        return found
    for c in (r'C:\Program Files\Git\usr\bin\openssl.exe', r'C:\Program Files\Git\mingw64\bin\openssl.exe'):
        if os.path.isfile(c):
            return c
    return None


class Tls:
    """A throwaway self-signed CA certificate for the mock's secure listener (the app uses a CA plus a server
    certificate; one self-signed certificate with CA:TRUE and the address in its SAN does for a test)."""

    def __init__(self, device, names, delay):
        self.ready_at = time.time() + max(0.0, delay)
        self.port = 0
        exe = find_openssl()
        if not exe:
            raise SystemExit('--tls-port needs the openssl command (Git for Windows has one)')
        d = os.path.join(MEDIA, 'tls')
        os.makedirs(d, exist_ok=True)
        self.key, self.cert = os.path.join(d, 'key.pem'), os.path.join(d, 'cert.pem')
        san = ','.join(['IP:127.0.0.1'] + ['IP:' + n if re.fullmatch(r'[0-9.]+', n) else 'DNS:' + n for n in sorted(names)])
        stamp = os.path.join(d, 'san.txt')
        if not (os.path.exists(self.cert) and os.path.exists(stamp) and open(stamp).read() == san + '|' + device):
            cn = 'PhotoBeam %s CA' % device
            subprocess.run([exe, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', self.key, '-out', self.cert,
                            '-days', '30', '-sha256', '-subj', '/CN=' + cn,
                            '-addext', 'subjectAltName=' + san,
                            '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                            '-addext', 'keyUsage=critical,keyCertSign,cRLSign,digitalSignature,keyEncipherment',
                            '-addext', 'extendedKeyUsage=serverAuth'],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            open(stamp, 'w').write(san + '|' + device)
        self.der = ssl.PEM_cert_to_DER_cert(open(self.cert).read())
        h = hashlib.sha256(self.der).hexdigest().upper()
        self.fingerprint = ':'.join(h[i:i + 2] for i in range(0, len(h), 2))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(self.cert, self.key)

    def ready(self):
        return self.port and time.time() >= self.ready_at

    def profile(self, device, device_id):
        """The .mobileconfig: one com.apple.security.root payload with the certificate, like PBCert's."""
        root_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, 'photobeam-ca-' + self.fingerprint)).upper()
        top_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, 'photobeam-profile-' + self.fingerprint)).upper()
        body = {
            'PayloadType': 'Configuration', 'PayloadVersion': 1, 'PayloadScope': 'User',
            'PayloadIdentifier': 'com.mbucc9000.photobeam.' + device_id,
            'PayloadUUID': top_uuid, 'PayloadDisplayName': 'PhotoBeam on ' + device,
            'PayloadDescription': 'Lets this device open PhotoBeam on %s over a secure connection.' % device,
            'PayloadOrganization': 'PhotoBeam',
            'PayloadContent': [{
                'PayloadType': 'com.apple.security.root', 'PayloadVersion': 1,
                'PayloadIdentifier': 'com.mbucc9000.photobeam.%s.ca' % device_id, 'PayloadUUID': root_uuid,
                'PayloadDisplayName': 'PhotoBeam %s CA' % device, 'PayloadCertificateFileName': 'PhotoBeam.cer',
                'PayloadContent': self.der,
            }],
        }
        return plistlib.dumps(body, fmt=plistlib.FMT_XML)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 15
    phone = None
    args = None
    tls = None          # Tls, when --tls-port is given

    def setup(self):
        if isinstance(self.request, ssl.SSLSocket):     # the handshake runs here, on this connection's thread
            self.request.settimeout(15)
            self.request.do_handshake()
        super().setup()

    def secure(self):
        return isinstance(self.connection, ssl.SSLSocket)

    def version_string(self):
        return 'PhotoBeam/1.0'

    def log_message(self, fmt, *a):
        pass

    def log_request(self, code='-', size='-'):
        path = self.path.split('?')[0]
        if self.args.verbose or not path.startswith(LOG_QUIET) or (isinstance(code, int) and code >= 400):
            say('%s %s %s' % (self.command, path[:80], code))

    # plumbing
    def send_bytes(self, status, data, ctype, headers=None, head=False):
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if not head and self.command != 'HEAD':
            self.wfile.write(data)

    def send_json(self, status, obj, headers=None):
        h = {'Cache-Control': 'no-store'}
        h.update(headers or {})
        self.send_bytes(status, json.dumps(obj).encode('utf-8'), 'application/json; charset=utf-8', h)

    def fail(self, status, msg, extra=None, close=False, headers=None):
        body = {'error': msg}
        body.update(extra or {})
        h = dict(headers or {})
        if close:
            h['Connection'] = 'close'
            self.close_connection = True
        self.send_json(status, body, h)

    def throttled_write(self, f, count):
        rate = self.args.rate * 1000 if self.args.rate else 0
        chunk = 65536
        sent = 0
        t0 = time.time()
        while sent < count:
            data = f.read(min(chunk, count - sent))
            if not data:
                raise IOError('short read')
            self.wfile.write(data)
            sent += len(data)
            if rate:
                ahead = sent / rate - (time.time() - t0)
                if ahead > 0:
                    time.sleep(ahead)
        return sent

    def client_ip(self):
        return self.client_address[0]

    def host_ok(self):
        host = (self.headers.get('Host') or '').strip().lower()
        if not host:
            return False
        if host.startswith('['):
            h, _, rest = host[1:].partition(']')
            h, port = '[' + h + ']', rest[1:] if rest.startswith(':') else ''
        else:
            h, _, port = host.partition(':')
        if port and port != str(self.server.server_address[1]):
            return False
        return h in ('localhost', '127.0.0.1', '[::1]') or h in self.server.names

    def token_ok(self):
        if self.phone.approval == 'off':
            return True
        raw = self.headers.get('Cookie')
        if not raw:
            return False
        try:
            c = http.cookies.SimpleCookie(raw)
        except http.cookies.CookieError:
            return False
        m = c.get('pb_token')
        return bool(m) and m.value in self.phone.tokens

    def computer(self):
        raw = self.headers.get('Cookie') or ''
        try:
            m = http.cookies.SimpleCookie(raw).get('pb_token')
        except http.cookies.CookieError:
            m = None
        if m and m.value in self.phone.tokens:
            return self.phone.tokens[m.value]
        return guess_computer(self.headers.get('User-Agent', ''))

    def unsafe_ok(self):
        if self.headers.get('X-PhotoBeam') == '1':
            return True
        origin = self.headers.get('Origin')
        if not origin:
            return False
        try:
            return urllib.parse.urlsplit(origin).netloc.lower() == (self.headers.get('Host') or '').lower()
        except ValueError:
            return False

    def read_body(self, limit):
        if self.headers.get('Transfer-Encoding'):
            self.fail(411, 'Send a Content-Length.', close=True)
            return None
        cl = self.headers.get('Content-Length')
        if cl is None or not cl.isdigit():
            self.fail(411, 'Send a Content-Length.', close=True)
            return None
        n = int(cl)
        if n > limit:
            self.fail(413, 'That request is too big.', close=True)
            return None
        return self.rfile.read(n)

    # routing
    def do_GET(self):
        self.route()

    def do_HEAD(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_OPTIONS(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def route(self):
        try:
            self._route()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout):
            self.close_connection = True

    def _route(self):
        if len(str(self.headers)) > 16384:
            return self.fail(431, 'The request headers are too big.', close=True)
        if not self.host_ok():
            return self.fail(421, 'Open PhotoBeam using the address shown on the iPhone.', close=True)
        parts = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parts.path)
        query = urllib.parse.parse_qs(parts.query)
        method = self.command
        if path.startswith('/__mock/') and self.args.control and self.client_ip() in ('127.0.0.1', '::1'):
            return self.send_json(200, {'result': self.phone.command(' '.join(path[8:].split('/')))})
        public = (path in PUBLIC or path.startswith('/static/') or path.startswith('/api/pair/'))
        if not public and not self.token_ok():
            # drain small bodies so the connection stays in sync
            return self.fail(401, "This computer isn't connected to the iPhone yet.", {'auth': 'needed'},
                             close=method in ('POST', 'PUT'))
        if method in ('POST', 'PUT') and not self.unsafe_ok():
            return self.fail(403, "This request didn't come from the PhotoBeam page.", close=True)

        def allow(*methods):
            if 'GET' in methods and 'HEAD' not in methods:    # like the app: a GET route answers HEAD too
                methods += ('HEAD',)
            if method not in methods:
                self.fail(405, 'That method is not allowed here.', {}, close=method in ('POST', 'PUT'),
                          headers={'Allow': ', '.join(methods)})
                return False
            return True

        if path == '/':
            if allow('GET', 'HEAD'):
                self.static('index.html', no_store=True, csp=True)
        elif path == '/api/tls':
            if allow('GET'):
                self.tls_info()
        elif path == '/PhotoBeam.mobileconfig':
            if allow('GET'):
                self.tls_profile()
        elif path.startswith('/static/'):
            if allow('GET', 'HEAD'):
                self.static(path[8:])
        elif path == '/favicon.ico':
            if allow('GET', 'HEAD'):
                self.static('favicon.png')
        elif path == '/api/hello':
            if allow('GET'):
                self.hello()
        elif path == '/api/pair':
            if allow('POST'):
                self.pair()
        elif path.startswith('/api/pair/'):
            if allow('GET'):
                self.pair_wait(path[10:])
        elif path == '/api/status':
            if allow('GET'):
                st = {'version': self.phone.version, 'access': self.phone.access, 'uploads': self.phone.uploads,
                      'deletes': self.phone.deletes, 'maxUpload': self.phone.upload_room()}
                if self.phone.jobs:
                    with self.phone.lock:
                        st['done'] = list(self.phone.done_jobs)
                self.send_json(200, st)
        elif path == '/api/delete':
            if allow('POST'):
                self.delete_start()
        elif path.startswith('/api/delete/'):
            if allow('GET'):
                self.delete_wait(path[12:])
        elif path in ('/api/library', '/api/zip', '/api/upload') or path.startswith(('/api/thumb/', '/api/preview/',
                                                                                         '/api/original/')):
            self.library_route(method, path, query)
        else:
            self.fail(404, "There's nothing here.", close=method in ('POST', 'PUT'))

    def tls_info(self):
        t = self.tls
        out = {'https': bool(t and t.ready()), 'secure': self.secure()}
        if t and t.ready():
            out['port'] = t.port
            out['fingerprint'] = t.fingerprint
        out['profile'] = '/PhotoBeam.mobileconfig'
        self.send_json(200, out)

    def tls_profile(self):
        t = self.tls
        if not (t and t.ready()):
            return self.fail(503, "The secure address isn't ready yet. Try again in a minute.")
        self.send_bytes(200, t.profile(self.phone.device, self.phone.device_id), 'application/x-apple-aspen-config',
                        {'Cache-Control': 'no-store',
                         'Content-Disposition': 'attachment; filename="PhotoBeam.mobileconfig"'})

    def static(self, name, no_store=False, csp=False):
        if not name or '/' in name or '\\' in name or '..' in name:
            return self.fail(404, "There's nothing here.")
        p = os.path.join(WEB, name)
        if not os.path.isfile(p):
            return self.fail(404, "There's nothing here.")
        ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
        data = open(p, 'rb').read()
        if name == 'index.html':
            # like the app: each linked static file gets ?v=<hash of its content>, so a changed file is never stale
            data = re.sub(rb'(/static/([A-Za-z0-9_.-]+))\?v=[A-Za-z0-9._-]*', versioned_link, data)
        cache = 'no-store' if (no_store or self.args.dev) else 'max-age=86400'
        headers = {'Cache-Control': cache}
        if csp:
            # like PBServer: the plain page may probe the secure address with an image
            policy = CSP
            t = self.tls
            if t and t.ready() and not self.secure():
                h = (self.headers.get('Host') or '127.0.0.1').strip()
                h = h[:h.index(']') + 1] if h.startswith('[') else h.split(':')[0]
                origin = 'https://' + h + ('' if t.port == 443 else ':%d' % t.port)
                policy = policy.replace("img-src 'self' blob: data:;", "img-src 'self' blob: data: %s;" % origin)
            headers['Content-Security-Policy'] = policy
        self.send_bytes(200, data, MIME.get(ext, 'application/octet-stream'), headers)

    def hello(self):
        ph = self.phone
        auth = self.token_ok()
        out = {'app': 'PhotoBeam', 'version': '1.0.0', 'device': ph.device, 'auth': 'ok' if auth else 'needed',
               'approval': ph.approval != 'off'}
        if auth:     # the rest only for a connected computer
            out.update({'model': 'iPhone 5', 'ios': '6.1.2', 'deviceId': ph.device_id, 'uploads': ph.uploads,
                        'deletes': ph.deletes, 'access': ph.access})
        self.send_json(200, out)

    def pair(self):
        if self.phone.approval == 'off':     # nothing to ask
            return self.fail(409, 'This iPhone lets computers connect without asking now. Reload this page.',
                             close=self.drain())
        body = self.read_body(4096)
        if body is None:
            return
        try:
            name = str(json.loads(body.decode('utf-8') or '{}').get('computer') or '').strip()
        except (ValueError, AttributeError):
            name = ''
        name = name[:40].strip() or guess_computer(self.headers.get('User-Agent', ''))
        p = self.phone.new_pair(name, self.client_ip())
        if p is None:
            return self.fail(429, 'Too many computers are waiting. Answer them on the iPhone first.')
        self.send_json(200, {'request': p['id'], 'code': p['code']})

    def peer_closed(self):
        """The computer hung up (data waiting to be read is a pipelined request, not a hang-up)."""
        try:
            readable, _, _ = select.select([self.connection], [], [], 0)
            return bool(readable) and self.connection.recv(1, socket.MSG_PEEK) == b''
        except (OSError, ValueError):
            return True

    def pair_wait(self, rid):
        state, token = self.phone.wait_pair(rid.lower(), self.client_ip(), self.args.longpoll, self.peer_closed)
        if state is None:
            self.close_connection = True
            return
        headers = {}
        if token:
            headers['Set-Cookie'] = 'pb_token=%s; Path=/; Max-Age=31536000; HttpOnly; SameSite=Strict' % token
        self.send_json(200, {'state': state}, headers)

    def delete_start(self):
        """POST /api/delete {"ids":[...]}: 202 {"request","count","skipped"}; the iPhone then asks the person."""
        ph = self.phone
        if ph.access == 'denied':
            return self.fail(403, "PhotoBeam isn't allowed to see your photos. Turn it on in Settings > Privacy > "
                                  "Photos.", {'access': 'denied'}, close=self.drain())
        if ph.access == 'unknown':
            return self.fail(503, "Your photos aren't ready yet.", close=self.drain())
        if not ph.deletes:
            return self.fail(403, 'Deleting is turned off on the iPhone.', close=self.drain())
        if self.headers.get('X-PhotoBeam') != '1':
            return self.fail(403, "This request isn't allowed.", close=True)
        if 'application/json' not in (self.headers.get('Content-Type') or '').lower():
            return self.fail(400, 'Send the items to delete as JSON.', close=self.drain())
        body = self.read_body(1 << 20)
        if body is None:
            return
        try:
            ids = json.loads(body.decode('utf-8')).get('ids')
        except (ValueError, AttributeError, UnicodeDecodeError):
            ids = None
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            return self.fail(400, 'Send the items to delete as a list.')
        if not ids:
            return self.fail(400, 'Choose some photos first.')
        if len(ids) > 5000:
            return self.fail(400, 'Up to 5,000 items can be deleted at a time.')
        d, why = ph.new_delete(ids, self.client_ip())
        if why == 'busy':
            return self.fail(409, 'The iPhone is already handling a delete. Try again in a moment.')
        if why == 'none':
            return self.fail(400, 'Only Camera Roll items can be deleted.')
        self.send_json(202, {'request': d['id'], 'count': len(d['ids']), 'skipped': d['skipped']})

    def delete_wait(self, rid):
        out = self.phone.wait_delete(rid.lower(), self.client_ip(), self.args.longpoll, self.peer_closed)
        if out is None:
            self.close_connection = True
            return
        self.send_json(200, out)

    def library_route(self, method, path, query):
        ph = self.phone
        if ph.access == 'denied':
            return self.fail(403, "PhotoBeam isn't allowed to see your photos. Turn it on in Settings > Privacy > "
                                  "Photos.", {'access': 'denied'}, close=method in ('POST', 'PUT'))
        if ph.access == 'unknown' and path != '/api/upload':
            return self.fail(503, "Your photos aren't ready yet.", close=method in ('POST', 'PUT'))
        if path == '/api/library':
            if method == 'GET':
                return self.send_bytes(200, ph.library_json(), 'application/json; charset=utf-8', {'Cache-Control': 'no-store'})
        elif path == '/api/zip':
            if method == 'POST':
                return self.zip()
        elif path == '/api/upload':
            if method == 'PUT':
                return self.upload(query)
        else:
            kind, _, iid = path[5:].partition('/')
            if method in ('GET', 'HEAD'):
                it = ph.items.get(iid)
                if it is None:
                    return self.fail(404, 'That photo is gone.')
                if kind == 'thumb':
                    return self.image(it, ph.thumbs, 240, 82)
                if kind == 'preview':
                    return self.image(it, ph.previews, 1136, 85)
                return self.original(it, query)
        want = 'POST' if path == '/api/zip' else 'PUT' if path == '/api/upload' else 'GET, HEAD'
        return self.fail(405, 'That method is not allowed here.', close=method in ('POST', 'PUT'), headers={'Allow': want})

    def image(self, it, cache, longest, q):
        data = self.phone.jpeg(it, cache, longest, q)
        if data is None:
            return self.fail(404, 'That photo is gone.')
        if self.args.slow_thumbs:
            time.sleep(self.args.slow_thumbs / 1000.0)
        self.send_bytes(200, data, 'image/jpeg', {'Cache-Control': 'private, max-age=31536000'})

    def original(self, it, query):
        size = os.path.getsize(it['path'])
        inline = query.get('inline', [''])[0] == '1'
        ext = it['name'].rsplit('.', 1)[-1].lower()
        ctype = 'video/mp4' if (inline and ext == 'mov') else MIME.get(ext, 'application/octet-stream')
        disp = '%s; filename="%s"' % ('inline' if inline else 'attachment', it['name'].replace('"', '_'))
        headers = {
            'Accept-Ranges': 'bytes', 'Content-Disposition': disp, 'ETag': '"%s-%d"' % (it['id'], size),
            'Last-Modified': email.utils.formatdate(it['date'] / 1000.0, usegmt=True),
            'Cache-Control': 'private, max-age=31536000',
        }
        if_range = self.headers.get('If-Range')     # a Range only counts for the same file, like the app
        honor = not if_range or if_range in (headers['ETag'], headers['Last-Modified'])
        kind, a, b = parse_range(self.headers.get('Range'), size) if honor else (0, 0, 0)
        if kind < 0:
            headers['Content-Range'] = 'bytes */%d' % size
            return self.send_json(416, {'error': "That part of the file doesn't exist."}, headers)
        status, start, end = (206, a, b) if kind > 0 else (200, 0, size - 1)
        if self.args.first_byte and self.command != 'HEAD':
            time.sleep(self.args.first_byte / 1000.0)
        count = end - start + 1 if size else 0
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(count))
        if status == 206:
            self.send_header('Content-Range', 'bytes %d-%d/%d' % (start, end, size))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command == 'HEAD':
            return
        with open(it['path'], 'rb') as f:
            f.seek(start)
            self.throttled_write(f, count)
        if status == 200 and not inline:
            say('Transfer: sent %s (%s) to %s' % (it['name'], human(size), self.computer()))
            self.phone.job_done(job_id(query.get('job', [''])[0]))

    def zip(self):
        body = self.read_body(1 << 20)
        if body is None:
            return
        form = urllib.parse.parse_qs(body.decode('utf-8', 'replace'))
        ids = [i for i in (form.get('ids', [''])[0]).split(',') if i]
        if not ids:
            return self.fail(400, 'Choose some photos first.')
        if len(ids) > 5000:
            return self.fail(400, 'A ZIP can hold up to 5,000 items. Choose fewer.')
        items = [self.phone.items[i] for i in ids if i in self.phone.items]
        if not items:
            return self.fail(404, 'Those photos are gone.')
        name = safe_filename(form.get('name', [''])[0].strip()) if form.get('name', [''])[0].strip() else ''
        if not name or name == 'file':
            name = 'iPhone Photos ' + time.strftime('%Y-%m-%d')
        names = unique_names([it['name'] for it in items])
        spool = tempfile.SpooledTemporaryFile(max_size=64 << 20, dir=MEDIA)
        with zipfile.ZipFile(spool, 'w', zipfile.ZIP_STORED, allowZip64=True) as z:
            for it, n in zip(items, names):
                zi = zipfile.ZipInfo(n, date_time=max(time.localtime(it['date'] / 1000.0)[:6], (1980, 1, 1, 0, 0, 0)))
                zi.compress_type = zipfile.ZIP_STORED
                with open(it['path'], 'rb') as src, z.open(zi, 'w', force_zip64=it['size'] > 0xFFFF0000) as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
        size = spool.tell()
        spool.seek(0)
        self.send_response(200)
        self.send_header('Content-Type', 'application/zip')
        self.send_header('Content-Length', str(size))
        self.send_header('Content-Disposition', 'attachment; filename="%s.zip"' % name)
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.throttled_write(spool, size)
        spool.close()
        say('Transfer: sent %d items (ZIP, %s) to %s' % (len(items), human(size), self.computer()))
        self.phone.job_done(job_id(form.get('job', [''])[0]))

    def drain(self):
        """Reads a small unwanted body so an early error reaches the browser cleanly; big ones close instead."""
        cl = self.headers.get('Content-Length') or ''
        if cl.isdigit() and int(cl) <= (8 << 20):
            left = int(cl)
            while left > 0:
                data = self.rfile.read(min(65536, left))
                if not data:
                    break
                left -= len(data)
            return False
        return True

    def upload(self, query):
        """In PBServer's order; every answer before the body is read comes from the headers alone."""
        if not self.phone.uploads:
            return self.fail(403, 'Uploads are turned off on the iPhone.', close=self.drain())
        if self.headers.get('X-PhotoBeam') != '1':
            return self.fail(403, "This request isn't allowed.", close=True)
        cl = self.headers.get('Content-Length')
        if self.headers.get('Transfer-Encoding') or cl is None or not cl.isdigit():
            return self.fail(411, 'Send the file with a Content-Length.', close=True)
        n = int(cl)
        if n == 0:
            return self.fail(400, 'That file is empty.')
        if n > MAX_UPLOAD:
            return self.fail(413, "Files over 4 GB can't be added.", close=True)
        name = os.path.basename((query.get('name', [''])[0] or '').replace('\\', '/'))
        if not name:
            return self.fail(400, 'The file name is missing or too long.', close=self.drain())
        ext = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
        if ext in ('heic', 'heif'):
            return self.fail(415, "HEIC photos can't be opened on iOS 6. Export them as JPEG first.", close=self.drain())
        if ext not in UPLOAD_EXTS:
            return self.fail(415, 'PhotoBeam can add JPEG, PNG and GIF photos and MOV, MP4 and M4V videos.',
                             close=self.drain())
        if ext in PHOTO_EXTS and n > MAX_PHOTO:
            return self.fail(413, "Photos over 64 MB can't be added.", close=self.drain())
        ph = self.phone
        with ph.lock:
            full = n > ph.upload_room()
            if not full:
                ph.reserved += 2 * n
        if full:
            return self.fail(507, "There isn't enough free space on the iPhone for this file.", close=self.drain())
        tmp = os.path.join(MEDIA, 'incoming', secrets.token_hex(8) + '.' + ext)
        who = self.computer()
        rate = self.args.rate * 1000 if self.args.rate else 0
        got = 0
        t0 = time.time()
        try:
            try:
                with open(tmp, 'wb') as f:
                    while got < n:
                        data = self.rfile.read(min(65536, n - got))
                        if not data:
                            raise IOError('short body')
                        f.write(data)
                        got += len(data)
                        if rate:
                            ahead = got / rate - (time.time() - t0)
                            if ahead > 0:
                                time.sleep(ahead)
            except (IOError, OSError):
                if os.path.exists(tmp):
                    os.remove(tmp)
                self.close_connection = True
                return
            if ph.slow_save:
                # the save outlives the wait: accepted (202), the temp file stays until the Camera Roll has it
                threading.Timer(4.0, self.save_upload, args=(tmp, name, ext, n, who)).start()
                say('Transfer: received %s (%s) from %s, still saving' % (name, human(n), who))
                return self.send_json(202, {'ok': True, 'saving': True})
            time.sleep(0.8)   # the Camera Roll takes a moment
            it, err = self.save_upload(tmp, name, ext, n, who)
            if it is None:
                return self.fail(415, err)
            self.send_json(200, {'ok': True})
        finally:
            with ph.lock:
                ph.reserved -= 2 * n

    def save_upload(self, tmp, name, ext, n, who):
        """Moves the received file into the library: (item, None), or (None, error sentence)."""
        dest = os.path.join(MEDIA, 'uploaded', os.path.basename(tmp))
        if ext in ('mov', 'mp4', 'm4v'):
            shutil.move(tmp, dest)
            poster = dest + '.poster.jpg'
            w, h, dur = 640, 360, 0.0
            ff = ffmpeg_path()
            ok = False
            if ff:
                try:
                    subprocess.run([ff, '-hide_banner', '-loglevel', 'error', '-y', '-i', dest, '-frames:v', '1',
                                    '-q:v', '3', poster], check=True, timeout=60)
                    with Image.open(poster) as im:
                        w, h = im.size
                    ok = True
                except (subprocess.SubprocessError, OSError):
                    ok = False
            if not ok:
                os.remove(dest)
                return None, "This video can't be played on iOS 6."
            it = self.phone.add_item(dest, name, 'video', w, h, dur, poster)
        else:
            try:
                with Image.open(tmp) as im:
                    im.verify()
                with Image.open(tmp) as im:
                    w, h = ImageOps.exif_transpose(im).size
            except Exception:  # noqa: BLE001 - anything Pillow can't read is not a photo
                os.remove(tmp)
                return None, "This photo can't be opened."
            shutil.move(tmp, dest)
            it = self.phone.add_item(dest, name, 'photo', w, h)
        say('Transfer: received %s (%s) from %s, saved as %s' % (name, human(n), who, it['name']))
        return it, None


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        # a browser closing an idle keep-alive connection is not worth a traceback
        if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, socket.timeout,
                                          ssl.SSLError, ssl.SSLEOFError)):
            return
        super().handle_error(request, client_address)


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        return s.getsockname()[0]
    except OSError:
        return ''
    finally:
        s.close()


def console(phone, server):
    for line in sys.stdin:
        line = line.strip()
        if line in ('quit', 'exit'):
            threading.Thread(target=server.shutdown, daemon=True).start()
            return
        if line:
            say(phone.command(line))


def main():
    ap = argparse.ArgumentParser(description='Mock PhotoBeam phone server for the web portal.')
    ap.add_argument('--port', type=int, default=8765)
    ap.add_argument('--approval', choices=('auto', 'manual', 'off'),
                    default=os.environ.get('PB_MOCK_APPROVAL', 'auto') if os.environ.get('PB_MOCK_APPROVAL') in
                    ('auto', 'manual', 'off') else 'auto')
    ap.add_argument('--uploads', choices=('on', 'off'), default='on')
    ap.add_argument('--access', choices=('allowed', 'denied', 'unknown'), default='allowed')
    ap.add_argument('--device', default="Taylor's iPhone")
    ap.add_argument('--rate', type=float, default=0, help='throttle transfers to this many KB/s')
    ap.add_argument('--slow-thumbs', type=int, default=0, help='delay each thumbnail/preview by this many ms')
    ap.add_argument('--extra', type=int, default=0, help='add this many extra Camera Roll items (stress test)')
    ap.add_argument('--longpoll', type=float, default=25.0)
    ap.add_argument('--pair-expire', type=float, default=120.0)
    ap.add_argument('--max-upload', type=int, default=None, help='the iPhone has room for files up to this size')
    ap.add_argument('--slow-save', action='store_true', help='uploads answer 202 "saving" and land a bit later')
    ap.add_argument('--no-deletes', action='store_true', help='"Allow Deleting" is off on the iPhone')
    ap.add_argument('--delete-deny', action='store_true', help='delete requests get Cancel on the iPhone after 3 s')
    ap.add_argument('--delete-timeout', action='store_true',
                    help='nobody answers delete requests; they expire after 15 s')
    ap.add_argument('--delete-fail', type=int, default=0, help="the first N items of each delete can't be deleted")
    ap.add_argument('--tls-port', type=int, default=0, help='also serve over TLS on this port (self-signed)')
    ap.add_argument('--tls-delay', type=float, default=0.0, help='the certificate takes this many seconds to make')
    ap.add_argument('--first-byte', type=int, default=0, help='delay before the first byte of each original (ms)')
    ap.add_argument('--dev', action='store_true')
    ap.add_argument('--control', action='store_true')
    ap.add_argument('--lan', action='store_true')
    ap.add_argument('--verbose', action='store_true')
    args = ap.parse_args()

    phone = Phone(args)
    Handler.phone = phone
    Handler.args = args
    server = Server(('0.0.0.0' if args.lan else '127.0.0.1', args.port), Handler)
    names = set()
    host = socket.gethostname().split('.')[0].lower()
    names.add(host + '.local')
    if args.lan:
        ip = lan_ip()
        if ip:
            names.add(ip)
    server.names = names
    tls_server = None
    if args.tls_port:
        Handler.tls = Tls(phone.device, names, args.tls_delay)
        Handler.tls.port = args.tls_port
        tls_server = Server(('0.0.0.0' if args.lan else '127.0.0.1', args.tls_port), Handler)
        tls_server.names = names
        tls_server.socket = Handler.tls.ctx.wrap_socket(tls_server.socket, server_side=True,
                                                        do_handshake_on_connect=False)
        threading.Thread(target=tls_server.serve_forever, kwargs={'poll_interval': 0.5}, daemon=True).start()
        say('Secure address: https://127.0.0.1:%d (self-signed; fingerprint %s...)%s' % (
            args.tls_port, Handler.tls.fingerprint[:23],
            ' ready in %.0f s' % args.tls_delay if args.tls_delay else ''))
    say('PhotoBeam mock on http://localhost:%d  (approval %s, uploads %s, deletes %s (%s), access %s, %d items)' % (
        args.port, args.approval, args.uploads, 'on' if phone.deletes else 'off', phone.del_mode, args.access,
        len(phone.items)))
    if args.lan and len(names) > 1:
        say('On the LAN: http://%s:%d' % (sorted(n for n in names if not n.endswith('.local'))[0], args.port))
    if sys.stdin and sys.stdin.isatty():
        threading.Thread(target=console, args=(phone, server), daemon=True).start()
    elif sys.stdin:
        threading.Thread(target=console, args=(phone, server), daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        say('Stopped.')


if __name__ == '__main__':
    main()
