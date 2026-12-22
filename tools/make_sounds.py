"""PhotoBeam's two UI sounds as CAF (16-bit mono little-endian linear PCM).

    py -3 tools/make_sounds.py     app/Resources/sounds/tick.caf (a soft tick when a transfer finishes)
                                   app/Resources/sounds/chime.caf (two soft notes when a computer is allowed)
"""
import math
import os
import random
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..'))
OUT = os.path.join(ROOT, 'app', 'Resources', 'sounds')

RATE = 44100
CHIME_RATE = 22050   # the chime has nothing above 4 kHz


def write_caf(path, samples, rate):
    pcm = b''.join(struct.pack('<h', max(-32767, min(32767, int(round(v * 32767))))) for v in samples)
    head = b'caff' + struct.pack('>HH', 1, 0)
    # desc: sample rate, 'lpcm', flags (2 = little endian), bytes/packet, frames/packet, channels, bits
    desc = b'desc' + struct.pack('>q', 32) + struct.pack('>d', float(rate)) + b'lpcm' + \
        struct.pack('>IIIII', 2, 2, 1, 1, 16)
    data = b'data' + struct.pack('>q', len(pcm) + 4) + struct.pack('>I', 0) + pcm
    with open(path, 'wb') as fh:
        fh.write(head + desc + data)
    print('wrote', os.path.relpath(path, ROOT))


def normalize(s, peak):
    m = max(1e-9, max(abs(v) for v in s))
    return [v * peak / m for v in s]


def one_pole_hp(s, a=0.97):
    out, prev_x, prev_y = [], 0.0, 0.0
    for x in s:
        y = a * (prev_y + x - prev_x)
        out.append(y)
        prev_x, prev_y = x, y
    return out


def snd_tick():
    """A soft printer tick."""
    r = random.Random(502)
    n = int(RATE * 0.05)
    s = []
    for i in range(n):
        t = i / RATE
        v = (math.sin(2 * math.pi * 3300 * t) * 0.5 + math.sin(2 * math.pi * 5100 * t) * 0.25) * math.exp(-t / 0.004)
        if t < 0.0015:
            v += r.uniform(-1, 1) * 0.8
        v += math.sin(2 * math.pi * 900 * t) * 0.25 * math.exp(-t / 0.008)
        s.append(v)
    s = one_pole_hp(s, 0.97)
    s = [v * (1 if i < n - 200 else (n - i) / 200) for i, v in enumerate(s)]
    return normalize(s, 0.42)


def snd_chime():
    """Two soft bell notes, G5 then C6."""
    RATE = CHIME_RATE
    n = int(RATE * 1.0)
    s = [0.0] * n
    for t0, f0, amp in ((0.0, 783.99, 0.85), (0.15, 1046.50, 1.0)):
        i0 = int(t0 * RATE)
        for i in range(i0, n):
            t = (i - i0) / RATE
            att = min(1.0, t / 0.004)
            v = (math.sin(2 * math.pi * f0 * t) * math.exp(-t / 0.42) +
                 0.28 * math.sin(2 * math.pi * f0 * 2 * t) * math.exp(-t / 0.22) +
                 0.10 * math.sin(2 * math.pi * f0 * 3 * t) * math.exp(-t / 0.12) +
                 0.12 * math.sin(2 * math.pi * f0 * 2.76 * t) * math.exp(-t / 0.08))
            s[i] += amp * att * v
    s = [v * (1 if i < n - 2200 else (n - i) / 2200) for i, v in enumerate(s)]
    return normalize(s, 0.55)


def main():
    os.makedirs(OUT, exist_ok=True)
    write_caf(os.path.join(OUT, 'tick.caf'), snd_tick(), RATE)
    write_caf(os.path.join(OUT, 'chime.caf'), snd_chime(), CHIME_RATE)


if __name__ == '__main__':
    main()
