#!/usr/bin/env python3
"""Checks the ZIP archives that tests/host/pbtest writes (OUTDIR/*.zip + *.zip.manifest).

For every archive:
  * an independent model of the layout predicts the exact file size, every offset and which records use ZIP64
  * Python zipfile: names, sizes, method, flags, versions, attributes, DOS dates, extended timestamps, ZIP64 extras,
    CRC (against content regenerated here), testzip(), and a byte compare of every entry up to 4 MB
  * a raw sequential walk of every record from offset 0 (local header, data, data descriptor, central directory,
    ZIP64 end record and locator, end record), the way streaming unzippers read
  * Info-ZIP `unzip -tq`, and for the small archives a real extraction (names, bytes, mtimes, permissions)
Usage: zipcheck.py OUTDIR    Exit 0 only when every archive passes. Run with the same TZ as pbtest.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib

LIMIT = 0xFFFFFFFF
EDGE = 65536
K_PAT, K_SPARSE, K_ZERO = 0, 1, 2
P512 = bytes((k * 131) & 0xFF for k in range(512))
ADD = [bytes((x + c) & 0xFF for x in range(256)) for c in range(256)]
ZERO_MB = bytes(1 << 20)
SMALL = 4 << 20


def pat_bytes(seed, start, end):
    """Bytes of the test pattern (o*131 + seed*17 + (o >> 9)) & 0xFF for offsets [start, end)."""
    out = []
    o = start
    while o < end:
        blk = o >> 9
        base = blk << 9
        piece = P512.translate(ADD[(seed * 17 + blk) & 0xFF])
        hi = min(end - base, 512)
        out.append(piece[o - base:hi])
        o = base + hi
    return b"".join(out)


def content_chunks(kind, seed, size):
    if kind == K_ZERO:
        for o in range(0, size, 1 << 20):
            yield ZERO_MB[:min(1 << 20, size - o)]
        return
    if kind == K_SPARSE:
        hi = size - EDGE if size > EDGE else 0
        if hi > EDGE:
            yield pat_bytes(seed, 0, EDGE)
            for o in range(EDGE, hi, 1 << 20):
                yield ZERO_MB[:min(1 << 20, hi - o)]
            yield pat_bytes(seed, hi, size)
            return
    for o in range(0, size, 1 << 20):
        yield pat_bytes(seed, o, min(size, o + (1 << 20)))


def expected_crc(kind, seed, size):
    crc = 0
    for c in content_chunks(kind, seed, size):
        crc = zlib.crc32(c, crc)
    return crc


def dos_tuple(mtime):
    t = time.localtime(mtime)
    if t.tm_year < 1980:
        return (1980, 1, 1, 0, 0, 0)
    if t.tm_year > 2107:
        return (2107, 12, 31, 23, 59, 58)
    return (t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, min(t.tm_sec, 59) // 2 * 2)


def dos_words(mtime):
    y, mo, d, h, mi, s = dos_tuple(mtime)
    return ((h << 11) | (mi << 5) | (s // 2), ((y - 1980) << 9) | (mo << 5) | d)


def ut_value(mtime):
    return max(0, min(mtime, 0x7FFFFFFF))


def read_manifest(path):
    archive = None
    entries = []
    with open(path, "r", encoding="utf-8", newline="\n") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if parts[0] == "archive":
                archive = dict(file=parts[1], count=int(parts[2]), forced=parts[3] == "1", total=int(parts[4]))
            elif parts[0] == "entry":
                entries.append(dict(name=parts[1], kind=int(parts[2]), seed=int(parts[3]), size=int(parts[4]),
                                    mtime=int(parts[5])))
    if archive is None or archive["count"] != len(entries):
        raise ValueError("bad manifest " + path)
    return archive, entries


def model(entries, forced):
    """The layout pb_zip promises, computed independently."""
    pos = 0
    cd = 0
    any64 = False
    for e in entries:
        n = len(e["name"].encode("utf-8"))
        e["offset"] = pos
        e["off64"] = forced or pos >= LIMIT
        e["z64"] = e["off64"] or e["size"] >= LIMIT
        any64 = any64 or e["z64"]
        pos += 30 + n + 9 + (20 if e["z64"] else 0) + e["size"] + (24 if e["z64"] else 16)
        cd += 46 + n + 9 + ((4 + 16 + (8 if e["off64"] else 0)) if e["z64"] else 0)
    end64 = forced or any64 or len(entries) > 65534 or pos >= LIMIT or cd >= LIMIT
    total = pos + cd + (76 if end64 else 0) + 22
    return dict(cd_off=pos, cd_size=cd, end64=end64, total=total)


def parse_extra(raw):
    out = {}
    i = 0
    while i < len(raw):
        if len(raw) - i < 4:
            raise ValueError("truncated extra")
        tag, size = struct.unpack_from("<HH", raw, i)
        if i + 4 + size > len(raw):
            raise ValueError("extra field past the end")
        if tag in out:
            raise ValueError("repeated extra %04x" % tag)
        out[tag] = raw[i + 4:i + 4 + size]
        i += 4 + size
    return out


class Fail(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Fail(msg)


def check_zipfile(path, arch, entries, lay):
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        need(len(infos) == len(entries), "zipfile sees %d entries, want %d" % (len(infos), len(entries)))
        lower = set()
        for info, e in zip(infos, entries):
            name = e["name"]
            need(info.filename == name, "name %r != %r" % (info.filename, name))
            need(name.lower() not in lower, "duplicate name " + name)
            lower.add(name.lower())
            need(info.file_size == e["size"] and info.compress_size == e["size"], name + ": sizes")
            need(info.compress_type == zipfile.ZIP_STORED, name + ": method")
            need(info.flag_bits == 0x0808, name + ": flags %04x" % info.flag_bits)
            ver = 45 if e["z64"] else 20
            need(info.extract_version == ver and info.create_version == ver, name + ": versions")
            need(info.create_system == 3 and info.external_attr == 0x81A40000, name + ": attributes")
            need(info.header_offset == e["offset"], name + ": offset %d != %d" % (info.header_offset, e["offset"]))
            need(info.date_time == dos_tuple(e["mtime"]), name + ": date %r != %r" % (info.date_time,
                                                                                         dos_tuple(e["mtime"])))
            need(info.CRC == e["crc"], name + ": CRC %08x != %08x" % (info.CRC, e["crc"]))
            ex = parse_extra(info.extra)
            need(0x5455 in ex, name + ": no extended timestamp")
            need(ex[0x5455] == struct.pack("<BI", 1, ut_value(e["mtime"])), name + ": extended timestamp")
            if e["z64"]:
                want = struct.pack("<QQ", e["size"], e["size"])
                if e["off64"]:
                    want += struct.pack("<Q", e["offset"])
                need(ex.get(0x0001) == want, name + ": central ZIP64 extra")
            else:
                need(0x0001 not in ex, name + ": unexpected ZIP64 extra")
            need(set(ex) <= {0x5455, 0x0001}, name + ": unexpected extra fields")
        bad = zf.testzip()
        need(bad is None, "testzip: bad entry %r" % bad)
        for info, e in zip(infos, entries):
            if e["size"] <= SMALL:
                data = zf.read(info)
                need(data == b"".join(content_chunks(e["kind"], e["seed"], e["size"])), e["name"] + ": bytes")


def check_raw(path, arch, entries, lay):
    forced = arch["forced"]
    with open(path, "rb") as f:
        pos = 0
        for e in entries:
            name = e["name"].encode("utf-8")
            z64 = e["z64"]
            f.seek(pos)
            h = f.read(30)
            sig, ver, flags, method, dtime, ddate, crc, csz, usz, nl, xl = struct.unpack("<IHHHHHIIIHH", h)
            need(sig == 0x04034b50, "%s: local header signature at %d" % (e["name"], pos))
            need(ver == (45 if z64 else 20) and flags == 0x0808 and method == 0, e["name"] + ": local fields")
            need((dtime, ddate) == dos_words(e["mtime"]), e["name"] + ": local DOS time")
            need(crc == 0, e["name"] + ": local crc must be 0 (bit 3)")
            need((csz, usz) == ((LIMIT, LIMIT) if z64 else (0, 0)), e["name"] + ": local size fields")
            need(f.read(nl) == name, e["name"] + ": local name")
            extra = f.read(xl)
            want = struct.pack("<HHBI", 0x5455, 5, 1, ut_value(e["mtime"]))
            if z64:
                want += struct.pack("<HHQQ", 1, 16, e["size"], e["size"])
            need(extra == want, e["name"] + ": local extra")
            data = pos + 30 + nl + xl
            f.seek(data + e["size"])
            if z64:
                dd = struct.unpack("<IIQQ", f.read(24))
            else:
                dd = struct.unpack("<IIII", f.read(16))
            need(dd == (0x08074b50, e["crc"], e["size"], e["size"]), e["name"] + ": data descriptor %r" % (dd,))
            pos = data + e["size"] + (24 if z64 else 16)
        need(pos == lay["cd_off"], "central directory offset")
        f.seek(pos)
        for e in entries:
            name = e["name"].encode("utf-8")
            z64, off64 = e["z64"], e["off64"]
            h = f.read(46)
            (sig, made, ver, flags, method, dtime, ddate, crc, csz, usz, nl, xl, cl, disk, iattr, eattr,
             off) = struct.unpack("<IHHHHHHIIIHHHHHII", h)
            v = 45 if z64 else 20
            need(sig == 0x02014b50, e["name"] + ": central signature")
            need(made == 0x0300 | v and ver == v and flags == 0x0808 and method == 0, e["name"] + ": central fields")
            need((dtime, ddate) == dos_words(e["mtime"]) and crc == e["crc"], e["name"] + ": central time/crc")
            need((csz, usz) == ((LIMIT, LIMIT) if z64 else (e["size"], e["size"])), e["name"] + ": central sizes")
            need(cl == 0 and disk == 0 and iattr == 0 and eattr == 0x81A40000, e["name"] + ": central attrs")
            need(off == (LIMIT if off64 else e["offset"]), e["name"] + ": central offset field")
            need(f.read(nl) == name, e["name"] + ": central name")
            want = struct.pack("<HHBI", 0x5455, 5, 1, ut_value(e["mtime"]))
            if z64:
                want += struct.pack("<HHQQ", 1, 24 if off64 else 16, e["size"], e["size"])
                if off64:
                    want += struct.pack("<Q", e["offset"])
            need(f.read(xl) == want, e["name"] + ": central extra")
        need(f.tell() == lay["cd_off"] + lay["cd_size"], "central directory size")
        count = len(entries)
        if lay["end64"]:
            rec = f.tell()
            r = struct.unpack("<IQHHIIQQQQ", f.read(56))
            need(r == (0x06064b50, 44, 0x0300 | 45, 45, 0, 0, count, count, lay["cd_size"], lay["cd_off"]),
                 "ZIP64 end record %r" % (r,))
            loc = struct.unpack("<IIQI", f.read(20))
            need(loc == (0x07064b50, 0, rec, 1), "ZIP64 locator %r" % (loc,))
        eocd = struct.unpack("<IHHHHIIH", f.read(22))
        if forced:
            want = (0x06054b50, 0, 0, 0xFFFF, 0xFFFF, LIMIT, LIMIT, 0)
        else:
            c16 = min(count, 0xFFFF)
            want = (0x06054b50, 0, 0, c16, c16, min(lay["cd_size"], LIMIT), min(lay["cd_off"], LIMIT), 0)
        need(eocd == want, "end record %r, want %r" % (eocd, want))
        need(f.tell() == os.path.getsize(path), "bytes after the end record")


def run_unzip(args):
    env = dict(os.environ, LC_ALL="C.UTF-8", LANG="C.UTF-8")
    p = subprocess.run(["unzip"] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def check_unzip(path, arch, entries):
    rc, out = run_unzip(["-tq", path])
    if not entries:
        need(rc in (0, 1) and "zipfile is empty" in out, "unzip -t on an empty archive: rc %d %r" % (rc, out))
        return
    need(rc == 0 and "No errors detected" in out, "unzip -t: rc %d: %s" % (rc, out.strip()[-400:]))
    low = out.lower().replace("no errors detected", "")
    need("warning" not in low and "error" not in low, "unzip -t printed: " + out.strip()[-400:])


def check_extract(path, entries):
    """unzip into a temp folder: names, bytes, mtimes (from the extended timestamp) and permissions."""
    tmp = tempfile.mkdtemp(prefix="pbzip-", dir=os.path.dirname(os.path.abspath(path)))
    try:
        rc, out = run_unzip(["-q", "-o", path, "-d", tmp])
        need(rc == 0, "unzip extract: rc %d %s" % (rc, out.strip()[-300:]))
        found = sorted(os.listdir(tmp))
        need(found == sorted(e["name"] for e in entries), "extracted names %r" % (found,))
        for e in entries:
            p = os.path.join(tmp, e["name"])
            st = os.stat(p)
            need(st.st_size == e["size"], e["name"] + ": extracted size")
            need(int(st.st_mtime) == ut_value(e["mtime"]), "%s: extracted mtime %d, want %d" %
                 (e["name"], int(st.st_mtime), ut_value(e["mtime"])))
            need((st.st_mode & 0o7777) == 0o644 & ~current_umask(), e["name"] + ": mode %o" % st.st_mode)
            with open(p, "rb") as f:
                need(f.read() == b"".join(content_chunks(e["kind"], e["seed"], e["size"])), e["name"] + ": bytes")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def current_umask():
    m = os.umask(0)
    os.umask(m)
    return m


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    time.tzset()
    outdir = sys.argv[1]
    manifests = sorted(f for f in os.listdir(outdir) if f.endswith(".zip.manifest"))
    if not manifests:
        print("zipcheck: no manifests in " + outdir)
        return 1
    failed = 0
    for m in manifests:
        t0 = time.time()
        arch, entries = read_manifest(os.path.join(outdir, m))
        path = os.path.join(outdir, arch["file"])
        try:
            for e in entries:
                e["crc"] = expected_crc(e["kind"], e["seed"], e["size"])
            lay = model(entries, arch["forced"])
            need(lay["total"] == arch["total"], "model size %d != pb_zip_total_size %d" % (lay["total"], arch["total"]))
            need(os.path.getsize(path) == lay["total"], "file size %d != %d" % (os.path.getsize(path), lay["total"]))
            check_raw(path, arch, entries, lay)
            check_zipfile(path, arch, entries, lay)
            check_unzip(path, arch, entries)
            if arch["file"].startswith("small") or arch["file"].startswith("random_0"):
                check_extract(path, entries)
            kinds = []
            if lay["end64"]:
                kinds.append("zip64 end")
            n64 = sum(1 for e in entries if e["z64"])
            if n64:
                kinds.append("%d zip64 entries" % n64)
            print("zipcheck: OK   %-24s %6d entries %14d bytes  %s (%.1f s)" %
                  (arch["file"], len(entries), lay["total"], ", ".join(kinds) or "plain", time.time() - t0))
        except (Fail, zipfile.BadZipFile, ValueError, struct.error, OSError) as ex:
            failed += 1
            print("zipcheck: FAIL %s: %s" % (arch["file"], ex))
    print("zipcheck: %d archives, %d failed" % (len(manifests), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
