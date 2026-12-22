#!/usr/bin/env python3
"""photobeam-certs: publicly trusted certificates for PhotoBeam devices (DESIGN 4.8).

A device on iOS 6 posts a CSR for "<id>.pb.marcusisthebest.org" plus its private Wi-Fi IP, signed with the CSR's key.
This service points the public A record of that name at the IP (Cloudflare, DNS only), gets a Let's Encrypt
certificate for the CSR with lego (DNS-01) and returns the PEM chain. The device's private key never leaves it.

Routes: GET /v1/health, POST /v1/cert. See README.md for the contract.
"""
import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

ZONE = "marcusisthebest.org"
NAME_RE = re.compile(r"[a-z0-9]{10}\.pb\.marcusisthebest\.org")   # always used with fullmatch
STAGING_URL = "https://acme-staging-v02.api.letsencrypt.org/directory"
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

MAX_BODY = 16 * 1024
TS_WINDOW = 900                 # seconds either side of the server clock
RENEW_DAYS = 30                 # a cached certificate is reused while it has more than this left
IP_LIMIT = 30                   # requests per client IP per hour
NAME_LIMIT = 3                  # new certificates per name per 7 days
TOTAL_LIMIT = 30                # new certificates overall per 7 days
WEEK = 7 * 86400
FAIL_BACKOFF = 900              # after a failed lego run a name waits this long (Let's Encrypt allows 5 failures/h)
NO_TOKEN_RETRY = 900


def log(msg):
    print(time.strftime("%Y-%m-%dT%H:%M:%S%z") + " " + msg, flush=True)


class ApiError(Exception):
    """An answer other than 200. retry tells the device whether asking again (unchanged) can succeed."""

    def __init__(self, status, message, retry=False, retry_after=None, pending=False):
        super().__init__(message)
        self.status = status
        self.message = message
        self.retry = retry
        self.retry_after = retry_after
        self.pending = pending

    def payload(self):
        p = {"error": self.message, "retry": self.retry}
        if self.retry_after is not None:
            p["retryAfter"] = int(self.retry_after)
        if self.pending:
            p["pending"] = True
        return p


class CertRequest:
    def __init__(self, name, ip, ts, spki, csr):
        self.name = name
        self.ip = ip
        self.ts = ts
        self.spki = spki          # sha256 hex of the CSR's SubjectPublicKeyInfo
        self.csr = csr


def _b64(value, field):
    if not isinstance(value, str) or not value:
        raise ApiError(400, f"{field} must be a non-empty base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ApiError(400, f"{field} is not valid base64")


def spki_sha256(public_key):
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def is_private_ipv4(text):
    if not isinstance(text, str) or len(text) > 15:
        return False
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return str(addr) == text and any(addr in n for n in PRIVATE_NETS)


def validate(body, now, info=None):
    """Checks a POST /v1/cert body. Returns a CertRequest or raises ApiError (400/403). info gets name/ip for the log."""
    info = {} if info is None else info
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise ApiError(400, "the body is not JSON")
    if not isinstance(data, dict):
        raise ApiError(400, "the body must be a JSON object")
    for k in ("csr", "ip", "ts", "sig"):
        if k not in data:
            raise ApiError(400, f"missing field: {k}")

    csr_der = _b64(data["csr"], "csr")
    try:
        csr = x509.load_der_x509_csr(csr_der)
    except ValueError:
        raise ApiError(400, "csr is not a DER PKCS#10 request")
    try:
        sig_ok = csr.is_signature_valid
    except (ValueError, UnsupportedAlgorithm):
        sig_ok = False
    if not sig_ok:
        raise ApiError(400, "csr self-signature is not valid")
    try:
        pub = csr.public_key()
    except (ValueError, UnsupportedAlgorithm):
        raise ApiError(400, "csr key can't be read")
    if not isinstance(pub, rsa.RSAPublicKey):
        raise ApiError(400, "csr key must be RSA")
    if not 2048 <= pub.key_size <= 4096:
        raise ApiError(400, "csr RSA key must be 2048 to 4096 bits")
    try:
        alg = csr.signature_hash_algorithm
    except UnsupportedAlgorithm:
        alg = None
    if not isinstance(alg, (hashes.SHA256, hashes.SHA384, hashes.SHA512)):
        raise ApiError(400, "csr must be signed with SHA-256, SHA-384 or SHA-512")
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise ApiError(400, "csr has no subjectAltName")
    except ValueError:
        raise ApiError(400, "csr extensions can't be read")
    entries = list(san)
    if len(entries) != 1 or not isinstance(entries[0], x509.DNSName):
        raise ApiError(400, "csr must have exactly one subjectAltName, a dNSName")
    name = entries[0].value
    try:
        cns = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except ValueError:
        cns = []
    if len(cns) != 1 or cns[0].value != name:
        raise ApiError(400, "csr CN must equal its dNSName")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ApiError(400, "the name must be <10 lowercase letters or digits>.pb.marcusisthebest.org")
    info["name"] = name

    ip = data["ip"]
    if not is_private_ipv4(ip):
        raise ApiError(400, "ip must be a private IPv4 address (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)")
    info["ip"] = ip

    ts = data["ts"]
    if isinstance(ts, bool) or not isinstance(ts, int):
        raise ApiError(400, "ts must be an integer (unix seconds)")
    if abs(now - ts) > TS_WINDOW:
        raise ApiError(400, f"ts is more than 15 minutes from the server clock (server time {int(now)})")

    sig = _b64(data["sig"], "sig")
    msg = f"photobeam-cert|{name}|{ip}|{ts}".encode("ascii")
    try:
        pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise ApiError(403, "sig doesn't match the csr key for this name, ip and ts")
    return CertRequest(name, ip, ts, spki_sha256(pub), csr)


def check_chain(pem, name, spki):
    """lego's bundle -> (normalized PEM chain, notAfter). Leaf first, RSA, with the intermediate."""
    try:
        certs = x509.load_pem_x509_certificates(pem.encode("ascii"))
    except ValueError:
        raise ApiError(502, "the CA's certificate doesn't parse", True, FAIL_BACKOFF)
    if len(certs) < 2:
        raise ApiError(502, "the CA's answer has no intermediate certificate", True, FAIL_BACKOFF)
    leaf = certs[0]
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = san.get_values_for_type(x509.DNSName)
    except (x509.ExtensionNotFound, ValueError):
        dns = []
    if name not in dns:
        raise ApiError(502, "the CA's certificate is for another name", True, FAIL_BACKOFF)
    if spki_sha256(leaf.public_key()) != spki:
        raise ApiError(502, "the CA's certificate is for another key", True, FAIL_BACKOFF)
    for c in certs:
        if not isinstance(c.public_key(), rsa.RSAPublicKey):
            raise ApiError(502, "the CA's chain is not all RSA", True, FAIL_BACKOFF)
    if leaf.issuer != certs[1].subject:
        raise ApiError(502, "the CA's chain is out of order", True, FAIL_BACKOFF)
    not_after = int(leaf.not_valid_after_utc.timestamp())
    out = "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in certs)
    return out, not_after


# ---------------------------------------------------------------------------------------------------------------
# persisted state


class Store:
    """JSON files in /data: bindings.json (name -> key, DNS address), limits.json, certs/<name>.json."""

    def __init__(self, root):
        self.root = root
        self.lock = threading.RLock()
        os.makedirs(os.path.join(root, "certs"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(root, "lego"), mode=0o700, exist_ok=True)
        self.bindings = self._load("bindings.json", {})
        self.limits = self._load("limits.json", {"ip": {}, "issued": []})
        self.limits.setdefault("ip", {})
        self.limits.setdefault("issued", [])

    def _path(self, fn):
        return os.path.join(self.root, fn)

    def _load(self, fn, default):
        try:
            with open(self._path(fn), encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return default
        except ValueError:
            bad = self._path(fn) + f".corrupt-{int(time.time())}"
            os.replace(self._path(fn), bad)
            log(f"state: {fn} didn't parse, moved to {os.path.basename(bad)}")
            return default

    def _save(self, fn, obj):
        path = self._path(fn)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    # per client IP, sliding hour
    def hit_ip(self, ip, now):
        """Counts one request. Returns 0, or the seconds until the next one is allowed."""
        with self.lock:
            table = self.limits["ip"]
            hits = [t for t in table.get(ip, []) if t > now - 3600]
            if len(hits) >= IP_LIMIT:
                return max(1, int(hits[0] + 3600 - now))
            hits.append(now)
            table[ip] = hits
            for k in [k for k, v in table.items() if k != ip and (not v or v[-1] <= now - 3600)]:
                del table[k]
            self._save("limits.json", self.limits)
            return 0

    def issuance_block(self, name, now):
        """None, or (sentence, seconds to wait) when a new certificate would break the 7-day limits."""
        with self.lock:
            issued = [e for e in self.limits["issued"] if e["t"] > now - WEEK]
            mine = [e for e in issued if e["name"] == name]
            if len(mine) >= NAME_LIMIT:
                return (f"This name already got {NAME_LIMIT} new certificates in the last 7 days.",
                        mine[0]["t"] + WEEK - now)
            if len(issued) >= TOTAL_LIMIT:
                return (f"The service already issued {TOTAL_LIMIT} certificates in the last 7 days.",
                        issued[0]["t"] + WEEK - now)
            return None

    def record_issued(self, name, now):
        with self.lock:
            self.limits["issued"] = [e for e in self.limits["issued"] if e["t"] > now - WEEK]
            self.limits["issued"].append({"name": name, "t": now})
            self._save("limits.json", self.limits)

    def bind(self, name, spki, now):
        """Trust on first use. Returns the binding, or None when the name belongs to another key."""
        with self.lock:
            b = self.bindings.get(name)
            if b is None:
                b = {"spki": spki, "created": now}
                self.bindings[name] = b
                self._save("bindings.json", self.bindings)
            elif b.get("spki") != spki:
                return None
            return dict(b)

    def set_dns(self, name, ip, now):
        with self.lock:
            b = self.bindings[name]
            b["dnsIp"] = ip
            b["dnsAt"] = now
            self._save("bindings.json", self.bindings)

    def cert(self, name):
        try:
            with open(os.path.join(self.root, "certs", name + ".json"), encoding="utf-8") as f:
                return json.load(f)
        except (FileNotFoundError, ValueError):
            return None

    def put_cert(self, name, entry):
        with self.lock:
            self._save(os.path.join("certs", name + ".json"), entry)


# ---------------------------------------------------------------------------------------------------------------
# Cloudflare


class CloudflareError(Exception):
    pass


class Cloudflare:
    API = "https://api.cloudflare.com/client/v4"

    def __init__(self, token, zone=ZONE, timeout=20):
        self._token = token
        self.zone = zone
        self.timeout = timeout
        self._zone_id = None
        self._lock = threading.Lock()

    def _call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.API + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self._token,
            "Content-Type": "application/json",
            "User-Agent": "photobeam-certs",
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                out = json.load(r)
        except urllib.error.HTTPError as e:
            try:
                out = json.load(e)
            except ValueError:
                raise CloudflareError(f"Cloudflare answered HTTP {e.code}")
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise CloudflareError(f"Cloudflare API unreachable ({getattr(e, 'reason', e)})")
        if not isinstance(out, dict) or not out.get("success"):
            errs = out.get("errors") if isinstance(out, dict) else None
            text = "; ".join(f"{x.get('code')} {x.get('message')}" for x in errs or [] if isinstance(x, dict))
            raise CloudflareError("Cloudflare: " + (text or "request failed"))
        return out.get("result")

    def zone_id(self):
        with self._lock:
            if self._zone_id is None:
                res = self._call("GET", "/zones?" + urllib.parse.urlencode({"name": self.zone}))
                if not res:
                    raise CloudflareError(f"the token can't see the zone {self.zone} (it needs Zone Read)")
                self._zone_id = res[0]["id"]
            return self._zone_id

    def upsert_a(self, name, ip):
        """Points the A record <name> at ip (TTL 60, not proxied). Returns created/updated/unchanged."""
        z = self.zone_id()
        recs = self._call("GET", f"/zones/{z}/dns_records?" + urllib.parse.urlencode({"type": "A", "name": name}))
        want = {"type": "A", "name": name, "content": ip, "ttl": 60, "proxied": False}
        self.ensure_aaaa(name)
        if recs:
            r = recs[0]
            if r.get("content") == ip and r.get("ttl") == 60 and not r.get("proxied"):
                return "unchanged"
            self._call("PUT", f"/zones/{z}/dns_records/{r['id']}", want)
            return "updated"
        self._call("POST", f"/zones/{z}/dns_records", want)
        return "created"

    # Phones on IPv6-only networks (cellular, and an iPhone's own Personal Hotspot) get a fake NAT64 AAAA record
    # from DNS64 for any name that has only an A record. For a private IPv4 that address is unusable, and Safari says
    # "the address is invalid". A real AAAA in the discard-only prefix (RFC 6666) stops the synthesis; the phone's
    # Happy Eyeballs then falls back to the A record. Found 2026-12-12 on an iPhone's Personal Hotspot.
    AAAA_DUMMY = "100::1"

    def ensure_aaaa(self, name):
        z = self.zone_id()
        recs = self._call("GET", f"/zones/{z}/dns_records?" + urllib.parse.urlencode({"type": "AAAA", "name": name}))
        if recs and recs[0].get("content") == self.AAAA_DUMMY:
            return
        want = {"type": "AAAA", "name": name, "content": self.AAAA_DUMMY, "ttl": 60, "proxied": False}
        if recs:
            self._call("PUT", f"/zones/{z}/dns_records/{recs[0]['id']}", want)
        else:
            self._call("POST", f"/zones/{z}/dns_records", want)


# ---------------------------------------------------------------------------------------------------------------
# lego

_USEFUL = re.compile(r"error|acme:|could not|invalid|unauthorized|ratelimit|rate limit|failed|time limit|timeout|"
                     r"refused|denied|forbidden", re.I)
_LOG_PREFIX = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ")


def lego_summary(output, secret=""):
    """The few lines of lego's output worth showing, with no secrets."""
    if secret:
        output = output.replace(secret, "[redacted]")
    output = re.sub(r"(?i)(bearer|token[=: ]+)\s*\S+", r"\1 [redacted]", output)
    lines = [_LOG_PREFIX.sub("", ln).strip() for ln in output.splitlines()]
    lines = [ln for ln in lines if ln]
    useful = [ln for ln in lines if _USEFUL.search(ln)] or lines
    text = " | ".join(useful[-4:])
    return text[:700] if text else "no output"


class LegoIssuer:
    def __init__(self, data_dir, token, binary="lego", timeout=300, run=subprocess.run):
        self.path = os.path.join(data_dir, "lego")
        self._token = token
        self.binary = binary
        self.timeout = timeout
        self._run = run

    def command(self, csr_path, staging):
        cmd = [self.binary, "--accept-tos", "--dns", "cloudflare", "--csr", csr_path, "--path", self.path]
        if staging:
            cmd += ["--server", STAGING_URL]
        return cmd + ["run"]

    def issue(self, name, csr, staging):
        """Runs lego for the CSR. Returns lego's PEM bundle (leaf + intermediates) or raises ApiError 502."""
        tmp = tempfile.mkdtemp(prefix="pb-")
        try:
            csr_path = os.path.join(tmp, "csr.pem")
            with open(csr_path, "wb") as f:
                f.write(csr.public_bytes(serialization.Encoding.PEM))
            certs = os.path.join(self.path, "certificates")
            for ext in (".crt", ".issuer.crt", ".json"):
                try:
                    os.remove(os.path.join(certs, name + ext))
                except FileNotFoundError:
                    pass
            env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": tmp,
                   "TZ": os.environ.get("TZ", "UTC"), "CLOUDFLARE_DNS_API_TOKEN": self._token}
            try:
                p = self._run(self.command(csr_path, staging), env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                raise ApiError(502, f"lego didn't finish in {self.timeout} s", True, FAIL_BACKOFF)
            if p.returncode != 0:
                summary = lego_summary((p.stdout or "") + "\n" + (p.stderr or ""), self._token)
                raise ApiError(502, "lego failed: " + summary, True, FAIL_BACKOFF)
            try:
                with open(os.path.join(certs, name + ".crt"), encoding="ascii") as f:
                    pem = f.read()
            except (FileNotFoundError, UnicodeDecodeError):
                raise ApiError(502, "lego finished but wrote no certificate", True, FAIL_BACKOFF)
            if pem.count("BEGIN CERTIFICATE") < 2:
                try:
                    with open(os.path.join(certs, name + ".issuer.crt"), encoding="ascii") as f:
                        pem = pem.rstrip("\n") + "\n" + f.read()
                except (FileNotFoundError, UnicodeDecodeError):
                    pass
            return pem
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------------------------------------------
# the service


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.token = (env.get("CLOUDFLARE_DNS_API_TOKEN") or "").strip()
        self.staging = (env.get("ACME_STAGING", "1").strip().lower() not in ("0", "false", "no", "off"))
        self.data = env.get("DATA_DIR", "/data")
        self.bind = env.get("BIND", "0.0.0.0")
        self.port = int(env.get("PORT", "8106"))
        self.wait = float(env.get("WAIT_SECONDS", "140"))
        self.lego_timeout = int(env.get("LEGO_TIMEOUT", "300"))
        self.trusted = [ipaddress.ip_network(n.strip(), strict=False)
                        for n in env.get("TRUSTED_PROXIES", "127.0.0.1/32,172.16.4.0/24").split(",") if n.strip()]


class Job:
    def __init__(self, req):
        self.req = req
        self.done = threading.Event()
        self.result = None
        self.error = None


class Service:
    def __init__(self, cfg, store, cloudflare, issuer, clock=time.time):
        self.cfg = cfg
        self.store = store
        self.cf = cloudflare
        self.issuer = issuer
        self.clock = clock
        self._jobs = {}
        self._failures = {}
        self._jobs_lock = threading.Lock()
        self._lego_lock = threading.Lock()

    def health(self):
        return {"ok": True, "token": bool(self.cfg.token), "staging": self.cfg.staging}

    def _cached(self, req, now):
        e = self.store.cert(req.name)
        if (e and e.get("spki") == req.spki and e.get("staging") == self.cfg.staging
                and e.get("notAfter", 0) - now > RENEW_DAYS * 86400):
            return {"name": req.name, "chain": e["chain"], "notAfter": e["notAfter"]}
        return None

    def cert(self, client_ip, body, info):
        """POST /v1/cert. Returns the 200 payload or raises ApiError. info collects log fields."""
        now = int(self.clock())
        wait = self.store.hit_ip(client_ip, now)
        if wait:
            raise ApiError(429, f"Too many requests from this address; try again in about {wait // 60 + 1} minutes.",
                           True, wait)
        req = validate(body, now, info)
        if not self.cfg.token:
            raise ApiError(503, "no Cloudflare token", True, NO_TOKEN_RETRY)
        b = self.store.bind(req.name, req.spki, now)
        if b is None:
            raise ApiError(409, "name belongs to another key")

        # (a) DNS
        if b.get("dnsIp") != req.ip:
            try:
                info["dns"] = self.cf.upsert_a(req.name, req.ip)
            except CloudflareError as e:
                raise ApiError(502, f"DNS update failed: {e}", True, 60)
            self.store.set_dns(req.name, req.ip, now)

        # (b) certificate
        cached = self._cached(req, now)
        if cached:
            info["cert"] = "cached"
            return cached
        with self._jobs_lock:
            fail = self._failures.get(req.name)
            if fail and fail[0] > now:
                e = fail[1]
                raise ApiError(e.status, e.message, True, fail[0] - now)
            job = self._jobs.get(req.name)
            if job is None:
                job = Job(req)
                self._jobs[req.name] = job
                threading.Thread(target=self._run_job, args=(job,), daemon=True).start()
                info["cert"] = "new"
            else:
                info["cert"] = "joined"
        if not job.done.wait(self.cfg.wait):
            raise ApiError(202, "The certificate is still being issued; ask again in a minute.", True, 30, pending=True)
        if job.error:
            e = job.error
            raise ApiError(e.status, e.message, e.retry, e.retry_after)
        return dict(job.result)

    def _run_job(self, job):
        req = job.req
        t0 = time.time()
        try:
            with self._lego_lock:
                now = int(self.clock())
                cached = self._cached(req, now)
                if cached:
                    job.result = cached
                    return
                block = self.store.issuance_block(req.name, now)
                if block:
                    raise ApiError(429, block[0] + f" Try again in about {block[1] // 3600 + 1} hours.", True, block[1])
                pem = self.issuer.issue(req.name, req.csr, self.cfg.staging)
                chain, not_after = check_chain(pem, req.name, req.spki)
                now = int(self.clock())
                self.store.put_cert(req.name, {"spki": req.spki, "staging": self.cfg.staging, "chain": chain,
                                               "notAfter": not_after, "issued": now})
                self.store.record_issued(req.name, now)
                job.result = {"name": req.name, "chain": chain, "notAfter": not_after}
                log(f"lego: {req.name} issued ({'staging' if self.cfg.staging else 'production'}), "
                    f"notAfter {not_after}, {time.time() - t0:.0f} s")
        except ApiError as e:
            job.error = e
            if e.status == 502:
                with self._jobs_lock:
                    self._failures[req.name] = (int(self.clock()) + FAIL_BACKOFF, e)
                log(f"lego: {req.name} failed after {time.time() - t0:.0f} s: {e.message}")
        except Exception as e:   # never leave a waiting request hanging
            log(f"lego: {req.name} crashed: {type(e).__name__}")
            job.error = ApiError(502, "certificate issuing failed unexpectedly", True, FAIL_BACKOFF)
            with self._jobs_lock:
                self._failures[req.name] = (int(self.clock()) + FAIL_BACKOFF, job.error)
        finally:
            with self._jobs_lock:
                if self._jobs.get(req.name) is job:
                    del self._jobs[req.name]
            job.done.set()


# ---------------------------------------------------------------------------------------------------------------
# HTTP


def client_ip(peer, headers, trusted):
    """The TCP peer, or the address NPM appended to X-Forwarded-For when the peer is NPM or the host."""
    try:
        p = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if p.version == 6 and p.ipv4_mapped:
        p = p.ipv4_mapped
    if any(p in n for n in trusted):
        xff = headers.get("X-Forwarded-For")
        if xff:
            last = xff.split(",")[-1].strip()
            try:
                return str(ipaddress.ip_address(last))
            except ValueError:
                pass
    return str(p)


def make_handler(service, trusted):
    class Handler(BaseHTTPRequestHandler):
        server_version = "photobeam-certs"
        sys_version = ""
        timeout = 20

        def log_message(self, fmt, *args):
            pass

        def _send(self, status, payload, retry_after=None):
            body = json.dumps(payload, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if retry_after is not None:
                self.send_header("Retry-After", str(int(retry_after)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _path(self):
            return urllib.parse.urlsplit(self.path).path

        def do_GET(self):
            path = self._path()
            if path == "/v1/health":
                self._send(200, service.health())
            elif path == "/v1/cert":
                self._send(405, {"error": "use POST", "retry": False})
            else:
                self._send(404, {"error": "not found", "retry": False})

        def do_POST(self):
            t0 = time.time()
            client = client_ip(self.client_address[0], self.headers, trusted)
            info = {}
            path = self._path()
            try:
                if path != "/v1/cert":
                    raise ApiError(405 if path == "/v1/health" else 404,
                                   "use GET" if path == "/v1/health" else "not found")
                cl = self.headers.get("Content-Length")
                if cl is None:
                    raise ApiError(411, "Content-Length is required")
                try:
                    n = int(cl)
                except ValueError:
                    raise ApiError(400, "bad Content-Length")
                if n < 0:
                    raise ApiError(400, "bad Content-Length")
                if n > MAX_BODY:
                    raise ApiError(413, "the body is larger than 16 KB")
                body = self.rfile.read(n)
                if len(body) != n:
                    raise ApiError(400, "the body is shorter than Content-Length")
                payload = service.cert(client, body, info)
                status, outcome = 200, "ok " + info.get("cert", "")
                self._send(200, payload)
            except ApiError as e:
                status, outcome = e.status, e.message
                self._send(e.status, e.payload(), e.retry_after)
            except Exception as e:
                status, outcome = 500, f"internal error ({type(e).__name__})"
                try:
                    self._send(500, {"error": "internal error", "retry": True, "retryAfter": 60}, 60)
                except OSError:
                    pass
            extra = f" dns={info['dns']}" if "dns" in info else ""
            peer = self.client_address[0]
            via = f" via={peer}" if peer != client else ""
            log(f"POST {path} client={client}{via} name={info.get('name', '-')} ip={info.get('ip', '-')}{extra} "
                f"-> {status} {outcome} ({(time.time() - t0) * 1000:.0f} ms)")

        def do_PUT(self):
            self._send(405, {"error": "method not allowed", "retry": False})

        do_DELETE = do_PATCH = do_PUT

    return Handler


def main():
    cfg = Config()
    store = Store(cfg.data)
    service = Service(cfg, store, Cloudflare(cfg.token), LegoIssuer(cfg.data, cfg.token, timeout=cfg.lego_timeout))
    srv = ThreadingHTTPServer((cfg.bind, cfg.port), make_handler(service, cfg.trusted))
    srv.daemon_threads = True
    log(f"photobeam-certs on {cfg.bind}:{cfg.port}, staging={cfg.staging}, token={'set' if cfg.token else 'missing'}, "
        f"trusted proxies {','.join(str(n) for n in cfg.trusted)}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    sys.exit(main())
