"""Unit tests for photobeam-certs. Throwaway keys; Cloudflare and lego are fakes. Run: python -m unittest -v"""
import base64
import datetime
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import app  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

NAME = "abcde12345.pb.marcusisthebest.org"
IP = "10.11.3.252"
NOW = 1_800_000_000


def rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


KEY_A = rsa_key()
KEY_B = rsa_key()
KEY_1024 = rsa_key(1024)
KEY_BIG = rsa_key(4104)
KEY_4096 = rsa_key(4096)
KEY_EC = ec.generate_private_key(ec.SECP256R1())
CA_KEY = rsa_key()
CA_EC_KEY = ec.generate_private_key(ec.SECP256R1())


def make_csr(key=KEY_A, name=NAME, cn=None, sans=None, alg=None):
    b = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn if cn is not None else name)]))
    sans = [x509.DNSName(name)] if sans is None else sans
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return b.sign(key, alg or hashes.SHA256())


def sign(key, name, ip, ts):
    return key.sign(f"photobeam-cert|{name}|{ip}|{ts}".encode(), padding.PKCS1v15(), hashes.SHA256())


def body(key=KEY_A, name=NAME, ip=IP, ts=NOW, csr=None, sig=None, **over):
    csr = csr if csr is not None else make_csr(key, name)
    der = csr if isinstance(csr, bytes) else csr.public_bytes(serialization.Encoding.DER)
    sig = sig if sig is not None else sign(key, name, ip, ts)
    d = {"csr": base64.b64encode(der).decode(), "ip": ip, "ts": ts, "sig": base64.b64encode(sig).decode()}
    d.update(over)
    return json.dumps(d).encode()


def make_chain(csr, days=90, now=NOW, ca_key=CA_KEY, leaf_only=False):
    """A fake CA's answer for csr: leaf + intermediate, as PEM."""
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fake R10")])
    t0 = datetime.datetime.fromtimestamp(now - 3600, datetime.timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=900))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    leaf = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_name).public_key(csr.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(t0)
            .not_valid_after(datetime.datetime.fromtimestamp(now + days * 86400, datetime.timezone.utc))
            .add_extension(san, critical=False).sign(ca_key, hashes.SHA256()))
    pem = leaf.public_bytes(serialization.Encoding.PEM)
    if not leaf_only:
        pem += ca.public_bytes(serialization.Encoding.PEM)
    return pem.decode()


class FakeCloudflare:
    def __init__(self, fail=None):
        self.calls = []
        self.fail = fail

    def upsert_a(self, name, ip):
        self.calls.append((name, ip))
        if self.fail:
            raise app.CloudflareError(self.fail)
        return "created"


class FakeIssuer:
    def __init__(self, clock, days=90, delay=0, error=None, chain=None):
        self.clock = clock
        self.days = days
        self.delay = delay
        self.error = error
        self.chain = chain
        self.calls = []
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()

    def issue(self, name, csr, staging):
        with self._lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            self.calls.append((name, staging))
        try:
            if self.delay:
                time.sleep(self.delay)
            if self.error:
                raise self.error
            if self.chain:
                return self.chain(csr)
            return make_chain(csr, self.days, int(self.clock()))
        finally:
            with self._lock:
                self.active -= 1


class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.clock = Clock()
        self.cf = FakeCloudflare()
        self.issuer = FakeIssuer(self.clock)
        self.env = {"CLOUDFLARE_DNS_API_TOKEN": "tok-SECRET-123", "ACME_STAGING": "1", "DATA_DIR": self.dir,
                    "WAIT_SECONDS": "5"}
        self.svc = self.make_service()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def make_service(self, **env):
        e = dict(self.env)
        e.update(env)
        return app.Service(app.Config(e), app.Store(self.dir), self.cf, self.issuer, self.clock)

    def post(self, b, client="203.0.113.5", svc=None):
        """(status, payload)"""
        try:
            return 200, (svc or self.svc).cert(client, b, {})
        except app.ApiError as e:
            return e.status, e.payload()

    def assertError(self, b, status, fragment, **kw):
        st, p = self.post(b, **kw)
        self.assertEqual(st, status, p)
        self.assertIn(fragment, p["error"])
        return p


class TestValidation(Base):
    def test_valid_request_issues(self):
        st, p = self.post(body())
        self.assertEqual(st, 200, p)
        self.assertEqual(p["name"], NAME)
        self.assertEqual(p["chain"].count("BEGIN CERTIFICATE"), 2)
        self.assertEqual(p["notAfter"], NOW + 90 * 86400)
        self.assertEqual(self.cf.calls, [(NAME, IP)])
        self.assertEqual(self.issuer.calls, [(NAME, True)])

    def test_not_json(self):
        self.assertError(b"{nope", 400, "not JSON")
        self.assertError(b"\xff\xfe", 400, "not JSON")
        self.assertError(b"[" * 10000, 400, "not JSON")

    def test_not_object(self):
        self.assertError(b"[1,2]", 400, "JSON object")

    def test_missing_fields(self):
        for k in ("csr", "ip", "ts", "sig"):
            d = json.loads(body())
            del d[k]
            self.assertError(json.dumps(d).encode(), 400, "missing field: " + k)

    def test_csr_not_base64(self):
        d = json.loads(body())
        d["csr"] = "!!!"
        self.assertError(json.dumps(d).encode(), 400, "csr is not valid base64")
        d["csr"] = 12
        self.assertError(json.dumps(d).encode(), 400, "csr must be")

    def test_csr_not_der(self):
        self.assertError(body(csr=b"not a csr at all"), 400, "not a DER PKCS#10")

    def test_csr_bad_self_signature(self):
        der = bytearray(make_csr().public_bytes(serialization.Encoding.DER))
        der[-5] ^= 0xFF            # inside the signature BIT STRING
        self.assertError(body(csr=bytes(der)), 400, "self-signature")

    def test_csr_key_not_rsa(self):
        csr = make_csr(KEY_EC)
        self.assertError(body(csr=csr, sig=b"x"), 400, "must be RSA")

    def test_csr_key_too_small(self):
        self.assertError(body(key=KEY_1024), 400, "2048 to 4096")

    def test_csr_key_too_big(self):
        self.assertError(body(key=KEY_BIG), 400, "2048 to 4096")

    def test_csr_4096_ok(self):
        self.assertEqual(app.validate(body(key=KEY_4096), NOW).name, NAME)

    def test_csr_weak_hash_rejected(self):
        csr = make_csr(alg=hashes.SHA224())
        self.assertError(body(csr=csr), 400, "SHA-256")

    def test_csr_without_san(self):
        self.assertError(body(csr=make_csr(sans=[])), 400, "no subjectAltName")

    def test_csr_two_sans(self):
        csr = make_csr(sans=[x509.DNSName(NAME), x509.DNSName("zzzzz99999.pb.marcusisthebest.org")])
        self.assertError(body(csr=csr), 400, "exactly one subjectAltName")

    def test_csr_ip_san(self):
        import ipaddress
        csr = make_csr(sans=[x509.IPAddress(ipaddress.ip_address("10.0.0.5"))])
        self.assertError(body(csr=csr), 400, "exactly one subjectAltName")

    def test_csr_cn_differs(self):
        csr = make_csr(cn="other12345.pb.marcusisthebest.org")
        self.assertError(body(csr=csr), 400, "CN must equal")

    def test_bad_names(self):
        for n in ("ABCDE12345.pb.marcusisthebest.org", "abcde1234.pb.marcusisthebest.org",
                  "abcde123456.pb.marcusisthebest.org", "abcde12345.pb.example.org", "abcde12345.marcusisthebest.org",
                  "x.abcde12345.pb.marcusisthebest.org", "abcde-1234.pb.marcusisthebest.org", "pb.marcusisthebest.org"):
            with self.subTest(n=n):
                self.assertError(body(name=n), 400, "the name must be")

    def test_bad_ips(self):
        for ip in ("8.8.8.8", "100.64.1.2", "127.0.0.1", "172.32.0.1", "192.169.1.1", "169.254.1.1", "fd00::1",
                   "010.0.0.1", "10.0.0", "10.0.0.1 ", "0.0.0.0", "", "10.0.0.1/8"):
            with self.subTest(ip=ip):
                self.assertError(body(ip=ip), 400, "private IPv4")
        d = json.loads(body())
        d["ip"] = 167772161
        self.assertError(json.dumps(d).encode(), 400, "private IPv4")

    def test_good_ips(self):
        for ip in ("10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.20"):
            with self.subTest(ip=ip):
                self.assertEqual(app.validate(body(ip=ip), NOW).ip, ip)

    def test_ts_window(self):
        self.assertEqual(app.validate(body(ts=NOW - 900), NOW).ts, NOW - 900)
        self.assertEqual(app.validate(body(ts=NOW + 900), NOW).ts, NOW + 900)
        self.assertError(body(ts=NOW - 901), 400, "15 minutes")
        self.assertError(body(ts=NOW + 901), 400, "15 minutes")

    def test_ts_types(self):
        for ts in ("1800000000", 1800000000.5, True, None):
            with self.subTest(ts=ts):
                d = json.loads(body())
                d["ts"] = ts
                self.assertError(json.dumps(d).encode(), 400, "ts must be an integer")

    def test_sig_not_base64(self):
        d = json.loads(body())
        d["sig"] = "***"
        self.assertError(json.dumps(d).encode(), 400, "sig is not valid base64")

    def test_sig_from_other_key(self):
        self.assertError(body(sig=sign(KEY_B, NAME, IP, NOW)), 403, "sig doesn't match")
        info = {}
        with self.assertRaises(app.ApiError):
            self.svc.cert("203.0.113.5", body(sig=sign(KEY_B, NAME, IP, NOW)), info)
        self.assertEqual(info, {"name": NAME, "ip": IP})          # rejected requests still log name and ip

    def test_replay_with_changed_ip_fails(self):
        good = json.loads(body())
        self.assertEqual(self.post(json.dumps(good).encode())[0], 200)
        replay = dict(good, ip="10.66.66.66")          # same CSR + sig, attacker's address
        self.assertError(json.dumps(replay).encode(), 403, "sig doesn't match")
        self.assertEqual(self.cf.calls, [(NAME, IP)])   # DNS never repointed

    def test_replay_with_changed_ts_fails(self):
        good = json.loads(body())
        self.assertError(json.dumps(dict(good, ts=NOW + 1)).encode(), 403, "sig doesn't match")

    def test_sig_over_pss_rejected(self):
        sig = KEY_A.sign(f"photobeam-cert|{NAME}|{IP}|{NOW}".encode(),
                         padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
        self.assertError(body(sig=sig), 403, "sig doesn't match")


class TestService(Base):
    def test_health(self):
        self.assertEqual(self.svc.health(), {"ok": True, "token": True, "staging": True})
        s = self.make_service(CLOUDFLARE_DNS_API_TOKEN="", ACME_STAGING="0")
        self.assertEqual(s.health(), {"ok": True, "token": False, "staging": False})
        self.assertTrue(app.Config({}).staging)   # staging by default

    def test_no_token_is_503_and_leaves_no_state(self):
        s = self.make_service(CLOUDFLARE_DNS_API_TOKEN="")
        p = self.assertError(body(), 503, "no Cloudflare token", svc=s)
        self.assertTrue(p["retry"])
        self.assertEqual(self.cf.calls, [])
        self.assertEqual(self.issuer.calls, [])
        self.assertEqual(s.store.bindings, {})

    def test_tofu_other_key_409(self):
        self.assertEqual(self.post(body())[0], 200)
        p = self.assertError(body(key=KEY_B), 409, "name belongs to another key")
        self.assertEqual(p, {"error": "name belongs to another key", "retry": False})

    def test_tofu_persists(self):
        self.assertEqual(self.post(body())[0], 200)
        s2 = self.make_service()
        self.assertError(body(key=KEY_B), 409, "another key", svc=s2)

    def test_cached_cert_returned_without_lego(self):
        st, p1 = self.post(body())
        self.clock.t += 50 * 86400                      # 40 days left
        st, p2 = self.post(body(ts=self.clock.t))
        self.assertEqual(st, 200)
        self.assertEqual(p1, p2)
        self.assertEqual(len(self.issuer.calls), 1)

    def test_early_renewal_under_30_days(self):
        self.post(body())
        self.clock.t += 61 * 86400                      # 29 days left
        st, p = self.post(body(ts=self.clock.t))
        self.assertEqual(st, 200)
        self.assertEqual(len(self.issuer.calls), 2)
        self.assertEqual(p["notAfter"], self.clock.t + 90 * 86400)

    def test_staging_cert_not_reused_in_production(self):
        self.post(body())
        s = self.make_service(ACME_STAGING="0")
        st, p = self.post(body(), svc=s)
        self.assertEqual(st, 200)
        self.assertEqual(self.issuer.calls, [(NAME, True), (NAME, False)])

    def test_dns_skipped_when_unchanged_and_updated_when_changed(self):
        self.post(body())
        self.post(body())
        self.assertEqual(self.cf.calls, [(NAME, IP)])
        self.post(body(ip="192.168.1.9"))
        self.assertEqual(self.cf.calls, [(NAME, IP), (NAME, "192.168.1.9")])
        self.assertEqual(len(self.issuer.calls), 1)     # same key: cached cert, new address

    def test_dns_failure_502(self):
        self.cf.fail = "Cloudflare: 10000 Authentication error"
        p = self.assertError(body(), 502, "DNS update failed: Cloudflare: 10000 Authentication error")
        self.assertTrue(p["retry"])
        self.assertEqual(self.issuer.calls, [])

    def test_per_name_limit(self):
        for _ in range(3):
            self.assertEqual(self.post(body())[0], 200)
            os.remove(os.path.join(self.dir, "certs", NAME + ".json"))   # force a new issuance next time
        p = self.assertError(body(), 429, "already got 3 new certificates")
        self.assertTrue(p["retry"])
        self.assertGreater(p["retryAfter"], 6 * 86400)
        self.assertEqual(len(self.issuer.calls), 3)
        self.clock.t += 7 * 86400 + 1
        self.assertEqual(self.post(body(ts=self.clock.t))[0], 200)

    def test_total_limit(self):
        for i in range(30):
            self.svc.store.record_issued(f"n{i:09d}.pb.marcusisthebest.org", NOW)
        self.assertError(body(), 429, "already issued 30 certificates")
        self.assertEqual(self.issuer.calls, [])

    def test_ip_rate_limit_persisted(self):
        bad = b"{}"
        for _ in range(30):
            self.post(bad, client="198.51.100.7")
        p = self.assertError(bad, 429, "Too many requests from this address", client="198.51.100.7")
        self.assertTrue(p["retry"])
        self.assertLessEqual(p["retryAfter"], 3600)
        s2 = self.make_service()                        # restart: still limited
        self.assertError(bad, 429, "Too many requests", svc=s2, client="198.51.100.7")
        self.assertEqual(self.post(bad, client="198.51.100.8")[0], 400)   # other clients fine
        self.clock.t += 3601
        self.assertEqual(self.post(bad, client="198.51.100.7")[0], 400)

    def test_lego_failure_502_then_backoff(self):
        self.issuer.error = app.ApiError(502, "lego failed: acme: error: 403 :: unauthorized", True, 900)
        p = self.assertError(body(), 502, "lego failed: acme: error: 403")
        self.assertTrue(p["retry"])
        p = self.assertError(body(), 502, "lego failed")
        self.assertEqual(len(self.issuer.calls), 1)     # backoff: lego not run again
        self.issuer.error = None
        self.clock.t += 901
        self.assertEqual(self.post(body(ts=self.clock.t))[0], 200)

    def test_lego_crash_is_502_not_hang(self):
        self.issuer.error = RuntimeError("boom")
        self.assertError(body(), 502, "failed unexpectedly")

    def test_chain_without_intermediate_rejected(self):
        self.issuer.chain = lambda csr: make_chain(csr, leaf_only=True)
        self.assertError(body(), 502, "no intermediate")

    def test_chain_not_rsa_rejected(self):
        self.issuer.chain = lambda csr: make_chain(csr, ca_key=CA_EC_KEY)
        self.assertError(body(), 502, "not all RSA")

    def test_chain_for_other_key_rejected(self):
        other = make_csr(KEY_B)
        self.issuer.chain = lambda csr: make_chain(other)
        self.assertError(body(), 502, "another key")

    def test_simultaneous_same_name_merged(self):
        self.issuer.delay = 0.5
        results = []

        def go():
            results.append(self.post(body()))
        ts = [threading.Thread(target=go) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual([r[0] for r in results], [200] * 4)
        self.assertEqual(len(self.issuer.calls), 1)

    def test_one_lego_at_a_time(self):
        self.issuer.delay = 0.3
        results = []
        n2 = "zzzzz99999.pb.marcusisthebest.org"

        def go(k, n):
            results.append(self.post(body(key=k, name=n)))
        ts = [threading.Thread(target=go, args=(KEY_A, NAME)), threading.Thread(target=go, args=(KEY_B, n2))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(sorted(r[0] for r in results), [200, 200])
        self.assertEqual(self.issuer.max_active, 1)
        self.assertEqual(len(self.issuer.calls), 2)

    def test_slow_issuance_202_then_cached(self):
        self.issuer.delay = 0.6
        s = self.make_service(WAIT_SECONDS="0.1")
        p = self.assertError(body(), 202, "still being issued", svc=s)
        self.assertTrue(p["pending"])
        self.assertTrue(p["retry"])
        time.sleep(0.8)
        st, p = self.post(body(), svc=s)
        self.assertEqual(st, 200)
        self.assertEqual(len(self.issuer.calls), 1)

    def test_corrupt_state_file_recovered(self):
        with open(os.path.join(self.dir, "bindings.json"), "w") as f:
            f.write("{oops")
        s = self.make_service()
        self.assertEqual(s.store.bindings, {})
        self.assertTrue(any(n.startswith("bindings.json.corrupt-") for n in os.listdir(self.dir)))


class TestLego(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def fake_run(self, rc=0, out="", write=True, leaf_only=False):
        seen = {}

        def run(cmd, env, stdin, capture_output, text, timeout):
            seen.update(cmd=cmd, env=env, timeout=timeout)
            csr = x509.load_pem_x509_csr(open(cmd[cmd.index("--csr") + 1], "rb").read())
            seen["csr_name"] = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            if write:
                certs = os.path.join(self.dir, "lego", "certificates")
                os.makedirs(certs, exist_ok=True)
                pem = make_chain(csr)
                parts = pem.split("-----END CERTIFICATE-----\n")
                with open(os.path.join(certs, NAME + ".crt"), "w") as f:
                    f.write(parts[0] + "-----END CERTIFICATE-----\n" if leaf_only else pem)
                with open(os.path.join(certs, NAME + ".issuer.crt"), "w") as f:
                    f.write(parts[1] + "-----END CERTIFICATE-----\n")
            return subprocess.CompletedProcess(cmd, rc, out, "")
        return run, seen

    def test_command_staging_no_email_token_in_env(self):
        run, seen = self.fake_run()
        lego = app.LegoIssuer(self.dir, "tok-SECRET", timeout=77, run=run)
        pem = lego.issue(NAME, make_csr(), True)
        cmd = seen["cmd"]
        self.assertEqual(cmd[:4], ["lego", "--accept-tos", "--dns", "cloudflare"])
        self.assertEqual(cmd[-3:], ["--server", app.STAGING_URL, "run"])
        self.assertIn("--path", cmd)
        self.assertEqual(cmd[cmd.index("--path") + 1], os.path.join(self.dir, "lego"))
        self.assertFalse(any(a in ("--email", "-m") for a in cmd))
        self.assertNotIn("tok-SECRET", " ".join(cmd))
        self.assertEqual(seen["env"]["CLOUDFLARE_DNS_API_TOKEN"], "tok-SECRET")
        self.assertEqual(seen["timeout"], 77)
        self.assertEqual(seen["csr_name"], NAME)
        self.assertEqual(pem.count("BEGIN CERTIFICATE"), 2)

    def test_command_production_has_no_server(self):
        run, seen = self.fake_run()
        app.LegoIssuer(self.dir, "t", run=run).issue(NAME, make_csr(), False)
        self.assertNotIn("--server", seen["cmd"])

    def test_leaf_only_bundle_gets_issuer_appended(self):
        run, seen = self.fake_run(leaf_only=True)
        pem = app.LegoIssuer(self.dir, "t", run=run).issue(NAME, make_csr(), True)
        self.assertEqual(pem.count("BEGIN CERTIFICATE"), 2)

    def test_failure_summary_without_secret(self):
        out = ("2026/12/12 10:00:00 [INFO] [abcde12345.pb.marcusisthebest.org] acme: Obtaining SAN certificate\n"
               "2026/12/12 10:00:01 [INFO] using token tok-SECRET\n"
               "2026/12/12 10:00:05 Could not obtain certificates:\n"
               "  error: one or more domains had a problem:\n"
               "[abcde12345.pb.marcusisthebest.org] cloudflare: failed to find zone: Authentication error tok-SECRET\n")
        run, _ = self.fake_run(rc=1, out=out, write=False)
        with self.assertRaises(app.ApiError) as cm:
            app.LegoIssuer(self.dir, "tok-SECRET", run=run).issue(NAME, make_csr(), True)
        e = cm.exception
        self.assertEqual(e.status, 502)
        self.assertNotIn("tok-SECRET", e.message)
        self.assertIn("failed to find zone", e.message)
        self.assertIn("Could not obtain certificates", e.message)

    def test_timeout(self):
        def run(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        with self.assertRaises(app.ApiError) as cm:
            app.LegoIssuer(self.dir, "t", timeout=5, run=run).issue(NAME, make_csr(), True)
        self.assertEqual(cm.exception.status, 502)
        self.assertIn("didn't finish in 5 s", cm.exception.message)

    def test_success_without_file(self):
        run, _ = self.fake_run(write=False)
        with self.assertRaises(app.ApiError) as cm:
            app.LegoIssuer(self.dir, "t", run=run).issue(NAME, make_csr(), True)
        self.assertIn("wrote no certificate", cm.exception.message)


class TestCloudflare(unittest.TestCase):
    def make(self, records, aaaa=None):
        cf = app.Cloudflare("tok")
        cf.calls = []
        if aaaa is None:   # the dummy AAAA is in place already unless a test says otherwise
            aaaa = [{"id": "Q", "content": app.Cloudflare.AAAA_DUMMY}]

        def call(method, path, body=None):
            if path.startswith("/zones?"):
                cf.calls.append((method, path.split("?")[0], body))
                return [{"id": "Z1"}]
            if "type=AAAA" in path or (body or {}).get("type") == "AAAA":
                cf.aaaa_calls = getattr(cf, "aaaa_calls", []) + [(method, path.split("?")[0], body)]
                return aaaa if method == "GET" else {}
            cf.calls.append((method, path.split("?")[0], body))
            if method == "GET":
                return records
            return {}
        cf._call = call
        return cf

    def test_create(self):
        cf = self.make([])
        self.assertEqual(cf.upsert_a(NAME, IP), "created")
        self.assertEqual(cf.calls[-1], ("POST", "/zones/Z1/dns_records",
                                        {"type": "A", "name": NAME, "content": IP, "ttl": 60, "proxied": False}))

    def test_unchanged(self):
        cf = self.make([{"id": "R", "content": IP, "ttl": 60, "proxied": False}])
        self.assertEqual(cf.upsert_a(NAME, IP), "unchanged")
        self.assertEqual([c[0] for c in cf.calls], ["GET", "GET"])

    def test_update_and_zone_cached(self):
        cf = self.make([{"id": "R", "content": "10.0.0.9", "ttl": 60, "proxied": False}])
        self.assertEqual(cf.upsert_a(NAME, IP), "updated")
        self.assertEqual(cf.calls[-1][:2], ("PUT", "/zones/Z1/dns_records/R"))
        cf.upsert_a(NAME, IP)
        self.assertEqual(sum(1 for c in cf.calls if c[1] == "/zones"), 1)

    def test_proxied_record_fixed(self):
        cf = self.make([{"id": "R", "content": IP, "ttl": 60, "proxied": True}])
        self.assertEqual(cf.upsert_a(NAME, IP), "updated")

    def test_dummy_aaaa_created(self):
        # DNS64 (IPv6-only phones, iPhone hotspots) fakes an unusable AAAA for an A-only private name
        cf = self.make([], aaaa=[])
        cf.upsert_a(NAME, IP)
        self.assertEqual(cf.aaaa_calls[-1], ("POST", "/zones/Z1/dns_records",
                                             {"type": "AAAA", "name": NAME, "content": "100::1", "ttl": 60, "proxied": False}))

    def test_dummy_aaaa_kept(self):
        cf = self.make([])
        cf.upsert_a(NAME, IP)
        self.assertEqual([c[0] for c in cf.aaaa_calls], ["GET"])

    def test_zone_not_visible(self):
        cf = app.Cloudflare("tok")
        cf._call = lambda m, p, b=None: []
        with self.assertRaises(app.CloudflareError) as cm:
            cf.zone_id()
        self.assertIn("Zone Read", str(cm.exception))


class TestHttp(Base):
    def setUp(self):
        super().setUp()
        self.trusted = app.Config({}).trusted
        handler = app.make_handler(self.svc, self.trusted)
        self.srv = app.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def req(self, method, path, data=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=data, headers=headers or {})
        r = c.getresponse()
        out = (r.status, json.loads(r.read()), r.getheader("Retry-After"))
        c.close()
        return out

    def test_health(self):
        self.assertEqual(self.req("GET", "/v1/health")[:2], (200, {"ok": True, "token": True, "staging": True}))

    def test_cert_ok(self):
        st, p, _ = self.req("POST", "/v1/cert", body(ts=int(self.clock())), {"Content-Type": "application/json"})
        self.assertEqual(st, 200, p)
        self.assertEqual(set(p), {"name", "chain", "notAfter"})

    def test_body_too_large(self):
        st, p, _ = self.req("POST", "/v1/cert", b"x" * (16 * 1024 + 1))
        self.assertEqual(st, 413)
        self.assertIn("16 KB", p["error"])

    def test_not_found_and_methods(self):
        self.assertEqual(self.req("GET", "/nope")[0], 404)
        self.assertEqual(self.req("GET", "/v1/cert")[0], 405)
        self.assertEqual(self.req("POST", "/v1/health", b"{}")[0], 405)

    def test_retry_after_header(self):
        s = self.make_service(CLOUDFLARE_DNS_API_TOKEN="")
        self.srv.RequestHandlerClass = app.make_handler(s, self.trusted)
        st, p, ra = self.req("POST", "/v1/cert", body())
        self.assertEqual((st, p["error"], ra), (503, "no Cloudflare token", "900"))

    def test_xff_trusted_only_from_proxy(self):
        h = {"X-Forwarded-For": "1.2.3.4, 198.51.100.9"}
        self.assertEqual(app.client_ip("172.16.4.2", h, self.trusted), "198.51.100.9")   # NPM container
        self.assertEqual(app.client_ip("127.0.0.1", h, self.trusted), "198.51.100.9")    # the host
        self.assertEqual(app.client_ip("10.0.0.50", h, self.trusted), "10.0.0.50")       # anyone else
        self.assertEqual(app.client_ip("172.16.5.2", h, self.trusted), "172.16.5.2")     # other containers
        self.assertEqual(app.client_ip("172.16.4.2", {}, self.trusted), "172.16.4.2")
        self.assertEqual(app.client_ip("172.16.4.2", {"X-Forwarded-For": "junk"}, self.trusted), "172.16.4.2")
        self.assertEqual(app.client_ip("::ffff:172.16.4.2", h, self.trusted), "198.51.100.9")

    def test_ip_limit_uses_forwarded_address(self):
        h = {"X-Forwarded-For": "198.51.100.77"}
        for _ in range(30):
            self.req("POST", "/v1/cert", b"{}", h)
        st, p, ra = self.req("POST", "/v1/cert", b"{}", h)
        self.assertEqual(st, 429)
        self.assertIsNotNone(ra)
        self.assertEqual(self.req("POST", "/v1/cert", b"{}", {"X-Forwarded-For": "198.51.100.78"})[0], 400)


if __name__ == "__main__":
    unittest.main()
