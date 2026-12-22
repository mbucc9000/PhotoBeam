#!/bin/sh
# Checks the certificates test_x509.c wrote, with the openssl CLI (and Python's cryptography package, a strict
# DER parser and an independent RFC 5280 / CA/B-style path validator, when it is installed).
#   tests/host/x509check.sh OUTDIR
# Exit 0 only when everything passed.
set -u
D=${1:?usage: x509check.sh OUTDIR}
fail=0
ok() { echo "  ok   $*"; }
bad() { echo "  FAIL $*"; fail=1; }

# expect_ok NAME CMD...: the command must exit 0
expect_ok() {
	n=$1; shift
	if out=$("$@" 2>&1); then ok "$n"; else bad "$n"; echo "$out" | sed 's/^/       /'; fi
}
# expect_fail NAME PATTERN CMD...: the command must fail and print PATTERN
expect_fail() {
	n=$1; pat=$2; shift 2
	if out=$("$@" 2>&1); then bad "$n (passed, should fail)"; echo "$out" | sed 's/^/       /'
	elif echo "$out" | grep -q "$pat"; then ok "$n ($pat)"
	else bad "$n (failed without '$pat')"; echo "$out" | sed 's/^/       /'; fi
}
# has NAME FILE PATTERN: grep -E in a text dump
has() {
	if grep -Eq "$3" "$2"; then ok "$1"; else bad "$1: no /$3/ in $2"; fi
}

V="openssl verify -x509_strict -CAfile $D/ca.pem -purpose sslserver"
ALL="ca leaf leaf_no_o ip_only bad_ip_8888 bad_dns_example bad_dns_only_example bad_ip_172_32 bad_ip_192_169
bad_ip_169_255 bad_ip_11 bad_dns_notlocal bad_dns_local_mid ok_edges many serial20 ca2060 leaf2060"

echo "-- parse (x509 -text), DER round trip, PEM = openssl's PEM, asn1parse"
for c in $ALL; do
	if openssl x509 -in "$D/$c.pem" -noout -text >"$D/$c.txt" 2>&1 &&
		openssl x509 -inform DER -in "$D/$c.der" -outform DER | cmp -s - "$D/$c.der" &&
		openssl x509 -inform DER -in "$D/$c.der" -outform PEM | cmp -s - "$D/$c.pem" &&
		openssl asn1parse -inform DER -in "$D/$c.der" -i >"$D/$c.asn1" 2>&1 &&
		! grep -q "Error in encoding" "$D/$c.asn1"; then
		ok "$c"
	else
		bad "$c"
	fi
done

echo "-- CA contents"
T=$D/ca.txt
KID=$(cat "$D/ca.keyid.txt")
has "version 3" "$T" "Version: 3 \(0x2\)"
has "serial with high bit" "$T" "^ +9a:1f:33:47:5b:6c:7d:8e:9f:a0:b1:c2:d3:e4:f5:06$"
has "serial DER: 17 bytes (00 added)" "$D/ca.asn1" "l= +17 prim: +INTEGER +:9A1F33475B6C7D8E9FA0B1C2D3E4F506$"
has "sha256WithRSAEncryption" "$T" "Signature Algorithm: sha256WithRSAEncryption"
has "subject = issuer" "$T" "Issuer: O ?= ?PhotoBeam, CN ?= ?PhotoBeam Taylor"
has "subject" "$T" "Subject: O ?= ?PhotoBeam, CN ?= ?PhotoBeam Taylor"
has "RSA 2048" "$T" "Public-Key: \(2048 bit\)"
has "basicConstraints critical" "$T" "X509v3 Basic Constraints: critical"
has "CA:TRUE pathlen 0" "$T" "CA:TRUE, pathlen:0"
has "keyUsage critical" "$T" "X509v3 Key Usage: critical"
has "keyCertSign + cRLSign only" "$T" "^ +Certificate Sign, CRL Sign$"
has "SKI = sha1(RSAPublicKey)" "$T" "^ +$KID$"
has "nameConstraints critical" "$T" "X509v3 Name Constraints: critical"
for r in "IP:10.0.0.0/255.0.0.0" "IP:172.16.0.0/255.240.0.0" "IP:192.168.0.0/255.255.0.0" \
	"IP:169.254.0.0/255.255.0.0" "DNS:local"; do
	has "permitted $r" "$T" "^ +$r$"
done
if grep -q "Excluded" "$T" || grep -q "Authority Key" "$T" || grep -q "Alternative" "$T"; then
	bad "CA has unexpected extensions"
else ok "CA has no other extensions"; fi
openssl x509 -in "$D/ca.pem" -noout -subject -nameopt utf8,sep_comma_plus_space >"$D/ca.subj" 2>&1
has "UTF-8 CN (U+2019)" "$D/ca.subj" "PhotoBeam Taylor’s iPhone CA"

echo "-- server certificate contents"
T=$D/leaf.txt
has "subject CN = IP" "$T" "Subject: O ?= ?PhotoBeam, CN ?= ?192.168.1.20"
has "issuer = CA subject" "$T" "Issuer: O ?= ?PhotoBeam, CN ?= ?PhotoBeam Taylor"
has "basicConstraints critical" "$T" "X509v3 Basic Constraints: critical"
has "CA:FALSE" "$T" "^ +CA:FALSE$"
has "keyUsage critical" "$T" "X509v3 Key Usage: critical"
has "digitalSignature + keyEncipherment" "$T" "^ +Digital Signature, Key Encipherment$"
has "EKU serverAuth" "$T" "^ +TLS Web Server Authentication$"
has "SKI present" "$T" "X509v3 Subject Key Identifier"
has "AKI = CA SKI" "$T" "^ +(keyid:)?$KID$"
has "SAN" "$T" "^ +IP Address:192.168.1.20, DNS:Taylors-iPhone.local$"
if grep -q "Name Constraints" "$T"; then bad "leaf has nameConstraints"; else ok "leaf has no nameConstraints"; fi
has "no O when NULL" "$D/leaf_no_o.txt" "Subject: CN ?= ?192.168.1.20$"
has "20-byte serial" "$D/serial20.txt" "^ +7f:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:ff$"
has "many SANs (128)" "$D/many.txt" "IP Address:192.168.7.73, DNS:host-0.local"
has "many SANs, last" "$D/many.txt" "DNS:host-63.local$"
openssl x509 -in "$D/ca2060.pem" -noout -dates >"$D/ca2060.dates"
openssl x509 -in "$D/leaf2060.pem" -noout -dates >"$D/leaf2060.dates"
has "UTCTime 2049" "$D/ca2060.dates" "notBefore=Dec 31 00:00:00 2049 GMT"
has "GeneralizedTime 2070" "$D/ca2060.dates" "notAfter=Jan  1 00:00:00 2070 GMT"
has "GeneralizedTime 2060" "$D/leaf2060.dates" "notBefore=Jan  1 00:00:00 2060 GMT"
has "GeneralizedTime 2060 end" "$D/leaf2060.dates" "notAfter=Oct 27 00:00:00 2060 GMT"
has "asn1: UTCTIME in ca2060" "$D/ca2060.asn1" "UTCTIME +:491231000000Z"
has "asn1: GENERALIZEDTIME in ca2060" "$D/ca2060.asn1" "GENERALIZEDTIME +:20700101000000Z"

echo "-- openssl verify"
expect_ok "CA self-verify (x509_strict)" openssl verify -x509_strict -CAfile "$D/ca.pem" "$D/ca.pem"
expect_ok "leaf, sslserver" $V "$D/leaf.pem"
expect_ok "leaf, -verify_ip 192.168.1.20" $V -verify_ip 192.168.1.20 "$D/leaf.pem"
expect_ok "leaf, -verify_hostname Taylors-iPhone.local" $V -verify_hostname Taylors-iPhone.local "$D/leaf.pem"
expect_ok "leaf, hostname case-insensitive" $V -verify_hostname taylors-iphone.LOCAL "$D/leaf.pem"
expect_fail "leaf, wrong IP" "IP address mismatch" $V -verify_ip 192.168.1.21 "$D/leaf.pem"
expect_fail "leaf, wrong name" "hostname mismatch" $V -verify_hostname other.local "$D/leaf.pem"
expect_fail "CN is not a host name (IP only via SAN)" "mismatch" $V -verify_hostname 192.168.1.20 "$D/leaf.pem"
expect_ok "leaf without O" $V -verify_ip 192.168.1.20 "$D/leaf_no_o.pem"
expect_ok "ok_edges (range edges, a.b.c.local, LOCAL, x.Local)" $V -verify_ip 172.31.255.255 "$D/ok_edges.pem"
expect_ok "many SANs" $V -verify_ip 192.168.7.73 -verify_hostname host-63.local "$D/many.pem"
expect_ok "20-byte serial, 397 days" $V "$D/serial20.pem"
expect_ok "2060 chain at 2060-03-01" openssl verify -x509_strict -attime 2845324800 -CAfile "$D/ca2060.pem" \
	-purpose sslserver -verify_ip 192.168.1.20 "$D/leaf2060.pem"
expect_fail "2060 leaf today" "not yet valid" openssl verify -x509_strict -CAfile "$D/ca2060.pem" "$D/leaf2060.pem"
expect_fail "leaf against the wrong CA" "unable to get local issuer" \
	openssl verify -x509_strict -CAfile "$D/ca2060.pem" "$D/leaf.pem"
for c in bad_ip_8888 bad_dns_example bad_dns_only_example bad_ip_172_32 bad_ip_192_169 bad_ip_169_255 bad_ip_11 \
	bad_dns_notlocal bad_dns_local_mid; do
	expect_fail "$c" "permitted subtree violation" $V "$D/$c.pem"
done
# IP-only server certificate: OpenSSL then reads a host-name-looking CN as a DNS name for the constraints
if out=$($V "$D/ip_only.pem" 2>&1); then
	echo "  info ip_only (SAN IP only, CN 192.168.1.20) verifies"
else
	echo "  info ip_only (SAN IP only, CN 192.168.1.20) does NOT verify: $(echo "$out" | grep -m1 error)"
fi

echo "-- TLS 1.2 handshake (s_server + s_client)"
PORT=$((20000 + $$ % 20000))
openssl s_server -accept "127.0.0.1:$PORT" -cert "$D/leaf.pem" -key "$D/leaf.key" -CAfile "$D/ca.pem" -tls1_2 \
	-quiet >"$D/s_server.log" 2>&1 &
SPID=$!
i=0
while [ $i -lt 100 ] && ! ss -ltn 2>/dev/null | grep -q "127.0.0.1:$PORT "; do sleep 0.1; i=$((i + 1)); done
C="openssl s_client -connect 127.0.0.1:$PORT -tls1_2 -CAfile $D/ca.pem -verify_return_error -brief"
tls() {   # tls NAME EXPECT(ok|fail) ARGS...
	n=$1; want=$2; shift 2
	out=$($C "$@" </dev/null 2>&1); rc=$?
	if [ "$want" = ok ] && [ $rc -eq 0 ] && echo "$out" | grep -q "Verification: OK" &&
		echo "$out" | grep -q "Protocol version: TLSv1.2"; then
		ok "$n ($(echo "$out" | grep -m1 'Ciphersuite' | sed 's/.*: //'))"
	elif [ "$want" = fail ] && [ $rc -ne 0 ]; then
		ok "$n (refused: $(echo "$out" | grep -m1 -o 'verify error:[^:]*:[^:]*\|error:[^ ]*' | head -1))"
	else
		bad "$n"; echo "$out" | sed 's/^/       /'
	fi
}
tls "-verify_ip 192.168.1.20" ok -verify_ip 192.168.1.20
tls "-servername + -verify_hostname Taylors-iPhone.local" ok -servername Taylors-iPhone.local \
	-verify_hostname Taylors-iPhone.local
tls "-servername + -verify_ip" ok -servername Taylors-iPhone.local -verify_ip 192.168.1.20
tls "ECDHE-RSA-AES128-SHA (a CBC suite)" ok -cipher ECDHE-RSA-AES128-SHA -verify_ip 192.168.1.20
tls "wrong IP refused" fail -verify_ip 10.0.0.1
kill $SPID 2>/dev/null
wait $SPID 2>/dev/null

echo "-- Python cryptography (strict DER parse, independent path validation)"
if python3 -c "import cryptography.x509.verification" 2>/dev/null; then
	python3 - "$D" <<'EOF' || fail=1
import datetime, ipaddress, sys
from cryptography import x509
from cryptography.x509 import verification as v
d = sys.argv[1]
ok = True
def load(n):
    return x509.load_der_x509_certificate(open(f"{d}/{n}.der", "rb").read())
names = """ca leaf leaf_no_o ip_only bad_ip_8888 bad_dns_example bad_dns_only_example bad_ip_172_32 bad_ip_192_169
bad_ip_169_255 bad_ip_11 bad_dns_notlocal bad_dns_local_mid ok_edges many serial20 ca2060 leaf2060""".split()
for n in names:
    try:
        c = load(n)
        [e.value for e in c.extensions]   # parses every extension strictly
        c.subject.rfc4514_string(); c.issuer.rfc4514_string()
    except Exception as e:
        print(f"  FAIL parse {n}: {e!r}"); ok = False
print("  ok   strict parse of all certificates" if ok else "  FAIL strict parse")
ca = load("ca")
store = v.Store([ca])
now = datetime.datetime.now(datetime.timezone.utc)
def check(n, subj, want):
    global ok
    pb = v.PolicyBuilder().store(store).time(now)
    try:
        pb.build_server_verifier(subj).verify(load(n), [])
        res = "ok"
    except Exception as e:
        res = f"fail: {e}"
    good = (res == "ok") == want
    ok &= good
    print(f"  {'ok  ' if good else 'FAIL'} {n} {subj.value} -> {res[:110]}")
check("leaf", v.IPAddress(ipaddress.ip_address("192.168.1.20")), True)
check("leaf", v.DNSName("Taylors-iPhone.local"), True)
check("many", v.DNSName("host-17.local"), True)
check("ip_only", v.IPAddress(ipaddress.ip_address("192.168.1.20")), True)
check("leaf", v.IPAddress(ipaddress.ip_address("192.168.1.21")), False)
check("bad_ip_8888", v.IPAddress(ipaddress.ip_address("8.8.8.8")), False)
check("bad_dns_example", v.DNSName("example.com"), False)
check("bad_dns_notlocal", v.DNSName("notlocal"), False)
check("bad_ip_172_32", v.IPAddress(ipaddress.ip_address("172.32.0.1")), False)
sys.exit(0 if ok else 1)
EOF
else
	echo "  skip (python3 cryptography >= 42 not installed)"
fi

echo "-- PKCS#10 requests (pb_x509_csr)"
for c in csr csr_multi; do
	if out=$(openssl req -in "$D/$c.der" -inform DER -verify -noout -text 2>&1) &&
		echo "$out" | grep -q "verify OK"; then
		echo "$out" >"$D/$c.txt"
		ok "$c: openssl req -verify ($(echo "$out" | grep -m1 'verify OK'))"
	else
		bad "$c: openssl req -verify"; echo "$out" | sed 's/^/       /'
	fi
	if openssl req -inform DER -in "$D/$c.der" -outform DER | cmp -s - "$D/$c.der" &&
		openssl req -inform DER -in "$D/$c.der" -outform PEM | cmp -s - "$D/$c.pem" &&
		openssl asn1parse -inform DER -in "$D/$c.der" -i >"$D/$c.asn1" 2>&1 &&
		! grep -q "Error in encoding" "$D/$c.asn1"; then
		ok "$c: DER round trip, PEM = openssl's PEM, asn1parse"
	else
		bad "$c: DER round trip / PEM / asn1parse"
	fi
done
T=$D/csr.txt
has "version 1 (0)" "$T" "Version: 1 \(0x0\)"
has "subject CN only" "$T" "Subject: CN ?= ?a1b2\.pb\.example\.org$"
has "RSA 2048" "$T" "Public-Key: \(2048 bit\)"
has "extensionRequest" "$T" "Requested Extensions:"
has "SAN" "$T" "^ +DNS:a1b2\.pb\.example\.org$"
has "sha256WithRSAEncryption" "$T" "Signature Algorithm: sha256WithRSAEncryption"
if grep -q "critical" "$T"; then bad "SAN marked critical"; else ok "SAN not critical"; fi
has "multi: SAN order" "$D/csr_multi.txt" \
	"^ +DNS:x\.pb\.example\.org, DNS:a1b2\.pb\.example\.org, DNS:c3d4\.pb\.example\.org$"
# a test CA (openssl's own, no name constraints) signs the request the way an ACME CA would: SAN copied
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$D/tca.key" -out "$D/tca.pem" -days 2 -subj "/CN=Test ACME CA" \
	>/dev/null 2>&1
for c in csr csr_multi; do
	expect_ok "$c: openssl x509 -req signs it" openssl x509 -req -in "$D/$c.der" -inform DER -CA "$D/tca.pem" \
		-CAkey "$D/tca.key" -set_serial 7 -days 90 -copy_extensions copyall -out "$D/$c.crt"
done
expect_ok "signed csr verifies for a1b2.pb.example.org" openssl verify -CAfile "$D/tca.pem" -purpose sslserver \
	-verify_hostname a1b2.pb.example.org "$D/csr.crt"
expect_ok "signed csr_multi verifies for c3d4.pb.example.org" openssl verify -CAfile "$D/tca.pem" \
	-purpose sslserver -verify_hostname c3d4.pb.example.org "$D/csr_multi.crt"
expect_fail "signed csr, other name" "hostname mismatch" openssl verify -CAfile "$D/tca.pem" \
	-verify_hostname b.pb.example.org "$D/csr.crt"
openssl x509 -in "$D/csr.crt" -noout -pubkey >"$D/csr.crt.pub" 2>&1
openssl pkey -in "$D/leaf.key" -pubout >"$D/leaf.pubkey" 2>&1
if cmp -s "$D/csr.crt.pub" "$D/leaf.pubkey"; then ok "signed certificate carries the phone's key"
else bad "signed certificate key differs"; fi
if python3 -c "import cryptography.x509" 2>/dev/null; then
	python3 - "$D" <<'EOF' || fail=1
import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
d = sys.argv[1]
ok = True
def chk(cond, msg):
    global ok
    ok &= bool(cond)
    print(f"  {'ok  ' if cond else 'FAIL'} {msg}")
for n, want in (("csr", ["a1b2.pb.example.org"]),
                ("csr_multi", ["x.pb.example.org", "a1b2.pb.example.org", "c3d4.pb.example.org"])):
    der = open(f"{d}/{n}.der", "rb").read()
    pem = open(f"{d}/{n}.pem", "rb").read()
    r = x509.load_der_x509_csr(der)
    chk(x509.load_pem_x509_csr(pem).public_bytes(serialization.Encoding.DER) == der,
        f"{n}: PEM and DER load the same")
    chk(r.is_signature_valid, f"{n}: is_signature_valid")
    chk(isinstance(r.signature_hash_algorithm, hashes.SHA256), f"{n}: SHA-256")
    chk(r.public_key().key_size == 2048, f"{n}: RSA 2048")
    cn = r.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    chk(len(r.subject) == 1 and len(cn) == 1 and cn[0].value == "a1b2.pb.example.org", f"{n}: subject is CN only")
    san = r.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    names = san.value.get_values_for_type(x509.DNSName)
    chk(names == want and not san.critical and len(r.extensions) == 1, f"{n}: SAN {names}")
    chk(not san.value.get_values_for_type(x509.IPAddress), f"{n}: no IP SANs")
    # lego (certcrypto.ExtractDomainsCSR): domains = CN, then SAN DNS names not already listed. With the CN in the
    # SAN the order's identifiers are exactly the SAN set, so Let's Encrypt's finalize sees the same names.
    dom = [cn[0].value] + [s for s in names if s != cn[0].value]
    chk(cn[0].value in names and sorted(dom) == sorted(names) and all(s == s.lower() for s in dom),
        f"{n}: lego order {dom} == SAN set, lowercase")
    chk(len(cn[0].value) <= 64, f"{n}: CN <= 64 bytes (Let's Encrypt)")
    c = x509.load_pem_x509_certificate(open(f"{d}/{n}.crt", "rb").read())
    got = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    chk(got == want, f"{n}: CA-signed certificate SAN {got}")
sys.exit(0 if ok else 1)
EOF
else
	echo "  skip Python CSR checks (python3 cryptography not installed)"
fi

if [ $fail -eq 0 ]; then echo "x509check: all passed"; else echo "x509check: FAILED"; fi
exit $fail
