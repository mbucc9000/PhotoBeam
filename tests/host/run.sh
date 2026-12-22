#!/bin/sh
# Host test suite for PhotoBeam's portable C core (Linux: gcc, python3, unzip).
#   tests/host/run.sh [--no-big]
# 1. strict compile of the core (pedantic C99 and friends)
# 2. pbtest (gcc -O2) in TZ America/Los_Angeles, with the two sparse 4+ GB ZIP64 archives unless --no-big
# 3. pbtest_san (ASan + UBSan) in TZ Asia/Kolkata (a half-hour offset), small archives only
# 4. zipcheck.py on each output folder (Python zipfile, raw record walk, unzip -t, extraction)
# 5. x509test and x509test_san (certificates from app/pb_x509.c, keys and signatures by the openssl CLI), then
#    x509check.sh on each output folder (openssl x509/verify/asn1parse, a TLS 1.2 handshake, Python cryptography;
#    also the PKCS#10 requests: openssl req -verify, signing by a test CA, Python cryptography, lego's CN/SAN rule)
# 6. snitest and snitest_san (pb_tls_sni on ClientHellos captured from openssl s_client, synthetic ones, every
#    truncation, a mutation fuzz loop)
# The big archives are sparse files (about 1 MB on disk each) and are deleted after they pass.
# Exit 0 only when everything passed.
set -u
cd "$(dirname "$0")" || exit 1
BIG=--big
[ "${1:-}" = "--no-big" ] && BIG=""
fail=0

echo "== build"
make -s clean && make -s strict && make -s all || { echo "run.sh: BUILD FAILED"; exit 1; }

echo "== pbtest (gcc -O2), TZ=America/Los_Angeles $BIG"
rm -rf out && mkdir out
TZ=America/Los_Angeles ./pbtest out $BIG || fail=1
echo "== zipcheck out"
TZ=America/Los_Angeles python3 zipcheck.py out || fail=1
rm -f out/big.zip out/big2.zip

echo "== pbtest_san (address + undefined sanitizers), TZ=Asia/Kolkata"
rm -rf out_san && mkdir out_san
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
	TZ=Asia/Kolkata ./pbtest_san out_san || fail=1
echo "== zipcheck out_san"
TZ=Asia/Kolkata python3 zipcheck.py out_san || fail=1

echo "== x509test (gcc -O2)"
rm -rf x509 && mkdir x509
./x509test x509 || fail=1
echo "== x509check x509"
sh x509check.sh x509 || fail=1

echo "== x509test_san (address + undefined sanitizers)"
rm -rf x509_san && mkdir x509_san
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
	./x509test_san x509_san || fail=1
echo "== x509check x509_san"
sh x509check.sh x509_san || fail=1

echo "== snitest (gcc -O2)"
rm -rf sni && mkdir sni
./snitest sni 1000000 || fail=1

echo "== snitest_san (address + undefined sanitizers)"
rm -rf sni_san && mkdir sni_san
ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
	./snitest_san sni_san 200000 || fail=1

if [ $fail -eq 0 ]; then echo "run.sh: ALL PASSED"; else echo "run.sh: FAILED"; fi
exit $fail
