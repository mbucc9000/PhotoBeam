// test_x509.c: host tests for app/pb_x509.c (the X.509 builder), with the openssl CLI for keys and signatures.
//   ./x509test OUTDIR
// 1. SHA-1, DigestInfo, base64 and PEM against known vectors and the openssl CLI
// 2. RSA-2048 keys from `openssl genpkey`; the CA is signed the way the phone does it (SHA-256, DigestInfo, raw
//    PKCS#1 v1.5 via `openssl pkeyutl`), server certificates with `openssl dgst -sha256 -sign`
// 3. certificates for x509check.sh written to OUTDIR (ca, leaf, name-constraint violations, many SANs, edge cases)
// 4. in-memory checks with a fake signer: a strict DER walk of every certificate, validity encodings against
//    gmtime_r over thousands of random times, every too-small buffer size (exact-size heap buffers, so the
//    sanitizer build catches any write past cap) and bad inputs
// 5. PKCS#10 requests from pb_x509_csr: csr/csr_multi written to OUTDIR for x509check.sh, a strict structure walk,
//    every too-small buffer, name/key/signer rules
// Exit 0 only when everything passed.
#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pb_x509.h"

static int failures;

#define T_CHECK(c)                                                          \
	do {                                                                    \
		if (!(c)) {                                                         \
			failures++;                                                     \
			printf("test_x509: FAIL line %d: %s\n", __LINE__, #c);          \
		}                                                                   \
	} while (0)

static const char *outdir;

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t rnd(void)   // xorshift64*
{
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	return rng_state * 2685821657736338717ULL;
}

// ---------------------------------------------------------------------------------------------------------------
// Files and commands

static void path_of(char *buf, size_t cap, const char *name)
{
	snprintf(buf, cap, "%s/%s", outdir, name);
}

static int sh(const char *fmt, ...)
{
	char cmd[4096];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(cmd, sizeof cmd, fmt, ap);
	va_end(ap);
	return system(cmd);
}

static int write_file(const char *name, const void *data, size_t len)
{
	char p[1024];
	FILE *f;
	size_t n;
	path_of(p, sizeof p, name);
	f = fopen(p, "wb");
	if (!f) return -1;
	n = len ? fwrite(data, 1, len, f) : 0;
	return (fclose(f) == 0 && n == len) ? 0 : -1;
}

static uint8_t *read_file(const char *name, size_t *len)   // malloc'd, NULL on error
{
	char p[1024];
	FILE *f;
	uint8_t *b = NULL;
	long n;
	path_of(p, sizeof p, name);
	f = fopen(p, "rb");
	if (!f) return NULL;
	if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0) {
		b = (uint8_t *)malloc((size_t)n + 1);
		if (b && fread(b, 1, (size_t)n, f) != (size_t)n) {
			free(b);
			b = NULL;
		}
		*len = (size_t)n;
	}
	fclose(f);
	return b;
}

// ---------------------------------------------------------------------------------------------------------------
// Keys and signers

typedef struct {
	char name[32];
	uint8_t *pub;   // PKCS#1 RSAPublicKey DER
	size_t len;
} t_key;

static int make_key(t_key *k, const char *name, unsigned bits)
{
	snprintf(k->name, sizeof k->name, "%s", name);
	if (sh("openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:%u -out '%s/%s.key' 2>/dev/null", bits, outdir,
	       name) != 0 ||
	    sh("openssl rsa -in '%s/%s.key' -RSAPublicKey_out -outform DER -out '%s/%s.pub' 2>/dev/null", outdir, name,
	       outdir, name) != 0)
		return -1;
	{
		char f[64];
		snprintf(f, sizeof f, "%s.pub", name);
		k->pub = read_file(f, &k->len);
	}
	return k->pub ? 0 : -1;
}

typedef struct {
	const t_key *key;
	int phone_style;   // 1: SHA-256 + pb_x509_digestinfo_sha256 + raw PKCS#1 (SecKeyRawSign kSecPaddingPKCS1)
	unsigned calls;
} t_signer;

static int sign_openssl(void *ctx, const uint8_t *data, size_t len, uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
	t_signer *s = (t_signer *)ctx;
	uint8_t *b;
	size_t n;
	s->calls++;
	if (write_file("tbs.bin", data, len) != 0) return -1;
	if (s->phone_style) {
		uint8_t *h, di[51];
		if (sh("openssl dgst -sha256 -binary -out '%s/tbs.sha256' '%s/tbs.bin'", outdir, outdir) != 0) return -1;
		h = read_file("tbs.sha256", &n);
		if (!h || n != 32) {
			free(h);
			return -1;
		}
		pb_x509_digestinfo_sha256(h, di);
		free(h);
		if (write_file("tbs.di", di, sizeof di) != 0 ||
		    sh("openssl pkeyutl -sign -inkey '%s/%s.key' -pkeyopt rsa_padding_mode:pkcs1 -in '%s/tbs.di' "
		       "-out '%s/tbs.sig'", outdir, s->key->name, outdir, outdir) != 0)
			return -1;
	} else {
		if (sh("openssl dgst -sha256 -sign '%s/%s.key' -out '%s/tbs.sig' '%s/tbs.bin'", outdir, s->key->name, outdir,
		       outdir) != 0)
			return -1;
	}
	b = read_file("tbs.sig", &n);
	if (!b || n == 0 || n > sig_cap) {
		free(b);
		return -1;
	}
	memcpy(sig, b, n);
	free(b);
	*sig_len = n;
	return 0;
}

enum { F_OK = 0, F_FAIL, F_LONG, F_SHORT, F_ZERO };

typedef struct {
	size_t n;   // modulus bytes
	int mode;
	unsigned calls;
	size_t last_cap;
} t_fake;

static int sign_fake(void *ctx, const uint8_t *data, size_t len, uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
	t_fake *f = (t_fake *)ctx;
	size_t i, n = f->n;
	f->calls++;
	f->last_cap = sig_cap;
	if (f->mode == F_FAIL || !data || len == 0) return -1;
	if (f->mode == F_LONG) n++;
	if (f->mode == F_SHORT) n -= 3;
	if (n > sig_cap) return -1;
	for (i = 0; i < n; i++) sig[i] = (uint8_t)(0xA5u ^ i ^ data[i % len]);
	sig[0] |= 0x01;
	*sig_len = f->mode == F_ZERO ? 0 : n;
	return 0;
}

// ---------------------------------------------------------------------------------------------------------------
// Strict DER reader

typedef struct {
	uint8_t tag;
	const uint8_t *c;   // contents
	size_t len;         // contents length
	size_t total;       // header + contents
} t_tlv;

static int tlv(const uint8_t *p, size_t n, t_tlv *t)
{
	size_t len, hl, i;
	if (n < 2 || (p[0] & 0x1Fu) == 0x1Fu) return -1;   // no high tag numbers here
	if (p[1] < 0x80) {
		len = p[1];
		hl = 2;
	} else {
		size_t nb = p[1] & 0x7Fu;
		if (nb == 0 || nb > 4 || n < 2 + nb || p[2] == 0) return -1;
		for (len = 0, i = 0; i < nb; i++) len = (len << 8) | p[2 + i];
		if (len < 0x80) return -1;
		hl = 2 + nb;
	}
	if (len > n - hl) return -1;
	t->tag = p[0];
	t->c = p + hl;
	t->len = len;
	t->total = hl + len;
	return 0;
}

// Walks every TLV, recursing into constructed ones and into OCTET STRINGs whose contents are DER (extnValue).
// Checks primitive rules: BOOLEAN is FF, INTEGER minimal, BIT STRING unused-bit count, NULL empty, times shape.
static int der_walk(const uint8_t *p, size_t n, int depth)
{
	if (depth > 20) return -1;
	while (n > 0) {
		t_tlv t;
		if (tlv(p, n, &t) != 0) return -1;
		if (t.tag & 0x20u) {
			if (der_walk(t.c, t.len, depth + 1) != 0) return -1;
		} else {
			switch (t.tag) {
			case 0x01:
				if (t.len != 1 || t.c[0] != 0xFF) return -1;   // DER TRUE (FALSE is never written: DEFAULT)
				break;
			case 0x02:
				if (t.len == 0 || (t.len > 1 && ((t.c[0] == 0 && !(t.c[1] & 0x80)) ||
				                                 (t.c[0] == 0xFF && (t.c[1] & 0x80)))))
					return -1;
				break;
			case 0x03:
				if (t.len == 0 || t.c[0] > 7 || (t.len == 1 && t.c[0] != 0)) return -1;
				if (t.c[0] && (t.c[t.len - 1] & ((1u << t.c[0]) - 1u))) return -1;   // unused bits must be 0
				if (t.c[0] && !(t.c[t.len - 1] & (1u << t.c[0]))) return -1;          // named bits: no trailing 0
				break;
			case 0x04: {
				t_tlv in;
				if (t.len && tlv(t.c, t.len, &in) == 0 && in.total == t.len && (in.tag & 0x20u))
					if (der_walk(t.c, t.len, depth + 1) != 0) return -1;
				break;
			}
			case 0x05:
				if (t.len != 0) return -1;
				break;
			case 0x17:
				if (t.len != 13 || t.c[12] != 'Z') return -1;
				break;
			case 0x18:
				if (t.len != 15 || t.c[14] != 'Z') return -1;
				break;
			default:
				break;
			}
		}
		p += t.total;
		n -= t.total;
	}
	return 0;
}

// The idx-th child of a constructed TLV
static int child(const t_tlv *parent, unsigned idx, t_tlv *out)
{
	const uint8_t *p = parent->c;
	size_t n = parent->len;
	unsigned i;
	for (i = 0;; i++) {
		if (tlv(p, n, out) != 0) return -1;
		if (i == idx) return 0;
		p += out->total;
		n -= out->total;
	}
}

// Full structural check; fills the TBS, the validity times and the extensions SEQUENCE
typedef struct {
	t_tlv cert, tbs, serial, nb, na, exts;
} t_parsed;

static int parse_cert(const uint8_t *der, size_t len, t_parsed *ps)
{
	t_tlv a, validity, sigv;
	if (tlv(der, len, &ps->cert) != 0 || ps->cert.total != len || ps->cert.tag != 0x30) return -1;
	if (der_walk(der, len, 0) != 0) return -1;
	if (child(&ps->cert, 0, &ps->tbs) || child(&ps->cert, 1, &a) || child(&ps->cert, 2, &sigv)) return -1;
	if (ps->tbs.total + a.total + sigv.total != ps->cert.len || sigv.tag != 0x03 || sigv.c[0] != 0) return -1;
	if (child(&ps->tbs, 0, &a) || a.tag != 0xA0 || child(&ps->tbs, 1, &ps->serial) || ps->serial.tag != 0x02)
		return -1;
	if (ps->serial.c[0] & 0x80u) return -1;   // must be positive
	if (child(&ps->tbs, 4, &validity) || child(&validity, 0, &ps->nb) || child(&validity, 1, &ps->na)) return -1;
	if (child(&ps->tbs, 7, &a) || a.tag != 0xA3 || child(&a, 0, &ps->exts)) return -1;
	return 0;
}

// Expected UTCTime/GeneralizedTime contents for t
static void expect_time(int64_t t, char *buf, size_t cap, uint8_t *tag)
{
	struct tm tm;
	time_t tt = (time_t)t;
	gmtime_r(&tt, &tm);
	if (tm.tm_year + 1900 >= 1950 && tm.tm_year + 1900 <= 2049) {
		strftime(buf, cap, "%y%m%d%H%M%SZ", &tm);
		*tag = 0x17;
	} else {
		snprintf(buf, cap, "%04d", tm.tm_year + 1900);
		strftime(buf + 4, cap - 4, "%m%d%H%M%SZ", &tm);
		*tag = 0x18;
	}
}

static int time_is(const t_tlv *t, int64_t v)
{
	char want[32];
	uint8_t tag;
	expect_time(v, want, sizeof want, &tag);
	return t->tag == tag && t->len == strlen(want) && memcmp(t->c, want, t->len) == 0;
}

// ---------------------------------------------------------------------------------------------------------------
// Fixtures

#define DAY 86400LL

static const uint8_t serial16[16] = {0x9A, 0x1F, 0x33, 0x47, 0x5B, 0x6C, 0x7D, 0x8E,
                                     0x9F, 0xA0, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5, 0x06};   // high bit set

static t_key k_ca, k_leaf, k_weak, k_ca2060;
static int64_t now_s;

static const char ca_cn[] = "PhotoBeam Taylor\xE2\x80\x99s iPhone CA";   // U+2019 apostrophe, as iOS names have
static const char org[] = "PhotoBeam";

static void ca_params(pb_x509_params *p, const t_key *k)
{
	memset(p, 0, sizeof *p);
	p->serial = serial16;
	p->serial_len = sizeof serial16;
	p->subject_cn = p->issuer_cn = ca_cn;
	p->subject_o = p->issuer_o = org;
	p->not_before = now_s - DAY;
	p->not_after = now_s + 3652 * DAY;
	p->rsa_pub = p->issuer_rsa_pub = k->pub;
	p->rsa_pub_len = p->issuer_rsa_pub_len = k->len;
	p->is_ca = 1;
}

static void leaf_params(pb_x509_params *p, const uint32_t *ips, size_t nips, const char *const *dns, size_t ndns)
{
	static const uint8_t s[16] = {0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
	                              0x23, 0x84, 0x62, 0x64, 0x33, 0x83, 0x27, 0x95};
	memset(p, 0, sizeof *p);
	p->serial = s;
	p->serial_len = sizeof s;
	p->subject_cn = "192.168.1.20";
	p->subject_o = org;
	p->issuer_cn = ca_cn;
	p->issuer_o = org;
	p->not_before = now_s - DAY;
	p->not_after = now_s + 396 * DAY;
	p->rsa_pub = k_leaf.pub;
	p->rsa_pub_len = k_leaf.len;
	p->issuer_rsa_pub = k_ca.pub;
	p->issuer_rsa_pub_len = k_ca.len;
	p->san_ipv4 = ips;
	p->san_ipv4_count = nips;
	p->san_dns = dns;
	p->san_dns_count = ndns;
}

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))

// Builds with the openssl signer, checks the DER, writes NAME.der and NAME.pem. Returns 0 on success.
static int emit(const char *name, const pb_x509_params *p, const t_key *issuer, int phone_style)
{
	uint8_t der[PB_X509_BUF];
	char pem[PB_X509_BUF * 2], fn[96];
	size_t len = 0, plen = 0;
	t_signer s;
	t_parsed ps;
	s.key = issuer;
	s.phone_style = phone_style;
	s.calls = 0;
	if (pb_x509_make(p, sign_openssl, &s, der, sizeof der, &len) != 0) {
		printf("test_x509: FAIL building %s\n", name);
		failures++;
		return -1;
	}
	T_CHECK(s.calls == 1);
	T_CHECK(parse_cert(der, len, &ps) == 0);
	T_CHECK(time_is(&ps.nb, p->not_before) && time_is(&ps.na, p->not_after));
	T_CHECK(pb_x509_pem("CERTIFICATE", der, len, pem, sizeof pem, &plen) == 0 && plen == strlen(pem));
	snprintf(fn, sizeof fn, "%s.der", name);
	T_CHECK(write_file(fn, der, len) == 0);
	snprintf(fn, sizeof fn, "%s.pem", name);
	T_CHECK(write_file(fn, pem, plen) == 0);
	return 0;
}

// ---------------------------------------------------------------------------------------------------------------
// 1. Primitives

static void hex(const uint8_t *b, size_t n, char *out)
{
	size_t i;
	for (i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}

static void test_sha1(void)
{
	static const struct {
		const char *in, *want;
	} v[] = {
		{"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
		{"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "84983e441c3bd26ebaae4aa1f95129e5e54670f1"},
	};
	static const size_t lens[] = {1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 4097};
	uint8_t d[20], *buf, *ref;
	char h[41];
	size_t i, n;
	for (i = 0; i < sizeof v / sizeof v[0]; i++) {
		pb_x509_sha1(v[i].in, strlen(v[i].in), d);
		hex(d, 20, h);
		T_CHECK(strcmp(h, v[i].want) == 0);
	}
	buf = (uint8_t *)malloc(1000000);
	if (!buf) {
		failures++;
		return;
	}
	memset(buf, 'a', 1000000);
	pb_x509_sha1(buf, 1000000, d);
	hex(d, 20, h);
	T_CHECK(strcmp(h, "34aa973cd4c4daa4f61eeb2bdbad27316534016f") == 0);
	for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {   // against openssl, around the padding boundaries
		size_t j;
		for (j = 0; j < lens[i]; j++) buf[j] = (uint8_t)rnd();
		T_CHECK(write_file("sha1.bin", buf, lens[i]) == 0);
		T_CHECK(sh("openssl dgst -sha1 -binary -out '%s/sha1.out' '%s/sha1.bin'", outdir, outdir) == 0);
		ref = read_file("sha1.out", &n);
		pb_x509_sha1(buf, lens[i], d);
		T_CHECK(ref && n == 20 && memcmp(ref, d, 20) == 0);
		free(ref);
	}
	free(buf);
}

static void test_base64_pem(void)
{
	static const char *in[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
	static const char *want[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
	char out[64], pem[512];
	uint8_t data[100];
	size_t i, n;
	for (i = 0; i < 7; i++) {
		size_t len = strlen(in[i]);
		T_CHECK(pb_x509_base64((const uint8_t *)in[i], len, out, sizeof out, &n) == 0 && n == strlen(want[i]) &&
		        strcmp(out, want[i]) == 0);
		T_CHECK(pb_x509_base64((const uint8_t *)in[i], len, out, strlen(want[i]), &n) == -1);   // no room for NUL
	}
	for (i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 7u);
	// 96 bytes = exactly two 64-character lines; 100 = two and a short one
	T_CHECK(pb_x509_pem("CERTIFICATE", data, 96, pem, sizeof pem, &n) == 0);
	T_CHECK(n == 28 + 65 + 65 + 26 && pem[28 + 64] == '\n' && pem[28 + 129] == '\n');
	T_CHECK(pb_x509_pem("CERTIFICATE", data, 100, pem, sizeof pem, &n) == 0 && n == 28 + 65 + 65 + 9 + 26);
	T_CHECK(pb_x509_pem("CERTIFICATE", data, 100, pem, n, &n) == -1);
	T_CHECK(pb_x509_pem("CERTIFICATE", data, 0, pem, sizeof pem, &n) == 0 &&
	        strcmp(pem, "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n") == 0);
}

static void test_digestinfo(void)
{
	uint8_t h[32], di[51];
	static const uint8_t prefix[19] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	                                   0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
	size_t i;
	for (i = 0; i < 32; i++) h[i] = (uint8_t)(0xF0u + i);
	pb_x509_digestinfo_sha256(h, di);
	T_CHECK(memcmp(di, prefix, 19) == 0 && memcmp(di + 19, h, 32) == 0);
	T_CHECK(der_walk(di, 51, 0) == 0);
}

static void test_key_ids(void)
{
	uint8_t id[20], *ref;
	size_t n;
	pb_x509_key_id(k_ca.pub, k_ca.len, id);
	T_CHECK(sh("openssl dgst -sha1 -binary -out '%s/ca.keyid' '%s/ca.pub'", outdir, outdir) == 0);
	ref = read_file("ca.keyid", &n);
	T_CHECK(ref && n == 20 && memcmp(ref, id, 20) == 0);
	free(ref);
	if (ref && n == 20) {   // x509check.sh compares this with the SKI/AKI openssl prints
		char h[64];
		size_t i;
		for (i = 0; i < 20; i++) sprintf(h + 3 * i, "%02X%s", id[i], i < 19 ? ":" : "\n");
		T_CHECK(write_file("ca.keyid.txt", h, strlen(h)) == 0);
	}
}

// ---------------------------------------------------------------------------------------------------------------
// 2./3. Real certificates for x509check.sh

static void real_certs(void)
{
	pb_x509_params p;
	static const uint32_t ip_main[] = {IP4(192, 168, 1, 20)};
	static const char *const dns_main[] = {"Taylors-iPhone.local"};
	static const uint32_t ip_pub[] = {IP4(8, 8, 8, 8)};
	static const char *const dns_pub[] = {"example.com"};
	static const uint32_t ip_172[] = {IP4(172, 32, 0, 1)};
	static const uint32_t ip_192[] = {IP4(192, 169, 0, 1)};
	static const uint32_t ip_169[] = {IP4(169, 255, 0, 1)};
	static const uint32_t ip_11[] = {IP4(11, 0, 0, 1)};
	static const char *const dns_suffix[] = {"notlocal"};
	static const char *const dns_local_mid[] = {"local.example.com"};
	static const uint32_t ip_edges[] = {IP4(10, 0, 0, 0),      IP4(10, 255, 255, 255), IP4(172, 16, 0, 0),
	                                    IP4(172, 31, 255, 255), IP4(192, 168, 0, 0),   IP4(192, 168, 255, 255),
	                                    IP4(169, 254, 0, 1),    IP4(169, 254, 255, 254)};
	static const char *const dns_edges[] = {"a.b.c.local", "LOCAL", "x.Local"};
	static const uint8_t s20[20] = {0x7F, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 0xFF};
	uint32_t many_ip[64];
	char many_names[64][32];
	const char *many_dns[64];
	size_t i;

	ca_params(&p, &k_ca);
	emit("ca", &p, &k_ca, 1);

	leaf_params(&p, ip_main, 1, dns_main, 1);
	emit("leaf", &p, &k_ca, 0);
	leaf_params(&p, ip_main, 1, dns_main, 1);
	p.subject_o = NULL;
	emit("leaf_no_o", &p, &k_ca, 1);
	leaf_params(&p, ip_main, 1, NULL, 0);   // IP SAN only (CN is the IP)
	emit("ip_only", &p, &k_ca, 0);

	// name-constraint violations (each must FAIL verification)
	leaf_params(&p, ip_pub, 1, dns_main, 1);
	p.subject_cn = "8.8.8.8";
	emit("bad_ip_8888", &p, &k_ca, 0);
	leaf_params(&p, ip_main, 1, dns_pub, 1);
	emit("bad_dns_example", &p, &k_ca, 0);
	leaf_params(&p, NULL, 0, dns_pub, 1);
	p.subject_cn = "example.com";
	emit("bad_dns_only_example", &p, &k_ca, 0);
	leaf_params(&p, ip_172, 1, dns_main, 1);
	emit("bad_ip_172_32", &p, &k_ca, 0);
	leaf_params(&p, ip_192, 1, dns_main, 1);
	emit("bad_ip_192_169", &p, &k_ca, 0);
	leaf_params(&p, ip_169, 1, dns_main, 1);
	emit("bad_ip_169_255", &p, &k_ca, 0);
	leaf_params(&p, ip_11, 1, dns_main, 1);
	emit("bad_ip_11", &p, &k_ca, 0);
	leaf_params(&p, ip_main, 1, dns_suffix, 1);
	emit("bad_dns_notlocal", &p, &k_ca, 0);
	leaf_params(&p, ip_main, 1, dns_local_mid, 1);
	emit("bad_dns_local_mid", &p, &k_ca, 0);

	// inside the constraints at the range edges
	leaf_params(&p, ip_edges, sizeof ip_edges / sizeof ip_edges[0], dns_edges, 3);
	emit("ok_edges", &p, &k_ca, 0);

	// many SAN entries
	for (i = 0; i < 64; i++) {
		many_ip[i] = IP4(192, 168, i / 8, 10 + i);
		snprintf(many_names[i], sizeof many_names[i], "host-%u.local", (unsigned)i);
		many_dns[i] = many_names[i];
	}
	leaf_params(&p, many_ip, 64, many_dns, 64);
	emit("many", &p, &k_ca, 0);

	// 20-byte serial (high bit clear), and the edge validity of exactly 397 days
	leaf_params(&p, ip_main, 1, dns_main, 1);
	p.serial = s20;
	p.serial_len = 20;
	p.not_after = p.not_before + 397 * DAY;
	emit("serial20", &p, &k_ca, 0);

	// GeneralizedTime: a CA from 2049-12-31 (UTCTime) to 2070-01-01 (GeneralizedTime), a leaf in 2060
	ca_params(&p, &k_ca2060);
	p.not_before = 2524521600LL;   // 2049-12-31T00:00:00Z
	p.not_after = 3155760000LL;    // 2070-01-01T00:00:00Z
	emit("ca2060", &p, &k_ca2060, 1);
	leaf_params(&p, ip_main, 1, dns_main, 1);
	p.issuer_rsa_pub = k_ca2060.pub;
	p.issuer_rsa_pub_len = k_ca2060.len;
	p.not_before = 2840140800LL;   // 2060-01-01T00:00:00Z
	p.not_after = 2840140800LL + 300 * DAY;
	emit("leaf2060", &p, &k_ca2060, 0);
}

// ---------------------------------------------------------------------------------------------------------------
// 4. In-memory checks (fake signer)

static int build_fake(const pb_x509_params *p, uint8_t *out, size_t cap, size_t *len, int mode)
{
	t_fake f;
	f.n = 256;
	f.mode = mode;
	f.calls = 0;
	f.last_cap = 0;
	return pb_x509_make(p, sign_fake, &f, out, cap, len);
}

static void too_small(const pb_x509_params *p)
{
	uint8_t ref[PB_X509_BUF], *b;
	size_t len = 0, n, cap;
	T_CHECK(build_fake(p, ref, sizeof ref, &len, F_OK) == 0);
	for (cap = 0; cap <= len; cap++) {   // exact-size heap buffers: ASan reports any write past cap
		int rc;
		b = (uint8_t *)malloc(cap ? cap : 1);
		if (!b) {
			failures++;
			return;
		}
		n = 12345;
		rc = build_fake(p, b, cap, &n, F_OK);
		if (cap < len) {
			T_CHECK(rc == -1 && n == 12345);
		} else {
			T_CHECK(rc == 0 && n == len && memcmp(b, ref, len) == 0);
		}
		free(b);
	}
}

static void memory_checks(void)
{
	pb_x509_params p;
	static const uint32_t ip_main[] = {IP4(192, 168, 1, 20)};
	static const char *const dns_main[] = {"Taylors-iPhone.local"};
	uint8_t out[PB_X509_BUF];
	size_t len = 0, i;
	t_parsed ps;
	unsigned bad = 0;

	// shape of the CA and the leaf
	ca_params(&p, &k_ca);
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0 && parse_cert(out, len, &ps) == 0);
	T_CHECK(ps.serial.len == 17 && ps.serial.c[0] == 0 && memcmp(ps.serial.c + 1, serial16, 16) == 0);
	too_small(&p);
	leaf_params(&p, ip_main, 1, dns_main, 1);
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0 && parse_cert(out, len, &ps) == 0);
	too_small(&p);
	{   // many SANs: several KB, still within PB_X509_BUF, and every too-small size fails cleanly
		static uint32_t ips[150];
		static char names[150][40];
		static const char *dns[150];
		for (i = 0; i < 150; i++) {
			ips[i] = IP4(10, i, i, i);
			snprintf(names[i], sizeof names[i], "very-long-host-name-%03u.local", (unsigned)i);
			dns[i] = names[i];
		}
		leaf_params(&p, ips, 150, dns, 150);
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0 && parse_cert(out, len, &ps) == 0 && len > 4096);
		too_small(&p);
	}

	// serials: leading zeros dropped, 20 bytes with the high bit set (21 encoded) refused
	{
		static const uint8_t z[3] = {0, 0, 0x7F}, zero[4] = {0, 0, 0, 0}, s21[21] = {1};
		static const uint8_t s20hi[20] = {0x80};
		static const uint8_t s19hi[20] = {0, 0x80};
		leaf_params(&p, ip_main, 1, dns_main, 1);
		p.serial = z;
		p.serial_len = 3;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0 && parse_cert(out, len, &ps) == 0 &&
		        ps.serial.len == 1 && ps.serial.c[0] == 0x7F);
		p.serial = s19hi;   // 20 bytes given, a leading zero, 19 significant with the high bit: 20 encoded, OK
		p.serial_len = 20;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0 && parse_cert(out, len, &ps) == 0 &&
		        ps.serial.len == 20 && ps.serial.c[0] == 0 && ps.serial.c[1] == 0x80);
		p.serial = s20hi;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		p.serial = zero;
		p.serial_len = 4;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		p.serial = s21;
		p.serial_len = 21;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		p.serial_len = 0;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		p.serial = NULL;
		p.serial_len = 1;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
	}

	// validity encodings over random times (CA profile: no length limit), against gmtime_r
	for (i = 0; i < 20000; i++) {
		int64_t lo = -631152000LL, hi = 253402300799LL, a, b;
		a = lo + (int64_t)(rnd() % (uint64_t)(hi - lo));
		b = lo + (int64_t)(rnd() % (uint64_t)(hi - lo));
		if (i % 4 == 0) b = a + 1 + (int64_t)(rnd() % (3ULL * 366 * 86400));   // near each other, incl. 2049/2050
		if (i % 8 == 1) a = 2524608000LL - 1 - (int64_t)(rnd() % 3), b = 2524608000LL + (int64_t)(rnd() % 3);
		if (b > hi) b = hi;
		if (a > b) {
			int64_t t = a;
			a = b;
			b = t;
		}
		if (a == b) continue;
		ca_params(&p, &k_ca);
		p.not_before = a;
		p.not_after = b;
		if (build_fake(&p, out, sizeof out, &len, F_OK) != 0 || parse_cert(out, len, &ps) != 0 ||
		    !time_is(&ps.nb, a) || !time_is(&ps.na, b)) {
			if (bad++ < 5) printf("test_x509: time mismatch %lld %lld\n", (long long)a, (long long)b);
		}
	}
	T_CHECK(bad == 0);
	ca_params(&p, &k_ca);   // the exact limits
	p.not_before = -631152000LL;
	p.not_after = 253402300799LL;
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0 && parse_cert(out, len, &ps) == 0 &&
	        ps.nb.len == 13 && memcmp(ps.nb.c, "500101000000Z", 13) == 0 && ps.na.len == 15 &&
	        memcmp(ps.na.c, "99991231235959Z", 15) == 0);
	p.not_before = -631152001LL;
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
	p.not_before = 0;
	p.not_after = 253402300800LL;
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
	p.not_after = 0;
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);   // not_before == not_after

	// server validity limit: 397 days exactly is fine, one second more is not
	leaf_params(&p, ip_main, 1, dns_main, 1);
	p.not_after = p.not_before + 397 * DAY;
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0);
	p.not_after++;
	T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);

	// names: 64 characters (128 bytes of UTF-8) OK, 65 not; bad UTF-8 and controls refused
	{
		char name[300];
		for (i = 0; i < 64; i++) memcpy(name + 2 * i, "\xC3\xA9", 2);
		name[128] = '\0';
		ca_params(&p, &k_ca);
		p.subject_cn = p.issuer_cn = name;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0 && parse_cert(out, len, &ps) == 0);
		strcpy(name + 128, "x");
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		strcpy(name, "bad \xC0\xAF");
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		strcpy(name, "bad \xED\xA0\x80");   // surrogate
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		strcpy(name, "cut \xE2\x80");
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		strcpy(name, "tab\there");
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		strcpy(name, "");
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		ca_params(&p, &k_ca);   // CA must be self-signed
		p.issuer_cn = "Someone else";
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		ca_params(&p, &k_ca);
		p.issuer_o = NULL;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		ca_params(&p, &k_ca);
		p.issuer_rsa_pub = k_leaf.pub;
		p.issuer_rsa_pub_len = k_leaf.len;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		ca_params(&p, &k_ca);   // CA with a SAN
		p.san_ipv4 = ip_main;
		p.san_ipv4_count = 1;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
	}

	// DNS names
	{
		static const char *const good[] = {"a", "a-b.local", "x1.y2.local",
		                                   "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabc.local"};
		static const char *const badn[] = {"", "-a.local", "a-.local", "a..local", "a.local.", ".local", "a_b.local",
		                                   "a b.local", "\xC3\xA9.local", "*.local",
		                                   "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcd.local"};
		char longname[300];
		const char *one[1];
		for (i = 0; i < sizeof good / sizeof good[0]; i++) {
			one[0] = good[i];
			leaf_params(&p, NULL, 0, one, 1);
			T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0);
		}
		for (i = 0; i < sizeof badn / sizeof badn[0]; i++) {
			one[0] = badn[i];
			leaf_params(&p, NULL, 0, one, 1);
			T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		}
		for (i = 0; i < 253; i++) longname[i] = (i % 50 == 49) ? '.' : 'a';   // 253: OK, 254: too long
		longname[253] = '\0';
		one[0] = longname;
		leaf_params(&p, NULL, 0, one, 1);
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == 0);
		longname[253] = 'a';
		longname[254] = '\0';
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		one[0] = NULL;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		leaf_params(&p, NULL, 0, NULL, 0);   // no SAN at all
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		leaf_params(&p, NULL, 1, dns_main, 1);   // count without array
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
	}

	// keys: too small, malformed, truncated
	{
		uint8_t k[600];
		leaf_params(&p, ip_main, 1, dns_main, 1);
		p.rsa_pub = k_weak.pub;
		p.rsa_pub_len = k_weak.len;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		leaf_params(&p, ip_main, 1, dns_main, 1);
		p.issuer_rsa_pub = k_weak.pub;
		p.issuer_rsa_pub_len = k_weak.len;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		leaf_params(&p, ip_main, 1, dns_main, 1);
		p.rsa_pub_len--;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		leaf_params(&p, ip_main, 1, dns_main, 1);
		if (k_leaf.len < sizeof k) {
			memcpy(k, k_leaf.pub, k_leaf.len);
			k[k_leaf.len] = 0;   // trailing garbage
			p.rsa_pub = k;
			p.rsa_pub_len = k_leaf.len + 1;
			T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
		}
		leaf_params(&p, ip_main, 1, dns_main, 1);
		p.rsa_pub = NULL;
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_OK) == -1);
	}

	// signer results
	{
		t_fake f;
		leaf_params(&p, ip_main, 1, dns_main, 1);
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_FAIL) == -1);
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_LONG) == -1);
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_ZERO) == -1);
		T_CHECK(build_fake(&p, out, sizeof out, &len, F_SHORT) == 0 && parse_cert(out, len, &ps) == 0);
		T_CHECK(out[len - 256] == 0 && out[len - 255] == 0 && out[len - 254] == 0 && out[len - 253] != 0);
		T_CHECK(pb_x509_make(&p, NULL, NULL, out, sizeof out, &len) == -1);
		T_CHECK(pb_x509_make(NULL, sign_fake, &f, out, sizeof out, &len) == -1);
		f.n = 256;
		f.mode = F_OK;
		f.calls = 0;
		T_CHECK(pb_x509_make(&p, sign_fake, &f, out, sizeof out, &len) == 0 && f.calls == 1 && f.last_cap >= 256);
	}
}

// ---------------------------------------------------------------------------------------------------------------
// 5. PKCS#10 requests (pb_x509_csr): real ones for x509check.sh, and in-memory checks

static const char csr_cn[] = "a1b2.pb.example.org";

// Structure: SEQUENCE { info { INTEGER 0, Name { SET { SEQ { CN oid, UTF8String cn } } }, SPKI, [0] { Attribute {
// extensionRequest, SET { Extensions { Extension { SAN, OCTET STRING { GeneralNames } } } } } } }, alg, BIT STRING }
// Checks every field and that the SAN holds exactly dns[0..n) in order.
static int parse_csr(const uint8_t *der, size_t len, const char *cn, const char *const *dns, size_t n, size_t mod)
{
	static const uint8_t oid_cn[] = {0x55, 0x04, 0x03}, oid_er[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09,
	                                                                 0x0E};
	static const uint8_t oid_san[] = {0x55, 0x1D, 0x11};
	static const uint8_t alg[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
	                              0x05, 0x00};
	t_tlv csr, info, a, b, c, d, e, sigv;
	size_t i;
	if (tlv(der, len, &csr) != 0 || csr.total != len || csr.tag != 0x30 || der_walk(der, len, 0) != 0) return -1;
	if (child(&csr, 0, &info) || child(&csr, 1, &a) || child(&csr, 2, &sigv)) return -1;
	if (info.total + a.total + sigv.total != csr.len || a.total != sizeof alg ||
	    memcmp(csr.c + info.total, alg, sizeof alg) != 0)
		return -1;
	if (sigv.tag != 0x03 || sigv.len != mod + 1 || sigv.c[0] != 0) return -1;
	if (info.tag != 0x30 || child(&info, 0, &a) || a.tag != 0x02 || a.len != 1 || a.c[0] != 0) return -1;
	if (child(&info, 1, &a) || a.tag != 0x30 || a.total == 0) return -1;                       // Name
	if (child(&a, 0, &b) || b.tag != 0x31 || b.total != a.len) return -1;                     // one RDN
	if (child(&b, 0, &c) || c.tag != 0x30 || c.total != b.len) return -1;                     // one AVA
	if (child(&c, 0, &d) || d.tag != 0x06 || d.len != 3 || memcmp(d.c, oid_cn, 3) != 0) return -1;
	if (child(&c, 1, &d) || d.tag != 0x0C || d.len != strlen(cn) || memcmp(d.c, cn, d.len) != 0) return -1;
	if (child(&info, 2, &a) || a.tag != 0x30) return -1;                                      // SPKI
	if (child(&info, 3, &a) || a.tag != 0xA0) return -1;                                      // attributes
	if (child(&info, 4, &b) == 0) return -1;                                                  // nothing after
	if (child(&a, 0, &b) || b.tag != 0x30 || b.total != a.len) return -1;                     // one Attribute
	if (child(&b, 0, &c) || c.tag != 0x06 || c.len != sizeof oid_er || memcmp(c.c, oid_er, c.len) != 0) return -1;
	if (child(&b, 1, &c) || c.tag != 0x31 || child(&c, 0, &d) || d.total != c.len) return -1;   // SET { Extensions }
	if (d.tag != 0x30 || child(&d, 0, &e) || e.total != d.len) return -1;                     // one Extension
	if (child(&e, 0, &a) || a.tag != 0x06 || a.len != 3 || memcmp(a.c, oid_san, 3) != 0) return -1;
	if (child(&e, 1, &a) || a.tag != 0x04 || child(&e, 2, &b) == 0) return -1;               // not critical
	if (tlv(a.c, a.len, &b) != 0 || b.total != a.len || b.tag != 0x30) return -1;             // GeneralNames
	for (i = 0; i < n; i++)
		if (child(&b, (unsigned)i, &c) || c.tag != 0x82 || c.len != strlen(dns[i]) || memcmp(c.c, dns[i], c.len))
			return -1;
	if (child(&b, (unsigned)n, &c) == 0) return -1;
	return 0;
}

static int csr_fake(const char *cn, const char *const *dns, size_t n, const t_key *k, uint8_t *out, size_t cap,
                    size_t *len, int mode)
{
	t_fake f;
	f.n = 256;
	f.mode = mode;
	f.calls = 0;
	f.last_cap = 0;
	return pb_x509_csr(cn, dns, n, k ? k->pub : NULL, k ? k->len : 0, sign_fake, &f, out, cap, len);
}

static void csr_emit(const char *name, const char *cn, const char *const *dns, size_t n, int phone_style)
{
	uint8_t der[PB_X509_BUF];
	char pem[PB_X509_BUF * 2], fn[96];
	size_t len = 0, plen = 0;
	t_signer s;
	s.key = &k_leaf;
	s.phone_style = phone_style;
	s.calls = 0;
	if (pb_x509_csr(cn, dns, n, k_leaf.pub, k_leaf.len, sign_openssl, &s, der, sizeof der, &len) != 0) {
		printf("test_x509: FAIL building %s\n", name);
		failures++;
		return;
	}
	T_CHECK(s.calls == 1);
	T_CHECK(parse_csr(der, len, cn, dns, n, 256) == 0);
	T_CHECK(pb_x509_pem("CERTIFICATE REQUEST", der, len, pem, sizeof pem, &plen) == 0);
	snprintf(fn, sizeof fn, "%s.der", name);
	T_CHECK(write_file(fn, der, len) == 0);
	snprintf(fn, sizeof fn, "%s.pem", name);
	T_CHECK(write_file(fn, pem, plen) == 0);
}

static void csr_tests(void)
{
	static const char *const one[] = {"a1b2.pb.example.org"};
	static const char *const multi[] = {"x.pb.example.org", "a1b2.pb.example.org", "c3d4.pb.example.org"};
	uint8_t out[PB_X509_BUF], ref[PB_X509_BUF], *b;
	size_t len = 0, rlen = 0, cap, i;

	// for x509check.sh: the phone's form (one name, phone-style signature) and a CN that is not the first SAN
	csr_emit("csr", csr_cn, one, 1, 1);
	csr_emit("csr_multi", csr_cn, multi, 3, 0);

	// shape, size and every too-small buffer (exact-size heap buffers)
	T_CHECK(csr_fake(csr_cn, one, 1, &k_leaf, ref, sizeof ref, &rlen, F_OK) == 0);
	T_CHECK(parse_csr(ref, rlen, csr_cn, one, 1, 256) == 0 && rlen < 700);
	for (cap = 0; cap <= rlen; cap++) {
		int rc;
		size_t n = 12345;
		b = (uint8_t *)malloc(cap ? cap : 1);
		if (!b) {
			failures++;
			return;
		}
		rc = csr_fake(csr_cn, one, 1, &k_leaf, b, cap, &n, F_OK);
		if (cap < rlen) {
			T_CHECK(rc == -1 && n == 12345);
		} else {
			T_CHECK(rc == 0 && n == rlen && memcmp(b, ref, rlen) == 0);
		}
		free(b);
	}

	// 100 names (the limit), each 63+ bytes: several KB, still every too-small size fails
	{
		static char names[101][80];
		static const char *dns[101];
		for (i = 0; i < 101; i++) {
			snprintf(names[i], sizeof names[i], "host-%03u-abcdefghijabcdefghijabcdefghijabcdefghij.pb.example.org",
			         (unsigned)i);
			dns[i] = names[i];
		}
		T_CHECK(csr_fake(names[0], dns, 100, &k_leaf, ref, sizeof ref, &rlen, F_OK) == 0 &&
		        parse_csr(ref, rlen, names[0], dns, 100, 256) == 0 && rlen > 6000);
		for (cap = 0; cap < rlen; cap += (cap < 300 || cap > rlen - 300) ? 1 : 7) {
			size_t n = 12345;
			b = (uint8_t *)malloc(cap ? cap : 1);
			if (!b) {
				failures++;
				return;
			}
			T_CHECK(csr_fake(names[0], dns, 100, &k_leaf, b, cap, &n, F_OK) == -1 && n == 12345);
			free(b);
		}
		T_CHECK(csr_fake(names[0], dns, 101, &k_leaf, out, sizeof out, &len, F_OK) == -1);   // over 100
	}

	// names: CN must be one of the SANs, lowercase host names only, CN <= 64 bytes
	{
		static const char *const upper[] = {"A1B2.pb.example.org"};
		static const char *const badn[] = {"a1b2.pb.example.org."};
		static const char *const star[] = {"*.pb.example.org"};
		static const char *const other[] = {"other.pb.example.org"};
		static const char *const with_null[] = {"a1b2.pb.example.org", NULL};
		char c65[80];
		const char *long_dns[2];
		T_CHECK(csr_fake(csr_cn, other, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);   // CN not in SAN
		T_CHECK(csr_fake("A1B2.pb.example.org", upper, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake("A1B2.pb.example.org", one, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(badn[0], badn, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(star[0], star, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(csr_cn, with_null, 2, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(csr_cn, NULL, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(csr_cn, one, 0, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(NULL, one, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake("", one, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		memset(c65, 'a', 65);   // 64-byte CN OK, 65 not (a 65-byte name is still fine as a SAN)
		memcpy(c65 + 60, ".org", 5);
		long_dns[0] = c65;
		long_dns[1] = csr_cn;
		T_CHECK(csr_fake(c65, long_dns, 1, &k_leaf, out, sizeof out, &len, F_OK) == 0 &&
		        parse_csr(out, len, c65, long_dns, 1, 256) == 0);
		memset(c65, 'a', 65);
		memcpy(c65 + 61, ".org", 5);
		T_CHECK(csr_fake(c65, long_dns, 1, &k_leaf, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(csr_cn, long_dns, 2, &k_leaf, out, sizeof out, &len, F_OK) == 0 &&
		        parse_csr(out, len, csr_cn, long_dns, 2, 256) == 0);   // long SAN, short CN
	}

	// keys and signer results
	{
		t_fake f;
		memset(&f, 0, sizeof f);
		f.n = 256;
		T_CHECK(csr_fake(csr_cn, one, 1, &k_weak, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(csr_fake(csr_cn, one, 1, NULL, out, sizeof out, &len, F_OK) == -1);
		T_CHECK(pb_x509_csr(csr_cn, one, 1, k_leaf.pub, k_leaf.len - 1, sign_fake, &f, out, sizeof out, &len) == -1);
		T_CHECK(csr_fake(csr_cn, one, 1, &k_leaf, out, sizeof out, &len, F_FAIL) == -1);
		T_CHECK(csr_fake(csr_cn, one, 1, &k_leaf, out, sizeof out, &len, F_LONG) == -1);
		T_CHECK(csr_fake(csr_cn, one, 1, &k_leaf, out, sizeof out, &len, F_ZERO) == -1);
		T_CHECK(csr_fake(csr_cn, one, 1, &k_leaf, out, sizeof out, &len, F_SHORT) == 0 &&
		        parse_csr(out, len, csr_cn, one, 1, 256) == 0);
		T_CHECK(out[len - 256] == 0 && out[len - 255] == 0 && out[len - 254] == 0 && out[len - 253] != 0);
		T_CHECK(pb_x509_csr(csr_cn, one, 1, k_leaf.pub, k_leaf.len, NULL, NULL, out, sizeof out, &len) == -1);
		T_CHECK(pb_x509_csr(csr_cn, one, 1, k_leaf.pub, k_leaf.len, sign_fake, &f, NULL, sizeof out, &len) == -1);
		T_CHECK(pb_x509_csr(csr_cn, one, 1, k_leaf.pub, k_leaf.len, sign_fake, &f, out, sizeof out, NULL) == -1);
	}
}

// ---------------------------------------------------------------------------------------------------------------

int main(int argc, char **argv)
{
	time_t t0 = time(NULL);
	if (argc < 2) {
		fprintf(stderr, "usage: %s OUTDIR\n", argv[0]);
		return 2;
	}
	outdir = argv[1];
	now_s = (int64_t)t0;

	test_sha1();
	test_base64_pem();
	test_digestinfo();
	if (make_key(&k_ca, "ca", 2048) || make_key(&k_leaf, "leaf", 2048) || make_key(&k_weak, "weak", 1024) ||
	    make_key(&k_ca2060, "ca2060", 2048)) {
		printf("test_x509: FAIL: openssl key generation\n");
		return 1;
	}
	test_key_ids();
	memory_checks();
	real_certs();
	csr_tests();

	free(k_ca.pub);
	free(k_leaf.pub);
	free(k_weak.pub);
	free(k_ca2060.pub);
	printf("test_x509: %s (%ld s)\n", failures ? "FAILED" : "all passed", (long)(time(NULL) - t0));
	return failures ? 1 : 0;
}
