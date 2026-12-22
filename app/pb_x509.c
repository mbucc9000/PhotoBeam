// pb_x509.c: minimal X.509 v3 certificate builder (see pb_x509.h). Portable C99.
//
// The TBSCertificate is written backwards (from the end of `out` toward the start), so every length is known when
// its header is written and nothing is measured twice. The signature is as long as the issuer's modulus, so the
// final layout is known before signing: the TBS is moved to its final place, the callback signs it straight into
// the signature's final place, and the headers are filled in around them. A buffer of exactly the certificate's
// size is enough.
// Every write is bounds checked against cap.
#include "pb_x509.h"

#include <string.h>

#define PBX_HDR_MAX (2u + sizeof(size_t))         // tag + 0x80|n + n length bytes
#define PBX_MIN_RSA_BITS 2048u
#define PBX_MAX_RSA_BYTES 2048u                   // 16384-bit modulus, a sanity cap
#define PBX_MAX_SERIAL 20u
#define PBX_MAX_NAME_CHARS 64u                    // ub-common-name, ub-organization-name (X.520)
#define PBX_MAX_SERVER_DAYS 397
#define PBX_T_MIN (-631152000LL)                  // 1950-01-01T00:00:00Z
#define PBX_T_MAX 253402300799LL                  // 9999-12-31T23:59:59Z
#define PBX_T_GEN (2524608000LL)                  // 2050-01-01T00:00:00Z: GeneralizedTime from here on
#define PBX_CSR_MAX_NAMES 100u                    // Let's Encrypt's limit of names per certificate

// DER pieces (tag and length included)
static const uint8_t pbx_alg_sha256rsa[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                                            0x01, 0x01, 0x0B, 0x05, 0x00};
static const uint8_t pbx_alg_rsa[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                                      0x01, 0x01, 0x01, 0x05, 0x00};
static const uint8_t pbx_version3[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
static const uint8_t pbx_csr_version[] = {0x02, 0x01, 0x00};   // CertificationRequestInfo version 0 (v1)
// PKCS#9 extensionRequest 1.2.840.113549.1.9.14
static const uint8_t pbx_oid_ext_req[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E};
static const uint8_t pbx_true[] = {0x01, 0x01, 0xFF};
static const uint8_t pbx_oid_cn[] = {0x06, 0x03, 0x55, 0x04, 0x03};
static const uint8_t pbx_oid_o[] = {0x06, 0x03, 0x55, 0x04, 0x0A};
static const uint8_t pbx_oid_ski[] = {0x06, 0x03, 0x55, 0x1D, 0x0E};
static const uint8_t pbx_oid_ku[] = {0x06, 0x03, 0x55, 0x1D, 0x0F};
static const uint8_t pbx_oid_san[] = {0x06, 0x03, 0x55, 0x1D, 0x11};
static const uint8_t pbx_oid_bc[] = {0x06, 0x03, 0x55, 0x1D, 0x13};
static const uint8_t pbx_oid_nc[] = {0x06, 0x03, 0x55, 0x1D, 0x1E};
static const uint8_t pbx_oid_aki[] = {0x06, 0x03, 0x55, 0x1D, 0x23};
static const uint8_t pbx_oid_eku[] = {0x06, 0x03, 0x55, 0x1D, 0x25};
// basicConstraints values: CA:TRUE pathlen 0, and CA:FALSE (cA DEFAULT FALSE is omitted in DER: an empty SEQUENCE)
static const uint8_t pbx_bc_ca[] = {0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00};
static const uint8_t pbx_bc_leaf[] = {0x30, 0x00};
// keyUsage named bit lists (trailing zero bits dropped): keyCertSign(5) + cRLSign(6) -> 1 unused bit;
// digitalSignature(0) + keyEncipherment(2) -> 5 unused bits
static const uint8_t pbx_ku_ca[] = {0x03, 0x02, 0x01, 0x06};
static const uint8_t pbx_ku_leaf[] = {0x03, 0x02, 0x05, 0xA0};
// extKeyUsage: SEQUENCE { id-kp-serverAuth }
static const uint8_t pbx_eku_server[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
// DigestInfo prefix for SHA-256 (RFC 8017 9.2 note 1)
static const uint8_t pbx_di_sha256[19] = {0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                          0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};

// Name constraints of the CA profile: the private IPv4 ranges (address, mask) and the "local" DNS suffix.
static const uint8_t pbx_nc_ipv4[4][8] = {
	{10, 0, 0, 0, 255, 0, 0, 0},          // 10.0.0.0/8
	{172, 16, 0, 0, 255, 240, 0, 0},      // 172.16.0.0/12
	{192, 168, 0, 0, 255, 255, 0, 0},     // 192.168.0.0/16
	{169, 254, 0, 0, 255, 255, 0, 0},     // 169.254.0.0/16 (link-local)
};
// RFC 5280 form without a leading dot: "local" permits "local" and any name ending in ".local" (OpenSSL nc_dns and
// Apple's SecNameConstraints both treat it that way; ".local" would also work in both but isn't the RFC form).
static const char pbx_nc_dns[] = "local";

// ---------------------------------------------------------------------------------------------------------------
// SHA-1 (FIPS 180-4), only for key identifiers

typedef struct {
	uint32_t h[5];
	uint64_t total;
	uint8_t block[64];
	size_t used;
} pbx_sha1;

static uint32_t pbx_rol(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32u - n));
}

static void pbx_sha1_block(pbx_sha1 *s, const uint8_t *b)
{
	uint32_t w[80], a, bb, c, d, e, f, k, t;
	unsigned i;
	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)b[4 * i] << 24) | ((uint32_t)b[4 * i + 1] << 16) | ((uint32_t)b[4 * i + 2] << 8) |
		       (uint32_t)b[4 * i + 3];
	for (i = 16; i < 80; i++) w[i] = pbx_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	a = s->h[0];
	bb = s->h[1];
	c = s->h[2];
	d = s->h[3];
	e = s->h[4];
	for (i = 0; i < 80; i++) {
		if (i < 20) {
			f = (bb & c) | (~bb & d);
			k = 0x5A827999u;
		} else if (i < 40) {
			f = bb ^ c ^ d;
			k = 0x6ED9EBA1u;
		} else if (i < 60) {
			f = (bb & c) | (bb & d) | (c & d);
			k = 0x8F1BBCDCu;
		} else {
			f = bb ^ c ^ d;
			k = 0xCA62C1D6u;
		}
		t = pbx_rol(a, 5) + f + e + k + w[i];
		e = d;
		d = c;
		c = pbx_rol(bb, 30);
		bb = a;
		a = t;
	}
	s->h[0] += a;
	s->h[1] += bb;
	s->h[2] += c;
	s->h[3] += d;
	s->h[4] += e;
}

static void pbx_sha1_init(pbx_sha1 *s)
{
	s->h[0] = 0x67452301u;
	s->h[1] = 0xEFCDAB89u;
	s->h[2] = 0x98BADCFEu;
	s->h[3] = 0x10325476u;
	s->h[4] = 0xC3D2E1F0u;
	s->total = 0;
	s->used = 0;
}

static void pbx_sha1_update(pbx_sha1 *s, const uint8_t *p, size_t n)
{
	s->total += n;
	while (n > 0) {
		size_t take = 64u - s->used;
		if (take > n) take = n;
		memcpy(s->block + s->used, p, take);
		s->used += take;
		p += take;
		n -= take;
		if (s->used == 64u) {
			pbx_sha1_block(s, s->block);
			s->used = 0;
		}
	}
}

static void pbx_sha1_final(pbx_sha1 *s, uint8_t out[20])
{
	uint64_t bits = s->total * 8u;
	unsigned i;
	s->block[s->used++] = 0x80;
	if (s->used > 56u) {
		memset(s->block + s->used, 0, 64u - s->used);
		pbx_sha1_block(s, s->block);
		s->used = 0;
	}
	memset(s->block + s->used, 0, 56u - s->used);
	for (i = 0; i < 8; i++) s->block[56 + i] = (uint8_t)(bits >> (56u - 8u * i));
	pbx_sha1_block(s, s->block);
	for (i = 0; i < 20; i++) out[i] = (uint8_t)(s->h[i / 4] >> (24u - 8u * (i % 4)));
}

void pb_x509_sha1(const void *data, size_t len, uint8_t out[20])
{
	pbx_sha1 s;
	pbx_sha1_init(&s);
	pbx_sha1_update(&s, (const uint8_t *)data, len);
	pbx_sha1_final(&s, out);
}

void pb_x509_key_id(const uint8_t *rsa_pub, size_t len, uint8_t out[20])
{
	pb_x509_sha1(rsa_pub, len, out);
}

void pb_x509_digestinfo_sha256(const uint8_t hash[32], uint8_t out[51])
{
	memcpy(out, pbx_di_sha256, sizeof pbx_di_sha256);
	memcpy(out + sizeof pbx_di_sha256, hash, 32);
}

// ---------------------------------------------------------------------------------------------------------------
// Input checks

// Strict DER TLV at p[0..n): returns 0 and sets *content/*clen/*total (header + content), or -1
static int pbx_tlv(const uint8_t *p, size_t n, uint8_t tag, const uint8_t **content, size_t *clen, size_t *total)
{
	size_t len, hl, i;
	if (n < 2 || p[0] != tag) return -1;
	if (p[1] < 0x80) {
		len = p[1];
		hl = 2;
	} else {
		size_t nb = p[1] & 0x7Fu;
		if (nb == 0 || nb > sizeof(size_t) || n < 2 + nb || p[2] == 0) return -1;   // indefinite, huge, leading 0
		len = 0;
		for (i = 0; i < nb; i++) len = (len << 8) | p[2 + i];
		if (len < 0x80) return -1;                                                   // not minimal
		hl = 2 + nb;
	}
	if (len > n - hl) return -1;
	*content = p + hl;
	*clen = len;
	*total = hl + len;
	return 0;
}

// A positive, minimally encoded INTEGER's magnitude length (without the 0x00 sign byte), 0 if not
static size_t pbx_uint_len(const uint8_t *c, size_t n, const uint8_t **mag)
{
	if (n == 0 || (c[0] & 0x80u)) return 0;
	if (c[0] == 0) {
		if (n == 1 || !(c[1] & 0x80u)) return 0;   // zero, or a redundant leading 0x00
		c++;
		n--;
	}
	*mag = c;
	return n;
}

// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } in strict DER, modulus 2048..16384 bits,
// exponent > 1 and odd. Returns the modulus size in bytes, 0 when the key is unusable.
static size_t pbx_rsa_modulus_bytes(const uint8_t *k, size_t n)
{
	const uint8_t *seq, *c, *mag;
	size_t slen, tot, clen, mlen, elen, bits;
	uint8_t top;
	if (!k || pbx_tlv(k, n, 0x30, &seq, &slen, &tot) != 0 || tot != n) return 0;
	if (pbx_tlv(seq, slen, 0x02, &c, &clen, &tot) != 0) return 0;
	mlen = pbx_uint_len(c, clen, &mag);
	if (mlen == 0 || mlen > PBX_MAX_RSA_BYTES) return 0;
	for (top = mag[0], bits = (mlen - 1) * 8u; top; top >>= 1) bits++;
	if (bits < PBX_MIN_RSA_BITS || !(mag[mlen - 1] & 1u)) return 0;
	seq += tot;
	slen -= tot;
	if (pbx_tlv(seq, slen, 0x02, &c, &clen, &tot) != 0 || tot != slen) return 0;
	elen = pbx_uint_len(c, clen, &mag);
	if (elen == 0 || elen > mlen || !(mag[elen - 1] & 1u) || (elen == 1 && mag[0] < 3)) return 0;
	return mlen;
}

// UTF-8 without overlongs, surrogates or controls, 1..64 characters
static int pbx_name_ok(const char *s)
{
	const uint8_t *p = (const uint8_t *)s;
	size_t chars = 0;
	if (!s || !*s) return 0;
	while (*p) {
		uint32_t cp;
		size_t len, i;
		if (p[0] < 0x80) {
			if (p[0] < 0x20 || p[0] == 0x7F) return 0;
			len = 1;
			cp = p[0];
		} else if (p[0] >= 0xC2 && p[0] <= 0xDF) {
			len = 2;
			cp = p[0] & 0x1Fu;
		} else if (p[0] >= 0xE0 && p[0] <= 0xEF) {
			len = 3;
			cp = p[0] & 0x0Fu;
		} else if (p[0] >= 0xF0 && p[0] <= 0xF4) {
			len = 4;
			cp = p[0] & 0x07u;
		} else {
			return 0;
		}
		for (i = 1; i < len; i++) {
			if ((p[i] & 0xC0u) != 0x80u) return 0;   // also stops at the NUL
			cp = (cp << 6) | (p[i] & 0x3Fu);
		}
		if ((len == 3 && cp < 0x800u) || (len == 4 && (cp < 0x10000u || cp > 0x10FFFFu)) ||
		    (cp >= 0xD800u && cp <= 0xDFFFu) || (cp >= 0x80u && cp < 0xA0u))
			return 0;
		p += len;
		if (++chars > PBX_MAX_NAME_CHARS) return 0;
	}
	return 1;
}

// Host name: LDH labels of 1..63 (no '-' at either end), 1..253 in all, no trailing dot
static int pbx_dns_ok(const char *s)
{
	size_t n, i, label = 0;
	if (!s) return 0;
	n = strlen(s);
	if (n == 0 || n > 253) return 0;
	for (i = 0; i <= n; i++) {
		char c = s[i];
		if (c == '.' || c == '\0') {
			if (label == 0 || label > 63 || s[i - 1] == '-') return 0;
			label = 0;
		} else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		           (c == '-' && label > 0)) {
			label++;
		} else {
			return 0;
		}
	}
	return 1;
}

// Days since 1970-01-01 to a civil date (proleptic Gregorian; H. Hinnant's algorithm)
static void pbx_civil(int64_t days, int64_t *y, unsigned *m, unsigned *d)
{
	int64_t z = days + 719468;
	int64_t era = (z >= 0 ? z : z - 146096) / 146097;
	unsigned doe = (unsigned)(z - era * 146097);
	unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
	unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
	unsigned mp = (5u * doy + 2u) / 153u;
	*d = doy - (153u * mp + 2u) / 5u + 1u;
	*m = mp < 10u ? mp + 3u : mp - 9u;
	*y = (int64_t)yoe + era * 400 + (*m <= 2u ? 1 : 0);
}

// ---------------------------------------------------------------------------------------------------------------
// Backwards DER writer: data lives in buf[pos..end); each write goes just before it

typedef struct {
	uint8_t *buf;
	size_t pos, end;
	int err;
} pbx_w;

static size_t pbx_hdr_len(size_t n)
{
	size_t k = 2;
	if (n >= 0x80u)
		for (; n; n >>= 8) k++;
	return k;
}

// Forward header into p (pbx_hdr_len(n) bytes)
static size_t pbx_put_hdr(uint8_t *p, uint8_t tag, size_t n)
{
	size_t hl = pbx_hdr_len(n), i;
	p[0] = tag;
	if (hl == 2) {
		p[1] = (uint8_t)n;
	} else {
		p[1] = (uint8_t)(0x80u | (hl - 2));
		for (i = hl; i > 2; i--, n >>= 8) p[i - 1] = (uint8_t)(n & 0xFFu);
	}
	return hl;
}

static size_t pbx_written(const pbx_w *w)
{
	return w->end - w->pos;
}

static void pbx_raw(pbx_w *w, const void *d, size_t n)
{
	if (w->err) return;
	if (n > w->pos) {
		w->err = 1;
		return;
	}
	w->pos -= n;
	if (n) memcpy(w->buf + w->pos, d, n);
}

static void pbx_hdr(pbx_w *w, uint8_t tag, size_t n)
{
	uint8_t h[PBX_HDR_MAX];
	pbx_raw(w, h, pbx_put_hdr(h, tag, n));
}

// Header for everything written since `mark` (a pbx_written value)
static void pbx_wrap(pbx_w *w, uint8_t tag, size_t mark)
{
	pbx_hdr(w, tag, pbx_written(w) - mark);
}

static void pbx_integer(pbx_w *w, const uint8_t *mag, size_t n)   // n >= 1, mag[0] != 0
{
	size_t mark = pbx_written(w);
	pbx_raw(w, mag, n);
	if (mag[0] & 0x80u) pbx_raw(w, "", 1);   // the 0x00 sign byte
	pbx_wrap(w, 0x02, mark);
}

static void pbx_rdn(pbx_w *w, const uint8_t *oid, size_t oid_len, const char *s)
{
	size_t mark = pbx_written(w), n = strlen(s);
	pbx_raw(w, s, n);
	pbx_hdr(w, 0x0C, n);   // UTF8String
	pbx_raw(w, oid, oid_len);
	pbx_wrap(w, 0x30, mark);
	pbx_wrap(w, 0x31, mark);
}

static void pbx_name(pbx_w *w, const char *cn, const char *o)   // O first, then CN
{
	size_t mark = pbx_written(w);
	pbx_rdn(w, pbx_oid_cn, sizeof pbx_oid_cn, cn);
	if (o) pbx_rdn(w, pbx_oid_o, sizeof pbx_oid_o, o);
	pbx_wrap(w, 0x30, mark);
}

static void pbx_digits(char *p, unsigned v, unsigned n)
{
	while (n--) {
		p[n] = (char)('0' + v % 10u);
		v /= 10u;
	}
}

static void pbx_time(pbx_w *w, int64_t t)   // t within PBX_T_MIN..PBX_T_MAX (checked by the caller)
{
	char s[15];
	int64_t days = (t >= 0 ? t : t - 86399) / 86400, y;
	unsigned sod = (unsigned)(t - days * 86400), m, d, n = 0;
	int gen = t >= PBX_T_GEN;   // 1950..2049 is UTCTime (RFC 5280 4.1.2.5); t >= PBX_T_MIN is checked earlier
	pbx_civil(days, &y, &m, &d);
	if (gen) {
		pbx_digits(s, (unsigned)y, 4);
		n = 4;
	} else {
		pbx_digits(s, (unsigned)(y % 100), 2);
		n = 2;
	}
	pbx_digits(s + n, m, 2);
	pbx_digits(s + n + 2, d, 2);
	pbx_digits(s + n + 4, sod / 3600u, 2);
	pbx_digits(s + n + 6, sod / 60u % 60u, 2);
	pbx_digits(s + n + 8, sod % 60u, 2);
	s[n + 10] = 'Z';
	pbx_raw(w, s, n + 11);
	pbx_hdr(w, gen ? 0x18 : 0x17, n + 11);
}

// SubjectPublicKeyInfo { rsaEncryption NULL, BIT STRING { 0x00, RSAPublicKey } }
static void pbx_spki(pbx_w *w, const uint8_t *rsa_pub, size_t len)
{
	size_t mark = pbx_written(w), val;
	val = pbx_written(w);
	pbx_raw(w, rsa_pub, len);
	pbx_raw(w, "", 1);        // no unused bits
	pbx_wrap(w, 0x03, val);
	pbx_raw(w, pbx_alg_rsa, sizeof pbx_alg_rsa);
	pbx_wrap(w, 0x30, mark);
}

// Extension wrapper: write the value after taking `mark`, then call this
static void pbx_ext(pbx_w *w, size_t mark, const uint8_t *oid, size_t oid_len, int critical)
{
	pbx_wrap(w, 0x04, mark);   // extnValue OCTET STRING
	if (critical) pbx_raw(w, pbx_true, sizeof pbx_true);
	pbx_raw(w, oid, oid_len);
	pbx_wrap(w, 0x30, mark);
}

static void pbx_ext_raw(pbx_w *w, const uint8_t *oid, size_t oid_len, int critical, const uint8_t *v, size_t n)
{
	size_t mark = pbx_written(w);
	pbx_raw(w, v, n);
	pbx_ext(w, mark, oid, oid_len, critical);
}

static void pbx_ext_keyid(pbx_w *w, const uint8_t *oid, size_t oid_len, const uint8_t *key, size_t key_len,
                          int aki)
{
	uint8_t id[20];
	size_t mark = pbx_written(w);
	pb_x509_key_id(key, key_len, id);
	pbx_raw(w, id, sizeof id);
	if (aki) {
		pbx_hdr(w, 0x80, sizeof id);   // [0] IMPLICIT KeyIdentifier
		pbx_wrap(w, 0x30, mark);       // AuthorityKeyIdentifier SEQUENCE
	} else {
		pbx_hdr(w, 0x04, sizeof id);   // KeyIdentifier OCTET STRING
	}
	pbx_ext(w, mark, oid, oid_len, 0);
}

static void pbx_ext_name_constraints(pbx_w *w)
{
	size_t mark = pbx_written(w), sub, i, n = sizeof pbx_nc_dns - 1;
	sub = pbx_written(w);   // GeneralSubtree { dNSName }
	pbx_raw(w, pbx_nc_dns, n);
	pbx_hdr(w, 0x82, n);
	pbx_wrap(w, 0x30, sub);
	for (i = sizeof pbx_nc_ipv4 / sizeof pbx_nc_ipv4[0]; i > 0; i--) {   // GeneralSubtree { iPAddress }
		sub = pbx_written(w);
		pbx_raw(w, pbx_nc_ipv4[i - 1], 8);
		pbx_hdr(w, 0x87, 8);
		pbx_wrap(w, 0x30, sub);
	}
	pbx_wrap(w, 0xA0, mark);   // permittedSubtrees [0]
	pbx_wrap(w, 0x30, mark);   // NameConstraints
	pbx_ext(w, mark, pbx_oid_nc, sizeof pbx_oid_nc, 1);
}

static void pbx_ext_san(pbx_w *w, const uint32_t *ipv4, size_t ipv4_count, const char *const *dns, size_t dns_count)
{
	size_t mark = pbx_written(w), i;
	for (i = dns_count; i > 0; i--) {
		size_t n = strlen(dns[i - 1]);
		pbx_raw(w, dns[i - 1], n);
		pbx_hdr(w, 0x82, n);   // dNSName [2] IA5String
	}
	for (i = ipv4_count; i > 0; i--) {
		uint32_t a = ipv4[i - 1];
		uint8_t b[6];
		b[0] = 0x87;           // iPAddress [7] OCTET STRING, network order
		b[1] = 4;
		b[2] = (uint8_t)(a >> 24);
		b[3] = (uint8_t)(a >> 16);
		b[4] = (uint8_t)(a >> 8);
		b[5] = (uint8_t)a;
		pbx_raw(w, b, sizeof b);
	}
	pbx_wrap(w, 0x30, mark);
	pbx_ext(w, mark, pbx_oid_san, sizeof pbx_oid_san, 0);
}

// ---------------------------------------------------------------------------------------------------------------

static int pbx_streq(const char *a, const char *b)
{
	if (!a || !b) return a == b;
	return strcmp(a, b) == 0;
}

static int pbx_params_ok(const pb_x509_params *p, const uint8_t **serial, size_t *serial_len, size_t *sig_bytes)
{
	size_t i, n;
	if (!p || !p->serial || p->serial_len < 1 || p->serial_len > PBX_MAX_SERIAL) return 0;
	*serial = p->serial;
	n = p->serial_len;
	while (n > 0 && (*serial)[0] == 0) {
		(*serial)++;
		n--;
	}
	if (n == 0 || n + (((*serial)[0] & 0x80u) ? 1u : 0u) > PBX_MAX_SERIAL) return 0;
	*serial_len = n;
	if (!pbx_name_ok(p->subject_cn) || (p->subject_o && !pbx_name_ok(p->subject_o))) return 0;
	if (!pbx_name_ok(p->issuer_cn) || (p->issuer_o && !pbx_name_ok(p->issuer_o))) return 0;
	if (p->not_before < PBX_T_MIN || p->not_after > PBX_T_MAX || p->not_before >= p->not_after) return 0;
	if (pbx_rsa_modulus_bytes(p->rsa_pub, p->rsa_pub_len) == 0) return 0;
	*sig_bytes = pbx_rsa_modulus_bytes(p->issuer_rsa_pub, p->issuer_rsa_pub_len);
	if (*sig_bytes == 0) return 0;
	if (p->is_ca) {   // self-signed root only
		if (p->san_ipv4_count || p->san_dns_count) return 0;
		if (!pbx_streq(p->subject_cn, p->issuer_cn) || !pbx_streq(p->subject_o, p->issuer_o)) return 0;
		if (p->rsa_pub_len != p->issuer_rsa_pub_len || memcmp(p->rsa_pub, p->issuer_rsa_pub, p->rsa_pub_len) != 0)
			return 0;
	} else {
		if (p->not_after - p->not_before > (int64_t)PBX_MAX_SERVER_DAYS * 86400) return 0;
		if (p->san_ipv4_count + p->san_dns_count == 0 || p->san_ipv4_count > 1024 || p->san_dns_count > 1024)
			return 0;
		if (p->san_ipv4_count && !p->san_ipv4) return 0;
		if (p->san_dns_count && !p->san_dns) return 0;
		for (i = 0; i < p->san_dns_count; i++)
			if (!pbx_dns_ok(p->san_dns[i])) return 0;
	}
	return 1;
}

// Steps 2 and 3 of pb_x509_make and pb_x509_csr. The signed part (TBSCertificate or CertificationRequestInfo) is
// out[tbs_pos..tbs_pos + tbs_len) (written backwards to the end of out); this moves it to the front and builds
// SEQUENCE { tbs, sha256WithRSAEncryption, BIT STRING { 0x00, signature of sig_bytes } } around it.
static int pbx_sign_wrap(uint8_t *out, size_t cap, size_t tbs_pos, size_t tbs_len, size_t sig_bytes,
                         pb_x509_sign_fn sign, void *ctx, size_t *out_len)
{
	size_t sig_len = 0, oh, bh, body, at;

	// 2. final layout: SEQUENCE { tbs, algorithm, BIT STRING { 0x00, signature } }
	bh = pbx_hdr_len(sig_bytes + 1);
	body = tbs_len + sizeof pbx_alg_sha256rsa + bh + 1 + sig_bytes;
	oh = pbx_hdr_len(body);
	if (body > cap || oh > cap - body) return -1;   // also guarantees tbs_pos >= oh
	memmove(out + oh, out + tbs_pos, tbs_len);
	at = oh + tbs_len;
	memcpy(out + at, pbx_alg_sha256rsa, sizeof pbx_alg_sha256rsa);
	at += sizeof pbx_alg_sha256rsa;
	at += pbx_put_hdr(out + at, 0x03, sig_bytes + 1);
	out[at++] = 0;

	// 3. signature in place (cap - at >= sig_bytes, checked above)
	if (sign(ctx, out + oh, tbs_len, out + at, cap - at, &sig_len) != 0) return -1;
	if (sig_len == 0 || sig_len > sig_bytes) return -1;
	if (sig_len < sig_bytes) {   // restore leading zero bytes (the signature is always modulus-sized)
		memmove(out + at + (sig_bytes - sig_len), out + at, sig_len);
		memset(out + at, 0, sig_bytes - sig_len);
	}
	pbx_put_hdr(out, 0x30, body);
	*out_len = at + sig_bytes;
	return 0;
}

int pb_x509_make(const pb_x509_params *p, pb_x509_sign_fn sign, void *ctx, uint8_t *out, size_t cap,
                 size_t *out_len)
{
	const uint8_t *serial;
	size_t serial_len, sig_bytes, mark, ext, val;
	pbx_w w;
	if (!sign || !out || !out_len || !pbx_params_ok(p, &serial, &serial_len, &sig_bytes)) return -1;

	// 1. TBSCertificate, last field first
	w.buf = out;
	w.pos = w.end = cap;
	w.err = 0;
	mark = pbx_written(&w);
	ext = pbx_written(&w);
	if (p->is_ca) {
		pbx_ext_name_constraints(&w);
		pbx_ext_keyid(&w, pbx_oid_ski, sizeof pbx_oid_ski, p->rsa_pub, p->rsa_pub_len, 0);
		pbx_ext_raw(&w, pbx_oid_ku, sizeof pbx_oid_ku, 1, pbx_ku_ca, sizeof pbx_ku_ca);
		pbx_ext_raw(&w, pbx_oid_bc, sizeof pbx_oid_bc, 1, pbx_bc_ca, sizeof pbx_bc_ca);
	} else {
		pbx_ext_san(&w, p->san_ipv4, p->san_ipv4_count, p->san_dns, p->san_dns_count);
		pbx_ext_keyid(&w, pbx_oid_aki, sizeof pbx_oid_aki, p->issuer_rsa_pub, p->issuer_rsa_pub_len, 1);
		pbx_ext_keyid(&w, pbx_oid_ski, sizeof pbx_oid_ski, p->rsa_pub, p->rsa_pub_len, 0);
		pbx_ext_raw(&w, pbx_oid_eku, sizeof pbx_oid_eku, 0, pbx_eku_server, sizeof pbx_eku_server);
		pbx_ext_raw(&w, pbx_oid_ku, sizeof pbx_oid_ku, 1, pbx_ku_leaf, sizeof pbx_ku_leaf);
		pbx_ext_raw(&w, pbx_oid_bc, sizeof pbx_oid_bc, 1, pbx_bc_leaf, sizeof pbx_bc_leaf);
	}
	pbx_wrap(&w, 0x30, ext);   // Extensions
	pbx_wrap(&w, 0xA3, ext);   // [3] EXPLICIT
	pbx_spki(&w, p->rsa_pub, p->rsa_pub_len);
	pbx_name(&w, p->subject_cn, p->subject_o);
	val = pbx_written(&w);
	pbx_time(&w, p->not_after);
	pbx_time(&w, p->not_before);
	pbx_wrap(&w, 0x30, val);   // Validity
	pbx_name(&w, p->issuer_cn, p->issuer_o);
	pbx_raw(&w, pbx_alg_sha256rsa, sizeof pbx_alg_sha256rsa);
	pbx_integer(&w, serial, serial_len);
	pbx_raw(&w, pbx_version3, sizeof pbx_version3);
	pbx_wrap(&w, 0x30, mark);
	if (w.err) return -1;
	return pbx_sign_wrap(out, cap, w.pos, pbx_written(&w), sig_bytes, sign, ctx, out_len);
}

// ---------------------------------------------------------------------------------------------------------------
// PKCS#10 certificate request (RFC 2986)

static int pbx_has_upper(const char *s)
{
	for (; *s; s++)
		if (*s >= 'A' && *s <= 'Z') return 1;
	return 0;
}

int pb_x509_csr(const char *cn, const char *const *dns, size_t dns_count, const uint8_t *rsa_pub, size_t rsa_pub_len,
                pb_x509_sign_fn sign, void *ctx, uint8_t *out, size_t cap, size_t *out_len)
{
	size_t sig_bytes, mark, attr, i;
	int cn_in_san = 0;
	pbx_w w;
	if (!sign || !out || !out_len || !pbx_name_ok(cn) || !dns || dns_count < 1 || dns_count > PBX_CSR_MAX_NAMES)
		return -1;
	for (i = 0; i < dns_count; i++) {
		if (!pbx_dns_ok(dns[i]) || pbx_has_upper(dns[i])) return -1;
		if (strcmp(dns[i], cn) == 0) cn_in_san = 1;
	}
	if (!cn_in_san) return -1;   // the CN must also be a SAN dNSName (so it is a lowercase host name, <= 64 bytes)
	sig_bytes = pbx_rsa_modulus_bytes(rsa_pub, rsa_pub_len);   // self-signed: signature = the subject's modulus
	if (sig_bytes == 0) return -1;

	// 1. CertificationRequestInfo, last field first
	w.buf = out;
	w.pos = w.end = cap;
	w.err = 0;
	mark = pbx_written(&w);
	attr = pbx_written(&w);
	pbx_ext_san(&w, NULL, 0, dns, dns_count);
	pbx_wrap(&w, 0x30, attr);   // Extensions
	pbx_wrap(&w, 0x31, attr);   // values SET OF
	pbx_raw(&w, pbx_oid_ext_req, sizeof pbx_oid_ext_req);
	pbx_wrap(&w, 0x30, attr);   // Attribute
	pbx_wrap(&w, 0xA0, attr);   // attributes [0] IMPLICIT SET OF Attribute
	pbx_spki(&w, rsa_pub, rsa_pub_len);
	pbx_name(&w, cn, NULL);
	pbx_raw(&w, pbx_csr_version, sizeof pbx_csr_version);
	pbx_wrap(&w, 0x30, mark);
	if (w.err) return -1;
	return pbx_sign_wrap(out, cap, w.pos, pbx_written(&w), sig_bytes, sign, ctx, out_len);
}

// ---------------------------------------------------------------------------------------------------------------

static const char pbx_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t pbx_b64_len(size_t len)
{
	return (len + 2) / 3 * 4;
}

static void pbx_b64_encode(const uint8_t *in, size_t len, char *out)
{
	size_t i, o = 0;
	for (i = 0; i + 2 < len; i += 3) {
		uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
		out[o++] = pbx_b64[v >> 18];
		out[o++] = pbx_b64[(v >> 12) & 63u];
		out[o++] = pbx_b64[(v >> 6) & 63u];
		out[o++] = pbx_b64[v & 63u];
	}
	if (i < len) {
		uint32_t v = (uint32_t)in[i] << 16;
		if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
		out[o++] = pbx_b64[v >> 18];
		out[o++] = pbx_b64[(v >> 12) & 63u];
		out[o++] = i + 1 < len ? pbx_b64[(v >> 6) & 63u] : '=';
		out[o++] = '=';
	}
}

int pb_x509_base64(const uint8_t *in, size_t len, char *out, size_t cap, size_t *out_len)
{
	size_t n;
	if ((!in && len) || !out || !out_len || len > ((size_t)-1 - 3) / 4 * 3) return -1;
	n = pbx_b64_len(len);
	if (cap <= n) return -1;
	pbx_b64_encode(in, len, out);
	out[n] = '\0';
	*out_len = n;
	return 0;
}

int pb_x509_pem(const char *label, const uint8_t *der, size_t len, char *out, size_t cap, size_t *out_len)
{
	size_t ll, b, lines, need, o, i;
	if (!label || (!der && len) || !out || !out_len || len > ((size_t)-1 / 2) / 4 * 3) return -1;
	ll = strlen(label);
	if (ll > 64) return -1;
	b = pbx_b64_len(len);
	lines = (b + 63) / 64;
	need = (11 + ll + 6) + b + lines + (9 + ll + 6) + 1;
	if (cap < need) return -1;
	o = 0;
	memcpy(out + o, "-----BEGIN ", 11);
	o += 11;
	memcpy(out + o, label, ll);
	o += ll;
	memcpy(out + o, "-----\n", 6);
	o += 6;
	for (i = 0; i < len; i += 48) {   // 48 bytes are exactly one 64-character line
		size_t take = len - i < 48 ? len - i : 48;
		pbx_b64_encode(der + i, take, out + o);
		o += pbx_b64_len(take);
		out[o++] = '\n';
	}
	memcpy(out + o, "-----END ", 9);
	o += 9;
	memcpy(out + o, label, ll);
	o += ll;
	memcpy(out + o, "-----\n", 6);
	o += 6;
	out[o] = '\0';
	*out_len = o;
	return 0;
}

// ---------------------------------------------------------------------------------------------------------------
// TLS ClientHello server_name (RFC 8446 4.1.2, RFC 6066 3), from the first record only

#define PBX_TLS_REC_MAX 16384u   // TLSPlaintext.length limit (2^14)

size_t pb_tls_sni_need(const uint8_t *buf, size_t len)
{
	if (!buf || len < 5) return 5;
	return 5u + (((size_t)buf[3] << 8) | buf[4]);
}

typedef struct {   // unread bytes p[0..n)
	const uint8_t *p;
	size_t n;
} pbx_rd;

static int pbx_skip(pbx_rd *r, size_t k)
{
	if (k > r->n) return -1;
	r->p += k;
	r->n -= k;
	return 0;
}

static int pbx_uint(pbx_rd *r, unsigned bytes, size_t *v)   // big-endian, 1..3 bytes
{
	unsigned i;
	if (bytes > r->n) return -1;
	for (*v = 0, i = 0; i < bytes; i++) *v = (*v << 8) | r->p[i];
	r->p += bytes;
	r->n -= bytes;
	return 0;
}

// A vector with a `bytes`-byte length prefix: sub gets its contents, r moves past it
static int pbx_vec(pbx_rd *r, unsigned bytes, pbx_rd *sub)
{
	size_t n;
	pbx_rd t = *r;
	if (pbx_uint(&t, bytes, &n) != 0 || n > t.n) return -1;
	sub->p = t.p;
	sub->n = n;
	t.p += n;
	t.n -= n;
	*r = t;
	return 0;
}

// Host name: LDH labels of 1..63 (no '-' at either end), 1..253 in all, no trailing dot (RFC 6066)
static int pbx_host_ok(const uint8_t *s, size_t n)
{
	size_t i, label = 0;
	if (n == 0 || n > 253) return 0;
	for (i = 0; i <= n; i++) {
		uint8_t c = i < n ? s[i] : (uint8_t)'.';
		if (c == '.') {
			if (label == 0 || label > 63 || s[i - 1] == '-') return 0;
			label = 0;
		} else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		           (c == '-' && label > 0)) {
			label++;
		} else {
			return 0;
		}
	}
	return 1;
}

// server_name extension data (complete): 1 and the name in out, or -2
static int pbx_sni_ext(pbx_rd ext, char *out)
{
	pbx_rd list, name;
	size_t type, i;
	int found = 0;
	if (pbx_vec(&ext, 2, &list) != 0 || ext.n != 0 || list.n == 0) return -2;
	while (list.n > 0) {
		if (pbx_uint(&list, 1, &type) != 0 || pbx_vec(&list, 2, &name) != 0) return -2;
		if (type != 0) continue;    // other name types (none are defined) are skipped
		if (found) return -2;       // at most one host_name
		if (!pbx_host_ok(name.p, name.n)) return -2;
		for (i = 0; i < name.n; i++) {
			uint8_t c = name.p[i];
			out[i] = (char)((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
		}
		out[name.n] = '\0';
		found = 1;
	}
	return found ? 1 : -2;   // a list with no host_name is malformed for our purposes
}

// ClientHello body at r; `cut` when the message continues past the first record (then running out of bytes means
// "not found" instead of "malformed")
static int pbx_client_hello(pbx_rd r, int cut, char *out)
{
	pbx_rd v, exts;
	size_t x, len;
	int found = 0, oob = cut ? 0 : -2;
	if (pbx_uint(&r, 1, &x) != 0) return oob;   // legacy_version: 3.x
	if (x != 3) return -2;
	if (pbx_skip(&r, 1 + 32) != 0) return oob;  // minor version, random
	if (r.n < 1) return oob;
	if (r.p[0] > 32) return -2;                 // legacy_session_id <0..32>
	if (pbx_vec(&r, 1, &v) != 0) return oob;
	if (r.n >= 2 && ((((size_t)r.p[0] << 8) | r.p[1]) < 2 || (r.p[1] & 1u))) return -2;   // cipher_suites <2..>
	if (pbx_vec(&r, 2, &v) != 0) return oob;
	if (r.n >= 1 && r.p[0] < 1) return -2;      // legacy_compression_methods <1..>
	if (pbx_vec(&r, 1, &v) != 0) return oob;
	if (r.n == 0) return 0;                     // no extensions at all (or cut right here)
	if (pbx_uint(&r, 2, &len) != 0) return oob;
	if (len > r.n) {
		if (!cut) return -2;
		len = r.n;
	} else if (len < r.n && !cut) {
		return -2;                              // bytes after the extensions
	}
	exts.p = r.p;
	exts.n = len;
	while (exts.n > 0) {
		size_t type;
		pbx_rd data;
		if (pbx_uint(&exts, 2, &type) != 0 || pbx_vec(&exts, 2, &data) != 0) return cut ? found : -2;
		if (type == 0) {
			int rc;
			if (found) return -2;               // duplicate server_name
			rc = pbx_sni_ext(data, out);
			if (rc != 1) {
				out[0] = '\0';
				return rc;
			}
			found = 1;
		}
	}
	return found;
}

int pb_tls_sni(const uint8_t *buf, size_t len, char *out, size_t outcap)
{
	size_t rec, hs;
	pbx_rd body;
	int rc;
	if (!out || outcap < PB_TLS_SNI_CAP || (!buf && len)) return -2;
	out[0] = '\0';
	// record header: handshake(22), legacy_record_version 3.0..3.4, length 1..2^14; then handshake type 1
	if (len >= 1 && buf[0] != 0x16) return -2;
	if (len >= 2 && buf[1] != 3) return -2;
	if (len >= 3 && buf[2] > 4) return -2;
	if (len < 5) return -1;
	rec = ((size_t)buf[3] << 8) | buf[4];
	if (rec < 4 || rec > PBX_TLS_REC_MAX) return -2;
	if (len >= 6 && buf[5] != 1) return -2;   // client_hello
	if (len < 5 + rec) return -1;
	hs = ((size_t)buf[6] << 16) | ((size_t)buf[7] << 8) | buf[8];
	body.p = buf + 9;
	body.n = hs <= rec - 4 ? hs : rec - 4;   // bytes after the ClientHello in the record are ignored
	rc = pbx_client_hello(body, hs > rec - 4, out);
	if (rc != 1) out[0] = '\0';
	return rc;
}
