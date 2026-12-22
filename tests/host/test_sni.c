// test_sni.c: host tests for pb_tls_sni / pb_tls_sni_need (app/pb_x509.c), the SNI peek before the TLS library runs.
//   ./snitest OUTDIR
// 1. real ClientHellos: a tiny listener on 127.0.0.1 reads them from `openssl s_client` (with -servername, without,
//    TLS 1.2 and 1.3) the way the phone will: recv(MSG_PEEK) until pb_tls_sni stops saying -1, then saves the first
//    record to OUTDIR/<name>.bin
// 2. synthetic ClientHellos for every rule (host name bytes and length, duplicates, vector lengths, record header,
//    a ClientHello longer than its record, trailing bytes)
// 3. every truncation of every sample (exact-size heap buffers, so the sanitizer build catches any read past len)
// 4. a fuzz loop of random mutations (also exact-size buffers) that must never crash and must only report valid
//    lowercase host names that occur in the input
// Exit 0 only when everything passed.
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "pb_x509.h"

static int failures;

#define T_CHECK(c)                                                          \
	do {                                                                    \
		if (!(c)) {                                                         \
			failures++;                                                     \
			printf("test_sni: FAIL line %d: %s\n", __LINE__, #c);           \
		}                                                                   \
	} while (0)

static const char *outdir;

static uint64_t rng_state = 0x2545F4914F6CDD1DULL;

static uint64_t rnd(void)   // xorshift64*
{
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	return rng_state * 2685821657736338717ULL;
}

// pb_tls_sni on an exact-size heap copy of b[0..n) and an exact-size heap `out`
static int sni(const uint8_t *b, size_t n, char *name)
{
	uint8_t *c = (uint8_t *)malloc(n ? n : 1);
	char *out = (char *)malloc(PB_TLS_SNI_CAP);
	int rc;
	if (!c || !out) {
		free(c);
		free(out);
		failures++;
		return -99;
	}
	if (n) memcpy(c, b, n);
	rc = pb_tls_sni(n ? c : NULL, n, out, PB_TLS_SNI_CAP);
	if (name) strcpy(name, out);
	if (rc != 1 && out[0] != '\0') {
		printf("test_sni: FAIL out not empty for rc %d\n", rc);
		failures++;
	}
	free(c);
	free(out);
	return rc;
}

// ---------------------------------------------------------------------------------------------------------------
// 1. Real ClientHellos from openssl s_client

typedef struct {
	char name[32];
	uint8_t *b;
	size_t n;
	int want;
	char host[256];
} t_sample;

static t_sample samples[64];
static size_t nsamples;

static void add_sample(const char *name, const uint8_t *b, size_t n, int want, const char *host)
{
	t_sample *s;
	if (nsamples >= sizeof samples / sizeof samples[0]) {
		failures++;
		return;
	}
	s = &samples[nsamples++];
	snprintf(s->name, sizeof s->name, "%s", name);
	s->b = (uint8_t *)malloc(n ? n : 1);
	if (!s->b) {
		failures++;
		nsamples--;
		return;
	}
	if (n) memcpy(s->b, b, n);
	s->n = n;
	s->want = want;
	snprintf(s->host, sizeof s->host, "%s", host ? host : "");
}

static int capture(const char *name, const char *args, int want, const char *host)
{
	struct sockaddr_in a;
	socklen_t al = sizeof a;
	int ls, cs, rc = -1, peeks = 0;
	static uint8_t buf[PB_TLS_PEEK_MAX];
	char out[PB_TLS_SNI_CAP], cmd[512], path[512];
	size_t need = 0;
	ssize_t got = 0;
	time_t t0;
	FILE *f;

	ls = socket(AF_INET, SOCK_STREAM, 0);
	memset(&a, 0, sizeof a);
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 1) != 0 ||
	    getsockname(ls, (struct sockaddr *)&a, &al) != 0) {
		printf("test_sni: FAIL listener for %s\n", name);
		failures++;
		if (ls >= 0) close(ls);
		return -1;
	}
	snprintf(cmd, sizeof cmd, "timeout 10 openssl s_client -connect 127.0.0.1:%u %s </dev/null >/dev/null 2>&1 &",
	         (unsigned)ntohs(a.sin_port), args);
	if (system(cmd) != 0) {
		failures++;
		close(ls);
		return -1;
	}
	{
		struct pollfd p;
		p.fd = ls;
		p.events = POLLIN;
		if (poll(&p, 1, 10000) != 1 || (cs = accept(ls, NULL, NULL)) < 0) {
			printf("test_sni: FAIL no connection from s_client for %s\n", name);
			failures++;
			close(ls);
			return -1;
		}
	}
	close(ls);
	// the phone's loop: peek, ask, wait for more while it says -1
	t0 = time(NULL);
	for (;;) {
		struct pollfd p;
		p.fd = cs;
		p.events = POLLIN;
		if (poll(&p, 1, 2000) != 1) break;
		got = recv(cs, buf, sizeof buf, MSG_PEEK);
		if (got <= 0) break;
		peeks++;
		rc = pb_tls_sni(buf, (size_t)got, out, sizeof out);
		if (rc != -1) break;
		need = pb_tls_sni_need(buf, (size_t)got);
		T_CHECK(need > (size_t)got && need <= PB_TLS_PEEK_MAX);
		if (time(NULL) - t0 > 5) break;
		{
			struct timespec ts = {0, 2000000};
			nanosleep(&ts, NULL);   // MSG_PEEK returns at once while data is queued: don't spin
		}
	}
	if (rc != -1 && got > 0) {
		need = pb_tls_sni_need(buf, (size_t)got);
		snprintf(path, sizeof path, "%s/%s.bin", outdir, name);
		f = fopen(path, "wb");
		if (f) {
			fwrite(buf, 1, need, f);
			fclose(f);
		}
		add_sample(name, buf, need, want, host);
		printf("  %-16s %4u bytes (record %u), %d peek(s), rc %d \"%s\"\n", name, (unsigned)got, (unsigned)need,
		       peeks, rc, out);
	}
	close(cs);
	T_CHECK(rc == want);
	if (rc == 1 && host) T_CHECK(strcmp(out, host) == 0);
	if (rc != want) printf("test_sni: FAIL %s: rc %d, want %d\n", name, rc, want);
	return rc;
}

static void real_hellos(void)
{
	printf("test_sni: capturing ClientHellos from openssl s_client\n");
	capture("ch_sni", "-servername a1b2.pb.example.org", 1, "a1b2.pb.example.org");
	capture("ch_nosni", "-noservername", 0, NULL);
	capture("ch_tls12_upper", "-tls1_2 -servername A1B2.PB.Example.ORG", 1, "a1b2.pb.example.org");
	capture("ch_tls12_nosni", "-tls1_2 -noservername", 0, NULL);
	capture("ch_tls13_sni", "-tls1_3 -servername x.local", 1, "x.local");
}

// ---------------------------------------------------------------------------------------------------------------
// 2. Synthetic ClientHellos

typedef struct {
	uint8_t b[20000];
	size_t n;
} t_buf;

static void put(t_buf *t, const void *d, size_t n)
{
	if (t->n + n > sizeof t->b) {
		failures++;
		return;
	}
	memcpy(t->b + t->n, d, n);
	t->n += n;
}

static void put8(t_buf *t, unsigned v)
{
	uint8_t b = (uint8_t)v;
	put(t, &b, 1);
}

static void put16(t_buf *t, size_t v)
{
	put8(t, (unsigned)(v >> 8) & 0xFFu);
	put8(t, (unsigned)v & 0xFFu);
}

// server_name extension with names[0..n) as host_name entries (types[i] if given)
static void ext_sni(t_buf *e, const char *const *names, const size_t *lens, const unsigned *types, size_t n)
{
	size_t list = 0, i;
	for (i = 0; i < n; i++) list += 3 + lens[i];
	put16(e, 0);
	put16(e, list + 2);
	put16(e, list);
	for (i = 0; i < n; i++) {
		put8(e, types ? types[i] : 0);
		put16(e, lens[i]);
		put(e, names[i], lens[i]);
	}
}

static void ext_other(t_buf *e, unsigned type, size_t len)
{
	size_t i;
	put16(e, type);
	put16(e, len);
	for (i = 0; i < len; i++) put8(e, (unsigned)i);
}

enum {
	O_NO_EXT_BLOCK = 1, O_SID33 = 2, O_CS_ODD = 4, O_CS_EMPTY = 8, O_COMP_EMPTY = 16, O_VERSION2 = 32,
	O_EXT_LEN_SHORT = 64, O_EXT_LEN_LONG = 128
};

// Record { handshake { ClientHello } } around the extensions in e
static void hello(t_buf *r, const t_buf *e, unsigned opts)
{
	static t_buf body;
	size_t i;
	body.n = 0;
	put16(&body, (opts & O_VERSION2) ? 0x0202 : 0x0303);
	for (i = 0; i < 32; i++) put8(&body, (unsigned)(0x40 + i));
	put8(&body, (opts & O_SID33) ? 33 : 32);
	for (i = 0; i < ((opts & O_SID33) ? 33u : 32u); i++) put8(&body, (unsigned)i);
	if (opts & O_CS_EMPTY) {
		put16(&body, 0);
	} else {
		put16(&body, (opts & O_CS_ODD) ? 5 : 6);
		put16(&body, 0x1301);
		put16(&body, 0x1302);
		put16(&body, 0xC02F);
		if (opts & O_CS_ODD) body.n--;
	}
	if (opts & O_COMP_EMPTY) {
		put8(&body, 0);
	} else {
		put8(&body, 1);
		put8(&body, 0);
	}
	if (!(opts & O_NO_EXT_BLOCK)) {
		size_t l = e ? e->n : 0;
		if (opts & O_EXT_LEN_SHORT) l--;
		if (opts & O_EXT_LEN_LONG) l++;
		put16(&body, l);
		if (e) put(&body, e->b, e->n);
	}
	r->n = 0;
	put8(r, 0x16);
	put16(r, 0x0301);
	put16(r, body.n + 4);
	put8(r, 1);
	put8(r, (unsigned)(body.n >> 16));
	put16(r, body.n & 0xFFFFu);
	put(r, body.b, body.n);
}

static void hello_sni(t_buf *r, const char *name, size_t len, unsigned opts)
{
	static t_buf e;
	const char *names[1];
	size_t lens[1];
	e.n = 0;
	ext_other(&e, 10, 8);     // supported_groups-ish before it
	names[0] = name;
	lens[0] = len;
	ext_sni(&e, names, lens, NULL, 1);
	ext_other(&e, 43, 3);     // supported_versions-ish after it
	hello(r, &e, opts);
}

static void expect(const char *what, const t_buf *r, int want, const char *host, int keep)
{
	char out[PB_TLS_SNI_CAP];
	int rc = sni(r->b, r->n, out);
	if (rc != want || (want == 1 && host && strcmp(out, host) != 0)) {
		printf("test_sni: FAIL %s: rc %d \"%s\", want %d \"%s\"\n", what, rc, out, want, host ? host : "");
		failures++;
	}
	if (keep) add_sample(what, r->b, r->n, want, host);
}

static void synthetic(void)
{
	static t_buf r, e;
	char name[400];
	size_t i;
	char out[PB_TLS_SNI_CAP];

	hello_sni(&r, "Example.COM", 11, 0);
	expect("syn_mixed_case", &r, 1, "example.com", 1);
	hello(&r, NULL, O_NO_EXT_BLOCK);
	expect("syn_no_ext_block", &r, 0, NULL, 1);
	hello(&r, NULL, 0);
	expect("syn_empty_exts", &r, 0, NULL, 1);
	e.n = 0;
	ext_other(&e, 10, 8);
	ext_other(&e, 0xFF01, 1);
	hello(&r, &e, 0);
	expect("syn_other_exts", &r, 0, NULL, 1);

	// host name rules
	for (i = 0; i < 253; i++) name[i] = (i % 50 == 49) ? '.' : 'a';
	hello_sni(&r, name, 253, 0);
	name[253] = '\0';
	expect("syn_253", &r, 1, name, 1);
	name[253] = 'a';
	hello_sni(&r, name, 254, 0);
	expect("syn_254", &r, -2, NULL, 0);
	memset(name, 'b', 63);
	memcpy(name + 63, ".com", 5);
	hello_sni(&r, name, 67, 0);
	expect("syn_label63", &r, 1, name, 0);
	memset(name, 'b', 64);
	memcpy(name + 64, ".com", 5);
	hello_sni(&r, name, 68, 0);
	expect("syn_label64", &r, -2, NULL, 0);
	{
		static const char *const bad[] = {"a_b.com", "a..b.com", "-a.com", "a-.com", "a.com.", ".a.com", "a b.com",
		                                  "a:1", "::1", "\xC3\xA9.com", "a/b", "a\\b", "*.com"};
		for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
			hello_sni(&r, bad[i], strlen(bad[i]), 0);
			expect(bad[i], &r, -2, NULL, 0);
		}
		hello_sni(&r, "ab\0c.com", 8, 0);
		expect("NUL in name", &r, -2, NULL, 0);
		hello_sni(&r, "", 0, 0);
		expect("empty name", &r, -2, NULL, 0);
		hello_sni(&r, "1.2.3.4", 7, 0);   // an IPv4 literal is LDH-shaped: passes through, the caller decides
		expect("ipv4 literal", &r, 1, "1.2.3.4", 0);
		hello_sni(&r, "x-1.y-2.local", 13, 0);
		expect("hyphens inside", &r, 1, "x-1.y-2.local", 0);
	}

	// server_name list shapes
	{
		const char *names[2] = {"one.example", "two.example"};
		size_t lens[2] = {11, 11};
		unsigned types[2] = {0, 0};
		e.n = 0;
		ext_sni(&e, names, lens, NULL, 2);
		hello(&r, &e, 0);
		expect("two host_names", &r, -2, NULL, 1);
		types[0] = 1;   // an unknown name type first, then the host_name
		e.n = 0;
		ext_sni(&e, names, lens, types, 2);
		hello(&r, &e, 0);
		expect("unknown type + host_name", &r, 1, "two.example", 0);
		types[1] = 1;
		e.n = 0;
		ext_sni(&e, names, lens, types, 2);
		hello(&r, &e, 0);
		expect("no host_name in list", &r, -2, NULL, 0);
		e.n = 0;
		ext_sni(&e, names, lens, NULL, 1);
		ext_sni(&e, names + 1, lens + 1, NULL, 1);
		hello(&r, &e, 0);
		expect("two server_name extensions", &r, -2, NULL, 0);
		e.n = 0;
		ext_sni(&e, names, lens, NULL, 0);   // empty list
		hello(&r, &e, 0);
		expect("empty server_name list", &r, -2, NULL, 0);
		e.n = 0;   // list length one short of the extension
		put16(&e, 0);
		put16(&e, 2 + 3 + 11 + 1);
		put16(&e, 3 + 11);
		put8(&e, 0);
		put16(&e, 11);
		put(&e, "one.example", 11);
		put8(&e, 0);
		hello(&r, &e, 0);
		expect("list shorter than extension", &r, -2, NULL, 0);
		e.n = 0;   // name length past the list
		put16(&e, 0);
		put16(&e, 2 + 3 + 11);
		put16(&e, 3 + 11);
		put8(&e, 0);
		put16(&e, 12);
		put(&e, "one.example", 11);
		hello(&r, &e, 0);
		expect("name longer than list", &r, -2, NULL, 0);
		e.n = 0;   // extension length past the block
		put16(&e, 0);
		put16(&e, 200);
		put(&e, "xx", 2);
		hello(&r, &e, 0);
		expect("extension longer than block", &r, -2, NULL, 0);
	}

	// ClientHello field rules
	hello_sni(&r, "ok.example", 10, O_SID33);
	expect("session id 33", &r, -2, NULL, 0);
	hello_sni(&r, "ok.example", 10, O_CS_ODD);
	expect("odd cipher suites", &r, -2, NULL, 0);
	hello_sni(&r, "ok.example", 10, O_CS_EMPTY);
	expect("no cipher suites", &r, -2, NULL, 0);
	hello_sni(&r, "ok.example", 10, O_COMP_EMPTY);
	expect("no compression", &r, -2, NULL, 0);
	hello_sni(&r, "ok.example", 10, O_VERSION2);
	expect("legacy_version 2.2", &r, -2, NULL, 0);
	hello_sni(&r, "ok.example", 10, O_EXT_LEN_SHORT);
	expect("bytes after extensions", &r, -2, NULL, 0);
	hello_sni(&r, "ok.example", 10, O_EXT_LEN_LONG);
	expect("extensions longer than hello", &r, -2, NULL, 0);

	// record and handshake headers
	hello_sni(&r, "ok.example", 10, 0);
	expect("baseline", &r, 1, "ok.example", 0);
	r.b[0] = 0x17;
	expect("record type 23", &r, -2, NULL, 0);
	r.b[0] = 0x16;
	r.b[1] = 2;
	expect("record version 2.x", &r, -2, NULL, 0);
	r.b[1] = 3;
	r.b[2] = 5;
	expect("record version 3.5", &r, -2, NULL, 0);
	r.b[2] = 0;
	expect("record version 3.0", &r, 1, "ok.example", 0);
	r.b[2] = 1;
	r.b[5] = 2;
	expect("handshake type 2", &r, -2, NULL, 0);
	r.b[5] = 1;
	{
		static const uint8_t short_rec[] = {0x16, 3, 1, 0, 3, 1, 0, 0};
		static const uint8_t zero_rec[] = {0x16, 3, 1, 0, 0};
		static const uint8_t big_rec[] = {0x16, 3, 1, 0x40, 0x01, 1};
		static const uint8_t max_rec[] = {0x16, 3, 1, 0x40, 0x00, 1};
		static const uint8_t empty_hs[] = {0x16, 3, 1, 0, 4, 1, 0, 0, 0};
		static const uint8_t http[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
		static const uint8_t sslv2[] = {0x80, 0x2E, 0x01, 0x03, 0x01, 0x00, 0x15};
		T_CHECK(sni(short_rec, sizeof short_rec, NULL) == -2);
		T_CHECK(sni(zero_rec, sizeof zero_rec, NULL) == -2);
		T_CHECK(sni(big_rec, sizeof big_rec, NULL) == -2);
		T_CHECK(sni(max_rec, sizeof max_rec, NULL) == -1 && pb_tls_sni_need(max_rec, 6) == PB_TLS_PEEK_MAX);
		T_CHECK(sni(empty_hs, sizeof empty_hs, NULL) == -2);
		T_CHECK(sni(http, sizeof http - 1, NULL) == -2 && sni(http, 1, NULL) == -2);
		T_CHECK(sni(sslv2, sizeof sslv2, NULL) == -2 && sni(sslv2, 1, NULL) == -2);
		T_CHECK(sni(NULL, 0, NULL) == -1 && pb_tls_sni_need(NULL, 0) == 5);
		T_CHECK(pb_tls_sni(NULL, 5, out, sizeof out) == -2);
		T_CHECK(pb_tls_sni(r.b, r.n, NULL, sizeof out) == -2);
		T_CHECK(pb_tls_sni(r.b, r.n, out, PB_TLS_SNI_CAP - 1) == -2);
		T_CHECK(pb_tls_sni(r.b, r.n, out, sizeof out) == 1 && strcmp(out, "ok.example") == 0);
	}

	// bytes after the ClientHello inside the record, and after the record (the next record) are ignored
	hello_sni(&r, "ok.example", 10, 0);
	put8(&r, 0xEE);
	r.b[4]++;
	expect("junk after hello in record", &r, 1, "ok.example", 0);
	hello_sni(&r, "ok.example", 10, 0);
	put(&r, "\x16\x03\x01\x00\x10garbage", 12);
	{
		char o[PB_TLS_SNI_CAP];
		T_CHECK(sni(r.b, r.n, o) == 1 && strcmp(o, "ok.example") == 0);
		T_CHECK(pb_tls_sni_need(r.b, r.n) == r.n - 12);
	}

	// a ClientHello longer than its first record (it would continue in a second one)
	{
		size_t hs, rec;
		hello_sni(&r, "cut.example", 11, 0);
		hs = ((size_t)r.b[6] << 16) | ((size_t)r.b[7] << 8) | r.b[8];
		hs += 1000;   // the handshake says 1000 more bytes follow in later records
		r.b[6] = (uint8_t)(hs >> 16);
		r.b[7] = (uint8_t)(hs >> 8);
		r.b[8] = (uint8_t)hs;
		expect("cut, sni in first record", &r, 1, "cut.example", 1);
		// the record ends inside the server_name extension: not found (0), not malformed
		rec = 4 + 2 + 32 + 33 + 8 + 2 + 2 + 12 + 6;   // ... up to just into the SNI extension's list
		r.b[3] = (uint8_t)(rec >> 8);
		r.b[4] = (uint8_t)rec;
		r.n = 5 + rec;
		expect("cut inside server_name", &r, 0, NULL, 1);
		e.n = 0;   // no SNI, big padding cut by the record end
		ext_other(&e, 21, 3000);
		hello(&r, &e, 0);
		hs = ((size_t)r.b[6] << 16) | ((size_t)r.b[7] << 8) | r.b[8];
		rec = 600;
		r.b[3] = (uint8_t)(rec >> 8);
		r.b[4] = (uint8_t)rec;
		r.n = 5 + rec;
		expect("cut, no sni", &r, 0, NULL, 1);
		(void)hs;
		// the record ends inside the fixed fields
		hello_sni(&r, "cut.example", 11, 0);
		rec = 4 + 20;
		r.b[3] = 0;
		r.b[4] = (uint8_t)rec;
		r.n = 5 + rec;
		expect("cut inside random", &r, 0, NULL, 0);
	}

	// biggest legal record: 16384 bytes with the SNI at the very end
	e.n = 0;
	ext_other(&e, 21, 16384 - 4 - 2 - 32 - 33 - 8 - 2 - 2 - 4 - (4 + 2 + 3 + 11));
	{
		const char *names[1] = {"end.example"};
		size_t lens[1] = {11};
		ext_sni(&e, names, lens, NULL, 1);
	}
	hello(&r, &e, 0);
	T_CHECK(r.n == PB_TLS_PEEK_MAX);
	expect("16384-byte record", &r, 1, "end.example", 1);
}

// ---------------------------------------------------------------------------------------------------------------
// 3. Truncation at every length

static void truncations(void)
{
	size_t s, l;
	unsigned bad = 0;
	for (s = 0; s < nsamples; s++) {
		const t_sample *t = &samples[s];
		char out[PB_TLS_SNI_CAP];
		for (l = 0; l < t->n; l++) {
			int rc = sni(t->b, l, NULL);
			size_t need = pb_tls_sni_need(t->b, l);
			if (rc != -1 || need != (l < 5 ? 5 : t->n)) {
				if (bad++ < 10) printf("test_sni: FAIL %s cut at %u: rc %d need %u\n", t->name, (unsigned)l, rc,
				                       (unsigned)need);
			}
		}
		if (sni(t->b, t->n, out) != t->want || (t->want == 1 && strcmp(out, t->host) != 0)) bad++;
	}
	T_CHECK(bad == 0);
	printf("test_sni: truncation of %u samples at every length done\n", (unsigned)nsamples);
}

// ---------------------------------------------------------------------------------------------------------------
// 4. Fuzzing

static int valid_out(const char *o, const uint8_t *b, size_t n)
{
	size_t l = strlen(o), i, j;
	if (l == 0 || l > 253) return 0;
	for (i = 0; i < l; i++)
		if (!((o[i] >= 'a' && o[i] <= 'z') || (o[i] >= '0' && o[i] <= '9') || o[i] == '-' || o[i] == '.')) return 0;
	for (i = 0; i + l <= n; i++) {   // the name occurs in the input (case-insensitively)
		for (j = 0; j < l; j++) {
			uint8_t c = b[i + j];
			if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32);
			if (c != (uint8_t)o[j]) break;
		}
		if (j == l) return 1;
	}
	return 0;
}

static void fuzz(unsigned iters)
{
	static uint8_t m[PB_TLS_PEEK_MAX + 64];
	unsigned it, counts[4] = {0, 0, 0, 0}, bad = 0;
	for (it = 0; it < iters; it++) {
		const t_sample *t = &samples[rnd() % nsamples];
		size_t n = t->n, k, muts = 1 + rnd() % 6;
		char out[PB_TLS_SNI_CAP];
		int rc;
		if (n > sizeof m - 64) n = sizeof m - 64;
		memcpy(m, t->b, n);
		for (k = 0; k < muts; k++) {
			size_t pos = n ? (size_t)(rnd() % n) : 0;
			switch (rnd() % 8) {
			case 0: if (n) m[pos] ^= (uint8_t)(1u << (rnd() % 8)); break;
			case 1: if (n) m[pos] = (uint8_t)rnd(); break;
			case 2: if (n) m[pos] = (rnd() & 1) ? 0x00 : 0xFF; break;
			case 3: if (n) n = (size_t)(rnd() % n); break;   // truncate
			case 4: {                                      // append random bytes
				size_t add = rnd() % 64, j;
				if (add > sizeof m - n) add = sizeof m - n;
				for (j = 0; j < add; j++) m[n + j] = (uint8_t)rnd();
				n += add;
				break;
			}
			case 5: if (n > 2) {                           // a random 16-bit length somewhere
				uint16_t v = (uint16_t)((rnd() & 1) ? rnd() : rnd() % 300);
				if (pos + 1 >= n) pos = n - 2;
				m[pos] = (uint8_t)(v >> 8);
				m[pos + 1] = (uint8_t)v;
			} break;
			case 6: if (n > 9) {                           // fix the record length to the (new) size
				size_t rec = n - 5 > 16384 ? 16384 : n - 5;
				m[3] = (uint8_t)(rec >> 8);
				m[4] = (uint8_t)rec;
			} break;
			default: if (n > 40 && rnd() % 2) {            // put an uppercase/odd byte in a name-ish spot
				m[pos] = (uint8_t)("A.-_z\0\x80 9"[rnd() % 9]);
			} break;
			}
		}
		rc = sni(m, n, out);
		if (rc < -2 || rc > 1) {
			bad++;
			continue;
		}
		counts[rc + 2]++;
		if (rc == 1 && !valid_out(out, m, n)) {
			if (bad++ < 5) printf("test_sni: FAIL fuzz %u: bad name \"%s\"\n", it, out);
		}
		if (rc == -1 && (pb_tls_sni_need(m, n) <= n || pb_tls_sni_need(m, n) > PB_TLS_PEEK_MAX)) {
			if (bad++ < 5) printf("test_sni: FAIL fuzz %u: need %u for len %u\n", it,
			                      (unsigned)pb_tls_sni_need(m, n), (unsigned)n);
		}
	}
	// pure random bodies behind a valid record + handshake header
	for (it = 0; it < iters / 4; it++) {
		size_t n = 9 + rnd() % 600, j;
		char out[PB_TLS_SNI_CAP];
		int rc;
		for (j = 9; j < n; j++) m[j] = (uint8_t)rnd();
		m[0] = 0x16, m[1] = 3, m[2] = (uint8_t)(rnd() % 5);
		m[3] = (uint8_t)((n - 5) >> 8), m[4] = (uint8_t)(n - 5), m[5] = 1;
		m[6] = 0, m[7] = (uint8_t)((n - 9) >> 8), m[8] = (uint8_t)(n - 9);
		if (rnd() % 2) m[9] = 3;
		rc = sni(m, n, out);
		if (rc < -2 || rc > 1 || (rc == 1 && !valid_out(out, m, n))) bad++;
		else counts[rc + 2]++;
	}
	T_CHECK(bad == 0);
	printf("test_sni: fuzz %u iterations: -2 x%u, -1 x%u, 0 x%u, 1 x%u\n", iters + iters / 4, counts[0], counts[1],
	       counts[2], counts[3]);
	T_CHECK(counts[0] && counts[1] && counts[2] && counts[3]);
}

// ---------------------------------------------------------------------------------------------------------------

int main(int argc, char **argv)
{
	time_t t0 = time(NULL);
	unsigned iters = 200000;
	size_t i;
	if (argc < 2) {
		fprintf(stderr, "usage: %s OUTDIR [FUZZ_ITERATIONS]\n", argv[0]);
		return 2;
	}
	outdir = argv[1];
	if (argc > 2) iters = (unsigned)strtoul(argv[2], NULL, 10);

	real_hellos();
	synthetic();
	truncations();
	if (nsamples) fuzz(iters);

	for (i = 0; i < nsamples; i++) free(samples[i].b);
	printf("test_sni: %s (%ld s)\n", failures ? "FAILED" : "all passed", (long)(time(NULL) - t0));
	return failures ? 1 : 0;
}
