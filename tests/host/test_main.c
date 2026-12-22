// test_main.c: host test runner for PhotoBeam's portable C core (app/pb_http.c, pb_zip.c, pb_selftest.c).
//   ./pbtest OUTDIR [--big]
// 1. pb_selftest() (the same checks the phone runs with --selftest)
// 2. long fuzz runs of the parser and helpers, with invariants on every result (exact-size heap buffers, so the
//    sanitizer build catches any read past the end)
// 3. thousands of random in-memory archives: pb_zip_total_size == bytes emitted, every record verified
// 4. real archives written to OUTDIR with a <name>.manifest each, for zipcheck.py (Python zipfile + unzip -t).
//    --big adds two sparse archives past 4 GB (ZIP64 by entry size, by offset, and an entry of exactly 0xFFFFFFFF).
// Exit 0 only when everything passed.
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "pb_http.h"
#include "pb_selftest.h"
#include "pb_zip.h"

// test-only symbols from the core
extern int pb_zip_force_zip64;
int pb_selftest_zip_verify(const unsigned char *zip, size_t len, size_t expect_count);
void pb_selftest_http_fuzz(unsigned iterations, unsigned *bad_out);

static int failures;

#define T_CHECK(c)                                                          \
	do {                                                                    \
		if (!(c)) {                                                         \
			failures++;                                                     \
			printf("test_main: FAIL line %d: %s\n", __LINE__, #c);          \
		}                                                                   \
	} while (0)

static uint64_t rng_state = 88172645463325252ULL;

static uint64_t rnd(void)   // xorshift64*
{
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	return rng_state * 2685821657736338717ULL;
}

static size_t rnd_below(size_t n)
{
	return n ? (size_t)(rnd() % n) : 0;
}

// ---------------------------------------------------------------------------------------------------------------
// Content generators (zipcheck.py has the same ones)

enum { K_PAT = 0, K_SPARSE = 1, K_ZERO = 2 };
#define SPARSE_EDGE 65536u

static unsigned char pat(unsigned seed, uint64_t o)
{
	return (unsigned char)((o * 131u + (uint64_t)seed * 17u + (o >> 9)) & 0xFFu);
}

static void gen(int kind, unsigned seed, uint64_t size, uint64_t off, unsigned char *b, size_t n)
{
	size_t i;
	if (kind == K_ZERO) {
		memset(b, 0, n);
		return;
	}
	if (kind == K_SPARSE) {   // zeros except the first and last SPARSE_EDGE bytes
		uint64_t lo = SPARSE_EDGE, hi = size > SPARSE_EDGE ? size - SPARSE_EDGE : 0;
		if (hi > lo && off >= lo && off + n <= hi) {
			memset(b, 0, n);
			return;
		}
		for (i = 0; i < n; i++) {
			uint64_t o = off + i;
			b[i] = (o < lo || o >= hi) ? pat(seed, o) : 0;
		}
		return;
	}
	for (i = 0; i < n; i++) b[i] = pat(seed, off + i);
}

// ---------------------------------------------------------------------------------------------------------------
// Independent checks of the helpers

static uint32_t crc_bitwise(uint32_t crc, const unsigned char *p, size_t n)
{
	size_t i;
	int k;
	crc = ~crc;
	for (i = 0; i < n; i++) {
		crc ^= p[i];
		for (k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
	}
	return ~crc;
}

// Length of the valid UTF-8 sequence at p[0..n), 0 if invalid
static size_t utf8_ok(const unsigned char *p, size_t n)
{
	unsigned long cp;
	size_t len, i;
	if (p[0] < 0x80) return 1;
	if (p[0] >= 0xC2 && p[0] <= 0xDF) len = 2, cp = p[0] & 0x1Fu;
	else if (p[0] >= 0xE0 && p[0] <= 0xEF) len = 3, cp = p[0] & 0x0Fu;
	else if (p[0] >= 0xF0 && p[0] <= 0xF4) len = 4, cp = p[0] & 0x07u;
	else return 0;
	if (n < len) return 0;
	for (i = 1; i < len; i++) {
		if ((p[i] & 0xC0) != 0x80) return 0;
		cp = (cp << 6) | (p[i] & 0x3Fu);
	}
	if ((len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp <= 0xDFFF)) {
		return 0;
	}
	return len;
}

// 1 when s is valid inside a JSON string literal
static int json_body_ok(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	size_t n = strlen(s), i = 0, k;
	while (i < n) {
		if (p[i] < 0x20 || p[i] == '"') return 0;
		if (p[i] == '\\') {
			if (i + 1 >= n) return 0;
			if (strchr("\"\\/bfnrt", p[i + 1]) && p[i + 1]) {
				i += 2;
				continue;
			}
			if (p[i + 1] != 'u' || i + 6 > n) return 0;
			for (k = 2; k < 6; k++) {
				if (!strchr("0123456789abcdefABCDEF", p[i + k]) || !p[i + k]) return 0;
			}
			i += 6;
			continue;
		}
		k = utf8_ok(p + i, n - i);
		if (!k) return 0;
		i += k;
	}
	return 1;
}

static int safe_name_ok(const char *s, size_t outlen)
{
	const unsigned char *p = (const unsigned char *)s;
	size_t n = strlen(s), i = 0, k, cap = outlen - 1 < 120 ? outlen - 1 : 120;
	if (n > cap) return 0;
	if (cap >= 1 && n == 0) return 0;
	if (n && (p[0] == '.' || p[0] == ' ' || p[n - 1] == '.' || p[n - 1] == ' ')) return 0;
	while (i < n) {
		if (p[i] < 0x80) {
			if (!strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-()',", p[i])) return 0;
			i++;
			continue;
		}
		k = utf8_ok(p + i, n - i);
		if (!k) return 0;
		i += k;
	}
	return 1;
}

static char *heap_str(const char *s, size_t n)   // exact-size NUL-terminated copy
{
	char *d = (char *)malloc(n + 1);
	if (!d) abort();
	memcpy(d, s, n);
	d[n] = '\0';
	return d;
}

static void rand_text(char *b, size_t n)
{
	static const char interesting[] = "%=&+?/.:, \t\r\n\"\\abcxyzAZ09-_()'";
	static const char *const utf8[] = { "\xc3\xa9", "\xe6\x97\xa5", "\xf0\x9f\x93\xb7", "\xe2\x80\xae", "\xef\xbb\xbf" };
	size_t i = 0;
	while (i < n) {
		uint64_t r = rnd();
		if (r % 5 == 0 && i + 4 <= n) {
			const char *u = utf8[rnd_below(5)];
			size_t l = strlen(u);
			memcpy(b + i, u, l);
			i += l;
		} else if (r % 5 == 1) {
			b[i++] = (char)(1 + rnd_below(255));
		} else {
			b[i++] = interesting[rnd_below(sizeof(interesting) - 1)];
		}
	}
}

static void fuzz_helpers(unsigned iterations)
{
	unsigned it, bad = 0;
	for (it = 0; it < iterations; it++) {
		char raw[200], out[256];
		size_t n = rnd_below(80), outlen = rnd_below(sizeof(out)) + 1;
		char *s, *key;
		long r;
		long long st = 0, en = 0, size;
		int rr;

		rand_text(raw, n);
		s = heap_str(raw, n);
		key = heap_str(raw, rnd_below(4));

		r = pb_http_query(s, key, out, outlen);
		if (r >= 0 ? ((size_t)r >= outlen || out[r] != '\0') : out[0] != '\0') bad++;

		r = pb_http_url_decode(s);
		if (r >= 0 && (size_t)r != strlen(s)) bad++;

		memcpy(s, raw, n);
		r = pb_http_json_escape(s, out, outlen);
		if (r >= 0 ? ((size_t)r != strlen(out) || !json_body_ok(out)) : out[0] != '\0') bad++;

		pb_http_safe_filename(s, out, outlen);
		if (!safe_name_ok(out, outlen)) {
			if (!bad) printf("test_main: safe name \"%s\" (outlen %u)\n", out, (unsigned)outlen);
			bad++;
		}

		size = (long long)rnd_below(5000) - 2;
		memcpy(raw, "bytes=", 6);
		free(s);
		s = heap_str(raw, rnd_below(2) ? n : (n > 6 ? n : 6));
		rr = pb_http_range(s, size, &st, &en);
		if (rr == 1 && !(st >= 0 && st <= en && en < size)) bad++;
		if (rr < -1 || rr > 1) bad++;

		free(s);
		free(key);
	}
	if (bad) printf("test_main: helper fuzz: %u bad results\n", bad);
	T_CHECK(bad == 0);
}

static void crc_cross_check(void)
{
	unsigned char buf[5000];
	int it, bad = 0;
	for (it = 0; it < 2000; it++) {
		size_t n = rnd_below(sizeof(buf)), cut = rnd_below(n + 1), i;
		for (i = 0; i < n; i++) buf[i] = (unsigned char)rnd();
		if (pb_crc32(pb_crc32(0, buf, cut), buf + cut, n - cut) != crc_bitwise(0, buf, n)) bad++;
	}
	T_CHECK(bad == 0);
}

// ---------------------------------------------------------------------------------------------------------------
// Archives

typedef struct {
	char *name;
	int kind;
	unsigned seed;
	uint64_t size;
	time_t mtime;
} t_item;

typedef struct {
	const t_item *items;
	int short_reads;
	int open_index;
	int bad;
	// file sink
	int fd;
	// memory sink
	unsigned char *mem;
	size_t mem_len, mem_cap;
	uint64_t emitted;
} t_ctx;

static int t_open(void *ctx, size_t index)
{
	t_ctx *c = (t_ctx *)ctx;
	if (c->open_index != -1) c->bad = 1;
	c->open_index = (int)index;
	return 0;
}

static void t_close(void *ctx, size_t index)
{
	t_ctx *c = (t_ctx *)ctx;
	if (c->open_index != (int)index) c->bad = 1;
	c->open_index = -1;
}

static long t_read(void *ctx, size_t index, uint64_t offset, void *buf, size_t len)
{
	t_ctx *c = (t_ctx *)ctx;
	const t_item *it = &c->items[index];
	size_t n;
	if (c->open_index != (int)index) c->bad = 1;
	if (offset >= it->size) return 0;
	n = it->size - offset < (uint64_t)len ? (size_t)(it->size - offset) : len;
	if (c->short_reads && n > 1 && (rnd() & 3) == 0) n = 1 + rnd_below(n);
	gen(it->kind, it->seed, it->size, offset, (unsigned char *)buf, n);
	return (long)n;
}

static int all_zero(const unsigned char *p, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		if (p[i]) return 0;
	}
	return 1;
}

static int t_emit_file(void *ctx, const void *data, size_t len)
{
	t_ctx *c = (t_ctx *)ctx;
	const unsigned char *p = (const unsigned char *)data;
	if (len >= 4096 && all_zero(p, len)) {   // leave a hole: the 4+ GB archives cost almost no disk
		if (lseek(c->fd, (off_t)len, SEEK_CUR) < 0) return 1;
	} else {
		size_t done = 0;
		while (done < len) {
			ssize_t w = write(c->fd, p + done, len - done);
			if (w < 0 && errno == EINTR) continue;
			if (w <= 0) return 1;
			done += (size_t)w;
		}
	}
	c->emitted += len;
	return 0;
}

static int t_emit_mem(void *ctx, const void *data, size_t len)
{
	t_ctx *c = (t_ctx *)ctx;
	if (len > c->mem_cap - c->mem_len) {
		size_t nc = c->mem_cap ? c->mem_cap : 65536;
		unsigned char *nb;
		while (nc - c->mem_len < len) nc *= 2;
		nb = (unsigned char *)realloc(c->mem, nc);
		if (!nb) return 1;
		c->mem = nb;
		c->mem_cap = nc;
	}
	memcpy(c->mem + c->mem_len, data, len);
	c->mem_len += len;
	c->emitted += len;
	return 0;
}

// Makes the names unique (as the server does), then streams the archive to OUTDIR/file and writes the manifest
static void write_archive(const char *dir, const char *file, t_item *items, size_t count, int forced, size_t chunk,
                          int short_reads)
{
	char path[1024], mpath[1100];
	char **names = (char **)calloc(count ? count : 1, sizeof(char *));
	pb_zip_entry *e = (pb_zip_entry *)calloc(count ? count : 1, sizeof(pb_zip_entry));
	t_ctx c;
	pb_zip_io io;
	uint64_t total;
	FILE *m;
	struct stat stbuf;
	size_t i;
	int rc;
	time_t t0 = time(NULL);

	if (!names || !e) abort();
	for (i = 0; i < count; i++) names[i] = items[i].name;
	T_CHECK(pb_zip_unique_names(names, count) == 0);
	for (i = 0; i < count; i++) {
		items[i].name = names[i];
		e[i].name = names[i];
		e[i].size = items[i].size;
		e[i].mtime = items[i].mtime;
	}

	snprintf(path, sizeof(path), "%s/%s", dir, file);
	snprintf(mpath, sizeof(mpath), "%s.manifest", path);
	memset(&c, 0, sizeof(c));
	c.items = items;
	c.short_reads = short_reads;
	c.open_index = -1;
	c.fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (c.fd < 0) {
		printf("test_main: can't create %s: %s\n", path, strerror(errno));
		failures++;
		free(names);
		free(e);
		return;
	}
	memset(&io, 0, sizeof(io));
	io.open = t_open;
	io.read = t_read;
	io.close = t_close;
	io.emit = t_emit_file;
	io.ctx = &c;
	io.chunk = chunk;

	pb_zip_force_zip64 = forced;
	total = pb_zip_total_size(e, count);
	rc = pb_zip_stream(e, count, &io);
	pb_zip_force_zip64 = 0;
	T_CHECK(rc == 0);
	T_CHECK(!c.bad);
	T_CHECK(c.emitted == total);
	T_CHECK(ftruncate(c.fd, (off_t)total) == 0);
	T_CHECK(fstat(c.fd, &stbuf) == 0 && (uint64_t)stbuf.st_size == total);
	close(c.fd);

	m = fopen(mpath, "w");
	if (!m) {
		printf("test_main: can't create %s\n", mpath);
		failures++;
	} else {
		fprintf(m, "archive\t%s\t%lu\t%d\t%llu\n", file, (unsigned long)count, forced, (unsigned long long)total);
		for (i = 0; i < count; i++) {
			fprintf(m, "entry\t%s\t%d\t%u\t%llu\t%lld\n", items[i].name, items[i].kind, items[i].seed,
			        (unsigned long long)items[i].size, (long long)items[i].mtime);
		}
		fclose(m);
	}
	printf("test_main: wrote %s: %lu entries, %llu bytes%s, rc %d, %ld s\n", file, (unsigned long)count,
	       (unsigned long long)total, forced ? " (forced ZIP64)" : "", rc, (long)(time(NULL) - t0));
	for (i = 0; i < count; i++) free(names[i]);
	free(names);
	free(e);
}

static char *xstrdup(const char *s)
{
	return heap_str(s, strlen(s));
}

static void item(t_item *it, const char *name, int kind, unsigned seed, uint64_t size, time_t mtime)
{
	it->name = xstrdup(name);
	it->kind = kind;
	it->seed = seed;
	it->size = size;
	it->mtime = mtime;
}

static void small_items(t_item *it)
{
	item(&it[0], "IMG_0001.JPG", K_PAT, 1, 123457, (time_t)1796602320);            // 2026-12-07
	item(&it[1], "IMG_0001.JPG", K_PAT, 2, 4000, (time_t)1796602321);              // odd second
	item(&it[2], "img_0001.jpg", K_PAT, 3, 10, (time_t)1733600000);
	item(&it[3], "empty.txt", K_PAT, 4, 0, (time_t)1600000000);
	item(&it[4], "Caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac.MOV", K_PAT, 5, 70001, (time_t)1500000000);
	item(&it[5], "odd (1).png", K_PAT, 6, 1, (time_t)1400000001);
	item(&it[6], "IMG_0002.JPG", K_PAT, 7, 300000, (time_t)1773000000);           // 2026-03-08 (US DST day)
	item(&it[7], "Taylor's photo.jpg", K_PAT, 8, 777, (time_t)1772960400);
	item(&it[8], "old.jpg", K_PAT, 9, 5, (time_t)200000000);                       // 1976: DOS clamps to 1980
	item(&it[9], "future.jpg", K_PAT, 10, 5, (time_t)4420000000LL);                // 2110: DOS 2107, UT 2038
	item(&it[10], "zeros.bin", K_ZERO, 11, 600000, (time_t)1796602320);
}

static void write_archives(const char *dir, int big)
{
	t_item it[32];
	t_item *many;
	size_t i, k;
	char name[64];
	static const char *const pool[] = { "IMG_%04u.JPG", "IMG_%04u.MOV", "img_%04u.jpg", "Photo %u.png",
	                                    "\xe6\x97\xa5\xe6\x9c\xac %u.jpg", "clip (%u).mp4", "%u", ".%u" };

	small_items(it);
	write_archive(dir, "small.zip", it, 11, 0, 0, 0);
	small_items(it);
	write_archive(dir, "small_short_reads.zip", it, 11, 0, 7777, 1);
	small_items(it);
	write_archive(dir, "small_zip64.zip", it, 11, 1, 0, 1);
	write_archive(dir, "empty.zip", it, 0, 0, 0, 0);
	write_archive(dir, "empty_zip64.zip", it, 0, 1, 0, 0);

	// more than 65534 entries: ZIP64 end records with plain entries
	many = (t_item *)calloc(70000, sizeof(t_item));
	if (!many) abort();
	for (i = 0; i < 70000; i++) {
		snprintf(name, sizeof(name), "f%05u.txt", (unsigned)i);
		item(&many[i], name, K_PAT, (unsigned)i, i % 4, (time_t)(1700000000 + (long)i * 61));
	}
	write_archive(dir, "many.zip", many, 70000, 0, 0, 0);
	free(many);

	// random archives: duplicate and UTF-8 names, odd sizes, random chunk sizes, short reads, some forced ZIP64
	for (k = 0; k < 16; k++) {
		size_t count = 1 + rnd_below(25);
		char file[32];
		for (i = 0; i < count; i++) {
			unsigned num = (unsigned)rnd_below(6);
			uint64_t r = rnd() % 10, size;
			snprintf(name, sizeof(name), pool[rnd_below(sizeof(pool) / sizeof(pool[0]))], num);
			size = r < 2 ? 0 : r < 8 ? rnd_below(70000) : rnd_below(600000);
			item(&it[i], name, (rnd() % 7 == 0) ? K_ZERO : K_PAT, (unsigned)rnd_below(1000), size,
			     (time_t)(315000000 + (long long)rnd_below(1500000000)));
		}
		snprintf(file, sizeof(file), "random_%02u.zip", (unsigned)k);
		write_archive(dir, file, it, count, rnd_below(3) == 0, rnd_below(2) ? 0 : 1 + rnd_below(300000),
		              (int)rnd_below(2));
	}

	if (big) {
		item(&it[0], "hello.txt", K_PAT, 1, 13, (time_t)1796602320);
		item(&it[1], "edge.bin", K_SPARSE, 2, 0xFFFFFFFFull, (time_t)1796602322);        // ZIP64 by size, exactly
		item(&it[2], "after.txt", K_PAT, 3, 1000, (time_t)1796602324);                  // ZIP64 by offset
		item(&it[3], "big.bin", K_SPARSE, 4, 0x100000000ull + 4097u, (time_t)1796602326); // > 4 GB
		item(&it[4], "tail.txt", K_PAT, 5, 5, (time_t)1796602328);
		write_archive(dir, "big.zip", it, 5, 0, 0, 0);
		item(&it[0], "a.txt", K_PAT, 6, 100, (time_t)1796602320);
		item(&it[1], "almost.bin", K_SPARSE, 7, 0xFFFFFFFEull, (time_t)1796602322);     // plain entry, the last one
		item(&it[2], "b.txt", K_PAT, 8, 100, (time_t)1796602324);                       // ZIP64 by offset
		item(&it[3], "c.txt", K_PAT, 9, 0, (time_t)1796602326);
		write_archive(dir, "big2.zip", it, 4, 0, 0, 0);
	}
}

// Thousands of random archives in memory: exact size and a full structural check of each
static void random_memory_archives(unsigned cases)
{
	unsigned it, bad = 0;
	t_item items[40];
	pb_zip_entry e[40];
	char names[40][48];
	for (it = 0; it < cases; it++) {
		size_t count = rnd_below(41), i;
		t_ctx c;
		pb_zip_io io;
		uint64_t total;
		int rc, v, forced = (int)(rnd() & 1);
		for (i = 0; i < count; i++) {
			uint64_t r = rnd() % 20;
			snprintf(names[i], sizeof(names[i]), "%s%u_%u%s", (r & 1) ? "\xc3\xa9t\xc3\xa9 " : "IMG_", it, (unsigned)i,
			         (r & 2) ? ".JPG" : ".mov");
			items[i].name = names[i];
			items[i].kind = (r == 7) ? K_ZERO : K_PAT;
			items[i].seed = (unsigned)rnd_below(100000);
			items[i].size = r < 4 ? 0 : r < 17 ? rnd_below(3000) : rnd_below(400000);
			items[i].mtime = (time_t)rnd_below(4500000000ULL);
			e[i].name = names[i];
			e[i].size = items[i].size;
			e[i].mtime = items[i].mtime;
		}
		memset(&c, 0, sizeof(c));
		c.items = items;
		c.short_reads = (int)(rnd() & 1);
		c.open_index = -1;
		memset(&io, 0, sizeof(io));
		io.open = t_open;
		io.read = t_read;
		io.close = t_close;
		io.emit = t_emit_mem;
		io.ctx = &c;
		io.chunk = rnd_below(3) ? 0 : 1 + rnd_below(70000);
		pb_zip_force_zip64 = forced;
		total = pb_zip_total_size(e, count);
		rc = pb_zip_stream(e, count, &io);
		pb_zip_force_zip64 = 0;
		v = rc == 0 ? pb_selftest_zip_verify(c.mem, c.mem_len, count) : 99;
		if (rc != 0 || c.emitted != total || c.mem_len != total || v != 0 || c.bad) {
			if (!bad) {
				printf("test_main: random archive %u: rc %d, emitted %llu, total %llu, verify %d\n", it, rc,
				       (unsigned long long)c.emitted, (unsigned long long)total, v);
			}
			bad++;
		}
		free(c.mem);
	}
	printf("test_main: %u random in-memory archives, %u bad\n", cases, bad);
	T_CHECK(bad == 0);
}

// Large layouts without data: total sizes from pb_zip_total_size must follow the documented record sizes
static void large_layouts(void)
{
	pb_zip_entry e[3];
	e[0].name = "x";
	e[0].mtime = 0;
	e[1].name = "yy";
	e[1].mtime = 0;
	e[2].name = "z";
	e[2].mtime = 0;
	// x: plain, but it ends past 4 GB; yy: ZIP64 by offset (local 61, descriptor 24, central 46 + 2 + 9 + 28)
	e[0].size = 0xFFFFFFFFull - 46;
	e[1].size = 7;
	T_CHECK(pb_zip_total_size(e, 2) == (40 + e[0].size + 16) + (61 + 7 + 24) + 56 + 85 + 76 + 22);
	// x: 5 GB (ZIP64 by size, its offset fits: central 46 + 1 + 9 + 20); yy and z: ZIP64 by offset
	e[0].size = 5ull << 30;
	e[1].size = 1;
	e[2].size = 0;
	T_CHECK(pb_zip_total_size(e, 3) ==
	        (60 + e[0].size + 24) + (61 + 1 + 24) + (60 + 0 + 24) + 76 + 85 + 84 + 76 + 22);
}

int main(int argc, char **argv)
{
	const char *dir = argc > 1 ? argv[1] : "out";
	int big = argc > 2 && strcmp(argv[2], "--big") == 0;
	unsigned fuzz_bad = 0;
	time_t t0 = time(NULL);

	setvbuf(stdout, NULL, _IOLBF, 0);
	tzset();
	if (pb_selftest() != 0) failures++;
	pb_selftest_http_fuzz(200000, &fuzz_bad);
	printf("test_main: parser fuzz: 200000 cases, %u bad\n", fuzz_bad);
	T_CHECK(fuzz_bad == 0);
	fuzz_helpers(100000);
	crc_cross_check();
	large_layouts();
	random_memory_archives(3000);
	write_archives(dir, big);
	printf("test_main: %s (%ld s)\n", failures ? "FAILED" : "all passed", (long)(time(NULL) - t0));
	return failures ? 1 : 0;
}
