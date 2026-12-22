// pb_selftest.c: in-memory checks of the portable C core (pb_http, pb_zip). See pb_selftest.h.
// Runs on the phone (`PhotoBeam --selftest`) and on Linux (tests/host). Memory only: no files, no network.
// Parse buffers are malloc'd at their exact length so address sanitizers on the host catch any read past len.
#include "pb_selftest.h"

#include "pb_http.h"
#include "pb_zip.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern int pb_zip_force_zip64;   // test knob defined in pb_zip.c

// Also used by tests/host/test_main.c: parses a whole in-memory archive and checks every record against the
// layout pb_zip promises (contiguous entries from offset 0, descriptors, CRCs of the data, ZIP64 records only
// where needed). expect_count is SIZE_MAX to skip the count check. Returns 0, or a negative step number.
int pb_selftest_zip_verify(const unsigned char *zip, size_t len, size_t expect_count);

static int st_checks, st_failed;

static void st_check(int ok, int line, const char *what)
{
	st_checks++;
	if (!ok) {
		st_failed++;
		printf("pb_selftest: FAIL line %d: %s\n", line, what);
	}
}

#define ST_CHECK(cond) st_check((cond) ? 1 : 0, __LINE__, #cond)

static uint32_t st_rng = 0x2545F491u;

static uint32_t st_rand(void)   // xorshift32: the same sequence on every platform
{
	uint32_t x = st_rng;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	st_rng = x;
	return x;
}

// ---------------------------------------------------------------------------------------------------------------
// HTTP parsing

static pb_request st_req;
static char *st_pbuf;

// Parses s[0..n) from an exact-size heap copy (kept until the next call so the request's pointers stay valid)
static int st_parsen(const char *s, size_t n)
{
	free(st_pbuf);
	st_pbuf = (char *)malloc(n ? n : 1);
	if (!st_pbuf) return -1;
	memcpy(st_pbuf, s, n);
	return pb_http_parse(st_pbuf, n, &st_req);
}

static int st_parse(const char *s)
{
	return st_parsen(s, strlen(s));
}

static int st_streq(const char *a, const char *b)
{
	return a && b && strcmp(a, b) == 0;
}

static void st_http_cases(void)
{
	static const struct {
		const char *req;
		int status;
	} cases[] = {
		{ "GET / HTTP/1.1\r\nHost: a\r\n\r\n", 0 },
		{ "GET / HTTP/1.0\r\n\r\n", 0 },
		{ "GET / HTTP/1.1\nHost: a\n\n", 0 },
		{ "\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", 0 },
		{ "HEAD /x HTTP/1.1\r\nHost: a\r\n\r\n", 0 },
		{ "OPTIONS /x HTTP/1.1\r\nHost: a\r\n\r\n", 0 },
		{ "DELETE /x HTTP/1.1\r\nHost: a\r\n\r\n", 0 },
		{ "PUT /api/upload?name=a.jpg HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n", 0 },
		{ "GET /a..b/.../.x HTTP/1.0\r\n\r\n", 0 },
		{ "GET /%2e%2e.jpg HTTP/1.0\r\n\r\n", 0 },
		{ "GET / HTTP/1.1\r\nHost: a\r\nX: caf\xc3\xa9\r\n\r\n", 0 },
		{ "GET / HTTP/1.1\r\nHost: a\r\nX-Empty:\r\n\r\n", 0 },
		{ "GET / HTTP/1.1\r\n\r\n", 400 },                            // HTTP/1.1 without Host
		{ "GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n", 400 },      // two Hosts
		{ "GET /a/../b HTTP/1.0\r\n\r\n", 400 },
		{ "GET /.. HTTP/1.0\r\n\r\n", 400 },
		{ "GET /..?x=1 HTTP/1.0\r\n\r\n", 400 },
		{ "GET /a/%2e%2E/b HTTP/1.0\r\n\r\n", 400 },
		{ "GET /a/.%2e HTTP/1.0\r\n\r\n", 400 },
		{ "GET /%2e%2e%2fetc%2fpasswd HTTP/1.0\r\n\r\n", 400 },
		{ "GET /static/..%2f..%2fx HTTP/1.0\r\n\r\n", 400 },
		{ "GET /a%00b HTTP/1.0\r\n\r\n", 400 },
		{ "GET /a%0d%0aSet-Cookie:%20x HTTP/1.0\r\n\r\n", 400 },
		{ "GET /a%zz HTTP/1.0\r\n\r\n", 400 },
		{ "GET /a%4 HTTP/1.0\r\n\r\n", 400 },
		{ "GET /a% HTTP/1.0\r\n\r\n", 400 },
		{ "GET a HTTP/1.0\r\n\r\n", 400 },
		{ "GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n", 400 },
		{ "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n", 400 },
		{ "GET /a\x7f HTTP/1.0\r\n\r\n", 400 },
		{ "GET / HTTP/2.0\r\n\r\n", 505 },
		{ "GET / HTTP/0.9\r\n\r\n", 505 },
		{ "GET / HTTP/1.1x\r\nHost: a\r\n\r\n", 400 },
		{ "GET / http/1.1\r\nHost: a\r\n\r\n", 400 },
		{ "GET / HTTP/1\r\n\r\n", 400 },
		{ "GET /\r\n\r\n", 400 },
		{ "GET\r\n\r\n", 400 },
		{ "GET  / HTTP/1.1\r\nHost: a\r\n\r\n", 400 },
		{ "GET / HTTP/1.1 \r\nHost: a\r\n\r\n", 400 },
		{ " GET / HTTP/1.1\r\nHost: a\r\n\r\n", 400 },
		{ "G@T / HTTP/1.1\r\nHost: a\r\n\r\n", 400 },
		{ "get / HTTP/1.1\r\nHost: a\r\n\r\n", 501 },
		{ "PATCH / HTTP/1.1\r\nHost: a\r\n\r\n", 501 },
		{ "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n", 501 },
		{ "VERYLONGMETHOD / HTTP/1.1\r\nHost: a\r\n\r\n", 501 },
		{ "GET / HTTP/1.1\r\nHost: a\r\n Folded: x\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\tmore\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\n Host: a\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHost : a\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHost: a\r\nNoColon\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHost: a\r\n: empty\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHo st: a\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHost: a\rX-Injected: y\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\rHost: a\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHost: a\r\nX: a\x01" "b\r\n\r\n", 400 },
		{ "GET / HTTP/1.1\r\nHost: a\r\nX: a\x7f\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\ncontent-length: 005\r\n\r\n", 0 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 5\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5 5\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0x10\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1234567890123456789\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", 400 },
		{ "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n", 0 },
		{ "GET / HTTP/1.1\r\nHost: a\r\n\r\nX", 400 },                // bytes after the blank line
		{ "GET / HTTP/1.1\r\nHost: a\r\n", 400 },                     // no blank line
		{ "GET / HTTP/1.1\r\nHost: a", 400 },
		{ "", 400 },
		{ "\r\n\r\n", 400 },
		{ "\n", 400 },
		{ "\r", 400 },
	};
	size_t i;
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int got = st_parse(cases[i].req);
		st_checks++;
		if (got != cases[i].status) {
			st_failed++;
			printf("pb_selftest: FAIL parse case %u: got %d, want %d\n", (unsigned)i, got, cases[i].status);
		}
	}

	// An embedded NUL in the header block
	ST_CHECK(st_parsen("GET /a\0b HTTP/1.0\r\n\r\n", 21) == 400);
	ST_CHECK(st_parsen("GET / HTTP/1.1\r\nHost: a\0\r\n\r\n", 28) == 400);
	ST_CHECK(pb_http_parse(NULL, 10, &st_req) == 400);
	ST_CHECK(pb_http_parse(st_pbuf, 0, &st_req) == 400);
	ST_CHECK(pb_http_parse(st_pbuf, 1, NULL) == 400);
}

static void st_http_fields(void)
{
	static const char *const r1 =
	    "GET /api/original/AB%20C%2Fd?inline=1&x=%41 HTTP/1.1\r\n"
	    "Host: 192.168.1.20\r\n"
	    "connection: Keep-Alive\r\n"
	    "X-Pad: \t v  w \t\r\n"
	    "Range: bytes=0-\r\n"
	    "\r\n";
	char big[PB_HTTP_MAX_TARGET + 64];
	char many[4096];
	size_t n;
	int i;

	ST_CHECK(st_parse(r1) == 0);
	ST_CHECK(st_streq(st_req.method, "GET"));
	ST_CHECK(st_streq(st_req.target, "/api/original/AB%20C%2Fd?inline=1&x=%41"));
	ST_CHECK(st_streq(st_req.path, "/api/original/AB C/d"));
	ST_CHECK(st_streq(st_req.query, "inline=1&x=%41"));
	ST_CHECK(st_req.minor == 1);
	ST_CHECK(st_req.keep_alive == 1);
	ST_CHECK(st_req.chunked == 0);
	ST_CHECK(st_req.content_length == -1);
	ST_CHECK(st_req.nheaders == 4);
	ST_CHECK(st_streq(pb_http_header(&st_req, "HOST"), "192.168.1.20"));
	ST_CHECK(st_streq(pb_http_header(&st_req, "x-pad"), "v  w"));
	ST_CHECK(st_streq(pb_http_header(&st_req, "range"), "bytes=0-"));
	ST_CHECK(pb_http_header(&st_req, "Cookie") == NULL);
	ST_CHECK(pb_http_header(&st_req, "Hos") == NULL);
	ST_CHECK(pb_http_header(NULL, "Host") == NULL);

	ST_CHECK(st_parse("GET / HTTP/1.0\r\n\r\n") == 0);
	ST_CHECK(st_streq(st_req.path, "/") && st_streq(st_req.query, "") && st_req.minor == 0);
	ST_CHECK(st_parse("GET /x? HTTP/1.0\r\n\r\n") == 0 && st_streq(st_req.query, "") && st_streq(st_req.path, "/x"));
	ST_CHECK(st_parse("GET /a+b HTTP/1.0\r\n\r\n") == 0 && st_streq(st_req.path, "/a+b"));
	ST_CHECK(st_parse("GET /caf%C3%A9 HTTP/1.0\r\n\r\n") == 0 && st_streq(st_req.path, "/caf\xc3\xa9"));
	ST_CHECK(st_parse("GET / HTTP/1.9\r\nHost: a\r\n\r\n") == 0 && st_req.minor == 1);

	// keep-alive rules
	ST_CHECK(st_parse("GET / HTTP/1.1\r\nHost: a\r\n\r\n") == 0 && st_req.keep_alive == 1);
	ST_CHECK(st_parse("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n") == 0 && st_req.keep_alive == 0);
	ST_CHECK(st_parse("GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, CLOSE\r\n\r\n") == 0 &&
	         st_req.keep_alive == 0);
	ST_CHECK(st_parse("GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n") == 0 &&
	         st_req.keep_alive == 0);
	ST_CHECK(st_parse("GET / HTTP/1.1\r\nHost: a\r\nConnection: closed\r\n\r\n") == 0 && st_req.keep_alive == 1);
	ST_CHECK(st_parse("GET / HTTP/1.0\r\n\r\n") == 0 && st_req.keep_alive == 0);
	ST_CHECK(st_parse("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n") == 0 && st_req.keep_alive == 1);
	ST_CHECK(st_parse("GET / HTTP/1.0\r\nConnection: Keep-Alive \r\n\r\n") == 0 && st_req.keep_alive == 1);
	ST_CHECK(st_parse("GET / HTTP/1.0\r\nConnection: x, keep-alive,y\r\n\r\n") == 0 && st_req.keep_alive == 1);
	ST_CHECK(st_parse("GET / HTTP/1.0\r\nConnection: keep-alive, close\r\n\r\n") == 0 && st_req.keep_alive == 0);
	ST_CHECK(st_parse("GET / HTTP/1.0\r\nConnection: keep-alive-x\r\n\r\n") == 0 && st_req.keep_alive == 0);

	// bodies
	ST_CHECK(st_parse("POST /api/zip HTTP/1.1\r\nHost: a\r\nContent-Length:  7 \r\n\r\n") == 0 &&
	         st_req.content_length == 7 && st_req.keep_alive == 1);
	ST_CHECK(st_parse("PUT /u HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999999999999\r\n\r\n") == 0 &&
	         st_req.content_length == 999999999999999999LL);
	ST_CHECK(st_parse("PUT /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n") == 0 &&
	         st_req.chunked == 1 && st_req.keep_alive == 0 && st_req.content_length == -1);
	ST_CHECK(st_parse("PUT /u HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n") == 0 &&
	         st_req.chunked == 1 && st_req.keep_alive == 0);

	// 414: a target one byte too long; 4096 is fine
	memcpy(big, "GET /", 5);
	memset(big + 5, 'a', PB_HTTP_MAX_TARGET - 1);
	strcpy(big + 4 + PB_HTTP_MAX_TARGET, " HTTP/1.0\r\n\r\n");
	ST_CHECK(st_parse(big) == 0 && strlen(st_req.path) == PB_HTTP_MAX_TARGET);
	memcpy(big, "GET /", 5);
	memset(big + 5, 'a', PB_HTTP_MAX_TARGET);
	strcpy(big + 5 + PB_HTTP_MAX_TARGET, " HTTP/1.0\r\n\r\n");
	ST_CHECK(st_parse(big) == 414);

	// 431: 48 headers are fine, 49 are not; a block past 16 KB is 431 too
	n = 0;
	n += (size_t)sprintf(many + n, "GET / HTTP/1.0\r\n");
	for (i = 0; i < PB_HTTP_MAX_HEADERS; i++) n += (size_t)sprintf(many + n, "X-%d: %d\r\n", i, i);
	strcpy(many + n, "\r\n");
	ST_CHECK(st_parse(many) == 0 && st_req.nheaders == PB_HTTP_MAX_HEADERS);
	ST_CHECK(st_streq(pb_http_header(&st_req, "x-47"), "47"));
	n += (size_t)sprintf(many + n, "X-%d: %d\r\n", i, i);
	strcpy(many + n, "\r\n");
	ST_CHECK(st_parse(many) == 431);
	{
		size_t blen = PB_HTTP_MAX_HEAD + 100;
		char *b = (char *)malloc(blen + 1);
		if (b) {
			memset(b, 'v', blen);
			memcpy(b, "GET / HTTP/1.0\r\nX: ", 19);
			memcpy(b + blen - 4, "\r\n\r\n", 4);
			b[blen] = '\0';
			ST_CHECK(st_parsen(b, blen) == 431);
			ST_CHECK(pb_http_head_end(b, blen) == blen);
			free(b);
		}
	}
}

static void st_head_end(void)
{
	const char *a = "GET / HTTP/1.1\r\nHost: a\r\n\r\nBODY";
	ST_CHECK(pb_http_head_end(a, strlen(a)) == strlen(a) - 4);
	ST_CHECK(pb_http_head_end(a, strlen(a) - 5) == 0);
	ST_CHECK(pb_http_head_end(a, strlen(a) - 4) == strlen(a) - 4);
	ST_CHECK(pb_http_head_end("GET /\n\nX", 8) == 7);
	ST_CHECK(pb_http_head_end("GET /\n\r\nX", 9) == 8);
	ST_CHECK(pb_http_head_end("\r\n\r\nGET", 7) == 0);
	ST_CHECK(pb_http_head_end("\r\nGET / HTTP/1.0\r\n\r\n", 20) == 20);
	ST_CHECK(pb_http_head_end("", 0) == 0);
	ST_CHECK(pb_http_head_end(NULL, 5) == 0);
	ST_CHECK(pb_http_head_end("ab\r\n", 4) == 0);
	ST_CHECK(pb_http_head_end("ab\r\n\r", 5) == 0);
}

static void st_query_decode(void)
{
	char out[32], s[64];
	ST_CHECK(pb_http_query("a=1&b=x%20y", "b", out, sizeof(out)) == 3 && st_streq(out, "x y"));
	ST_CHECK(pb_http_query("a=1&b=x%20y", "a", out, sizeof(out)) == 1 && st_streq(out, "1"));
	ST_CHECK(pb_http_query("name=IMG+0001.JPG", "name", out, sizeof(out)) == 12 && st_streq(out, "IMG 0001.JPG"));
	ST_CHECK(pb_http_query("ab=1&a=2", "a", out, sizeof(out)) == 1 && st_streq(out, "2"));
	ST_CHECK(pb_http_query("a=1&a=2", "a", out, sizeof(out)) == 1 && st_streq(out, "1"));
	ST_CHECK(pb_http_query("x=1&flag&y=2", "flag", out, sizeof(out)) == 0 && st_streq(out, ""));
	ST_CHECK(pb_http_query("x=&y=2", "x", out, sizeof(out)) == 0);
	ST_CHECK(pb_http_query("na%6De=v", "name", out, sizeof(out)) == 1 && st_streq(out, "v"));
	ST_CHECK(pb_http_query("my+key=v", "my key", out, sizeof(out)) == 1);
	ST_CHECK(pb_http_query("ids=A,B%2CC", "ids", out, sizeof(out)) == 5 && st_streq(out, "A,B,C"));
	ST_CHECK(pb_http_query("a=%E6%97%A5", "a", out, sizeof(out)) == 3 && st_streq(out, "\xe6\x97\xa5"));
	ST_CHECK(pb_http_query("a=1", "b", out, sizeof(out)) == -1 && out[0] == '\0');
	ST_CHECK(pb_http_query("", "a", out, sizeof(out)) == -1);
	ST_CHECK(pb_http_query("a=%zz", "a", out, sizeof(out)) == -1 && out[0] == '\0');
	ST_CHECK(pb_http_query("a=%4", "a", out, sizeof(out)) == -1);
	ST_CHECK(pb_http_query("a=%00", "a", out, sizeof(out)) == -1);
	ST_CHECK(pb_http_query("a=12345", "a", out, 6) == 5);
	ST_CHECK(pb_http_query("a=123456", "a", out, 6) == -1 && out[0] == '\0');
	ST_CHECK(pb_http_query("a=1", "a", out, 0) == -1);
	ST_CHECK(pb_http_query(NULL, "a", out, sizeof(out)) == -1);
	ST_CHECK(pb_http_query("a=1", NULL, out, sizeof(out)) == -1);

	strcpy(s, "%41%62%2f+x");
	ST_CHECK(pb_http_url_decode(s) == 5 && st_streq(s, "Ab/+x"));
	strcpy(s, "plain");
	ST_CHECK(pb_http_url_decode(s) == 5 && st_streq(s, "plain"));
	strcpy(s, "%C3%A9");
	ST_CHECK(pb_http_url_decode(s) == 2 && st_streq(s, "\xc3\xa9"));
	strcpy(s, "a%4");
	ST_CHECK(pb_http_url_decode(s) == -1);
	strcpy(s, "a%");
	ST_CHECK(pb_http_url_decode(s) == -1);
	strcpy(s, "%G1");
	ST_CHECK(pb_http_url_decode(s) == -1);
	strcpy(s, "x%00y");
	ST_CHECK(pb_http_url_decode(s) == -1);
	strcpy(s, "");
	ST_CHECK(pb_http_url_decode(s) == 0);
	ST_CHECK(pb_http_url_decode(NULL) == -1);
}

static int st_range(const char *v, long long size, int want, long long ws, long long we)
{
	long long s = -7, e = -7;
	int r = pb_http_range(v, size, &s, &e);
	if (r != want) return 0;
	if (r == 1) return s == ws && e == we;
	return 1;
}

static void st_ranges(void)
{
	const long long five_gb = 5LL * 1024 * 1024 * 1024;
	ST_CHECK(st_range("bytes=0-499", 1000, 1, 0, 499));
	ST_CHECK(st_range("bytes=500-", 1000, 1, 500, 999));
	ST_CHECK(st_range("bytes=-200", 1000, 1, 800, 999));
	ST_CHECK(st_range("bytes=-2000", 1000, 1, 0, 999));
	ST_CHECK(st_range("bytes=0-5000", 1000, 1, 0, 999));
	ST_CHECK(st_range("bytes=999-999", 1000, 1, 999, 999));
	ST_CHECK(st_range("bytes=0-0", 1, 1, 0, 0));
	ST_CHECK(st_range("Bytes=0-1", 1000, 1, 0, 1));
	ST_CHECK(st_range(" bytes = 1 - 2 ", 1000, 1, 1, 2));
	ST_CHECK(st_range("bytes=0-99999999999999999999999", 1000, 1, 0, 999));
	ST_CHECK(st_range("bytes=4294967296-", five_gb, 1, 4294967296LL, five_gb - 1));
	ST_CHECK(st_range("bytes=-1", five_gb, 1, five_gb - 1, five_gb - 1));
	ST_CHECK(st_range("bytes=1000-", 1000, -1, 0, 0));
	ST_CHECK(st_range("bytes=1000-1001", 1000, -1, 0, 0));
	ST_CHECK(st_range("bytes=-0", 1000, -1, 0, 0));
	ST_CHECK(st_range("bytes=0-", 0, -1, 0, 0));
	ST_CHECK(st_range("bytes=-5", 0, -1, 0, 0));
	ST_CHECK(st_range("bytes=99999999999999999999999-", 1000, -1, 0, 0));
	ST_CHECK(st_range("bytes=5-1", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=0-1,5-6", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=0-1,", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=abc", 1000, 0, 0, 0));
	ST_CHECK(st_range("items=0-1", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes 0-1", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=-", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=1-2x", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=--1", 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=+1-2", 1000, 0, 0, 0));
	ST_CHECK(st_range("byte", 1000, 0, 0, 0));
	ST_CHECK(st_range("", 1000, 0, 0, 0));
	ST_CHECK(st_range(NULL, 1000, 0, 0, 0));
	ST_CHECK(st_range("bytes=0-1", -1, 0, 0, 0));
}

static void st_misc(void)
{
	char d[32], j[64], f[160], big[300];
	int i;

	pb_http_date(0, d);
	ST_CHECK(st_streq(d, "Thu, 01 Jan 1970 00:00:00 GMT"));
	pb_http_date((time_t)784111777, d);
	ST_CHECK(st_streq(d, "Sun, 06 Nov 1994 08:49:37 GMT"));
	pb_http_date((time_t)951782400, d);
	ST_CHECK(st_streq(d, "Tue, 29 Feb 2000 00:00:00 GMT"));
	pb_http_date((time_t)1796602320, d);
	ST_CHECK(st_streq(d, "Mon, 07 Dec 2026 00:12:00 GMT"));
	pb_http_date((time_t)2147483647, d);
	ST_CHECK(st_streq(d, "Tue, 19 Jan 2038 03:14:07 GMT"));
	pb_http_date((time_t)-5, d);
	ST_CHECK(st_streq(d, "Thu, 01 Jan 1970 00:00:00 GMT"));

	ST_CHECK(st_streq(pb_http_mime("jpg"), "image/jpeg"));
	ST_CHECK(st_streq(pb_http_mime("JPEG"), "image/jpeg"));
	ST_CHECK(st_streq(pb_http_mime("MOV"), "video/quicktime"));
	ST_CHECK(st_streq(pb_http_mime("mp4"), "video/mp4"));
	ST_CHECK(st_streq(pb_http_mime("Png"), "image/png"));
	ST_CHECK(st_streq(pb_http_mime("html"), "text/html; charset=utf-8"));
	ST_CHECK(st_streq(pb_http_mime("js"), "application/javascript; charset=utf-8"));
	ST_CHECK(st_streq(pb_http_mime("woff2"), "font/woff2"));
	ST_CHECK(st_streq(pb_http_mime("jpgx"), "application/octet-stream"));
	ST_CHECK(st_streq(pb_http_mime(""), "application/octet-stream"));
	ST_CHECK(st_streq(pb_http_mime(NULL), "application/octet-stream"));

	ST_CHECK(st_streq(pb_http_reason(200), "OK"));
	ST_CHECK(st_streq(pb_http_reason(206), "Partial Content"));
	ST_CHECK(st_streq(pb_http_reason(404), "Not Found"));
	ST_CHECK(st_streq(pb_http_reason(416), "Range Not Satisfiable"));
	ST_CHECK(st_streq(pb_http_reason(421), "Misdirected Request"));
	ST_CHECK(st_streq(pb_http_reason(431), "Request Header Fields Too Large"));
	ST_CHECK(st_streq(pb_http_reason(507), "Insufficient Storage"));
	ST_CHECK(st_streq(pb_http_reason(999), "Unknown"));

	ST_CHECK(pb_http_json_escape("a\"b\\c", j, sizeof(j)) == 7 && st_streq(j, "a\\\"b\\\\c"));
	ST_CHECK(pb_http_json_escape("x\ny\x01\x1f", j, sizeof(j)) == 20 && st_streq(j, "x\\u000ay\\u0001\\u001f"));
	ST_CHECK(pb_http_json_escape("Taylor's iPhone \xe2\x80\x94 \xf0\x9f\x93\xb7", j, sizeof(j)) == 24 &&
	         st_streq(j, "Taylor's iPhone \xe2\x80\x94 \xf0\x9f\x93\xb7"));
	ST_CHECK(pb_http_json_escape("a\xff" "b\xc3", j, sizeof(j)) == 14 && st_streq(j, "a\\ufffdb\\ufffd"));
	ST_CHECK(pb_http_json_escape("\xed\xa0\x80", j, sizeof(j)) == 18);   // a UTF-16 surrogate is not UTF-8
	ST_CHECK(pb_http_json_escape("\xc0\xaf", j, sizeof(j)) == 12);       // overlong '/'
	ST_CHECK(pb_http_json_escape("", j, sizeof(j)) == 0 && j[0] == '\0');
	ST_CHECK(pb_http_json_escape(NULL, j, sizeof(j)) == 0);
	ST_CHECK(pb_http_json_escape("abcd", j, 5) == 4);
	ST_CHECK(pb_http_json_escape("abcde", j, 5) == -1 && j[0] == '\0');
	ST_CHECK(pb_http_json_escape("\"", j, 3) == 2 && pb_http_json_escape("\"", j, 2) == -1);
	ST_CHECK(pb_http_json_escape("a", j, 0) == -1);

	pb_http_safe_filename("IMG_0001.JPG", f, sizeof(f));
	ST_CHECK(st_streq(f, "IMG_0001.JPG"));
	pb_http_safe_filename("iPhone Photos 2026-12-07", f, sizeof(f));
	ST_CHECK(st_streq(f, "iPhone Photos 2026-12-07"));
	pb_http_safe_filename("Taylor's (best), v2.zip", f, sizeof(f));
	ST_CHECK(st_streq(f, "Taylor's (best), v2.zip"));
	pb_http_safe_filename("../../etc/passwd", f, sizeof(f));
	ST_CHECK(st_streq(f, "_.._etc_passwd"));
	pb_http_safe_filename("a:b*c?d\"e<f>g|h\\i/j\r\n.jpg", f, sizeof(f));
	ST_CHECK(st_streq(f, "a_b_c_d_e_f_g_h_i_j__.jpg"));
	pb_http_safe_filename("  ..hidden. . ", f, sizeof(f));
	ST_CHECK(st_streq(f, "hidden"));
	pb_http_safe_filename("Caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac.MOV", f, sizeof(f));
	ST_CHECK(st_streq(f, "Caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac.MOV"));
	pb_http_safe_filename("IMG_\xe2\x80\xaegpj.exe", f, sizeof(f));   // right-to-left override
	ST_CHECK(st_streq(f, "IMG__gpj.exe"));
	pb_http_safe_filename("a\xe2\x80\x8b" "b\xef\xbb\xbf" "c", f, sizeof(f));   // zero width space, BOM
	ST_CHECK(st_streq(f, "a_b_c"));
	pb_http_safe_filename("bad\xff\xfe.jpg", f, sizeof(f));
	ST_CHECK(st_streq(f, "bad__.jpg"));
	pb_http_safe_filename("", f, sizeof(f));
	ST_CHECK(st_streq(f, "file"));
	pb_http_safe_filename("...", f, sizeof(f));
	ST_CHECK(st_streq(f, "file"));
	pb_http_safe_filename(NULL, f, sizeof(f));
	ST_CHECK(st_streq(f, "file"));
	pb_http_safe_filename("", f, 3);
	ST_CHECK(st_streq(f, "fi"));
	pb_http_safe_filename("abcdef", f, 4);
	ST_CHECK(st_streq(f, "abc"));
	memset(big, 'a', 200);
	big[200] = '\0';
	pb_http_safe_filename(big, f, sizeof(f));
	ST_CHECK(strlen(f) == 120);
	memset(big, 'a', 119);
	memcpy(big + 119, "\xc3\xa9", 3);   // the two-byte letter would end at byte 121: dropped whole
	pb_http_safe_filename(big, f, sizeof(f));
	ST_CHECK(strlen(f) == 119 && f[118] == 'a');
	for (i = 0; i < 60; i++) memcpy(big + i * 3, "\xe6\x97\xa5", 3);
	big[180] = '\0';
	pb_http_safe_filename(big, f, sizeof(f));
	ST_CHECK(strlen(f) == 120 && (unsigned char)f[117] == 0xe6);
}

// Random mutations of real requests: the parser must never misbehave (sanitizers watch the host run), and a
// request it accepts must satisfy every promise in pb_http.h.
static int st_ptr_in(const void *p, const char *b, size_t n)
{
	uintptr_t x = (uintptr_t)p, s = (uintptr_t)b;
	return x >= s && x <= s + n;
}

static int st_request_ok(const pb_request *r, const char *b, size_t n)
{
	int i;
	const char *p;
	if (r->path != r->pathbuf || r->path[0] != '/') return 0;
	if (!st_ptr_in(r->target, b, n) || !st_ptr_in(r->query, b, n)) return 0;
	if (strlen(r->target) > PB_HTTP_MAX_TARGET || r->target[0] != '/') return 0;
	if (r->minor < 0 || r->minor > 1 || (r->keep_alive & ~1) || (r->chunked & ~1)) return 0;
	if (r->nheaders < 0 || r->nheaders > PB_HTTP_MAX_HEADERS) return 0;
	if (strcmp(r->method, "GET") && strcmp(r->method, "HEAD") && strcmp(r->method, "POST") &&
	    strcmp(r->method, "PUT") && strcmp(r->method, "OPTIONS") && strcmp(r->method, "DELETE")) {
		return 0;
	}
	for (p = r->path; *p; p++) {
		if ((unsigned char)*p < 0x20 || *p == 0x7F) return 0;
		if (p[0] == '/' && p[1] == '.' && p[2] == '.' && (p[3] == '/' || p[3] == '\0')) return 0;
	}
	for (i = 0; i < r->nheaders; i++) {
		const char *v = r->headers[i].value;
		if (!st_ptr_in(r->headers[i].name, b, n) || !st_ptr_in(v, b, n) || !r->headers[i].name[0]) return 0;
		if (*v == ' ' || *v == '\t' || strchr(v, '\r') || strchr(v, '\n')) return 0;
	}
	if (r->content_length < -1) return 0;
	return 1;
}

void pb_selftest_http_fuzz(unsigned iterations, unsigned *bad_out);
void pb_selftest_http_fuzz(unsigned iterations, unsigned *bad_out)
{
	static const char *const seeds[] = {
		"GET /api/original/0A1B2C3D-0000-1111-2222-333344445555?inline=1 HTTP/1.1\r\nHost: 192.168.1.20\r\n"
		"Range: bytes=0-\r\nConnection: keep-alive\r\nCookie: pb_token=abc\r\n\r\n",
		"POST /api/zip HTTP/1.0\r\nContent-Length: 12\r\nOrigin: http://192.168.1.20\r\n"
		"Content-Type: application/x-www-form-urlencoded\r\n\r\n",
		"PUT /api/upload?name=IMG%20(2).jpg HTTP/1.1\r\nHost: h.local:8080\r\nTransfer-Encoding: chunked\r\n"
		"X-PhotoBeam: 1\r\n\r\n",
		"GET /static/../%2e%2e/a%00?x HTTP/1.1\r\nHost: a\r\n\r\n",
	};
	static const char interesting[] = { '\r', '\n', ' ', '\t', ':', '%', '.', '/', '?', ',', '\0', 0x7F, '0', 'a' };
	char work[600];
	unsigned it, bad = 0;

	for (it = 0; it < iterations; it++) {
		const char *seed = seeds[st_rand() % (sizeof(seeds) / sizeof(seeds[0]))];
		size_t n = strlen(seed), head, k, muts = 1 + st_rand() % 4;
		char *b;
		int status;
		memcpy(work, seed, n);
		for (k = 0; k < muts && n > 0; k++) {
			size_t at = st_rand() % n;
			char c = (st_rand() & 1) ? interesting[st_rand() % sizeof(interesting)] : (char)(st_rand() & 0xFF);
			switch (st_rand() % 4) {
			case 0:
				work[at] = c;
				break;
			case 1:
				if (n < sizeof(work) - 1) {
					memmove(work + at + 1, work + at, n - at);
					work[at] = c;
					n++;
				}
				break;
			case 2:
				memmove(work + at, work + at + 1, n - at - 1);
				n--;
				break;
			default:
				n = at + 1;
				break;
			}
		}
		if (it % 7 == 0) {   // pure noise now and then
			n = st_rand() % 64;
			for (k = 0; k < n; k++) work[k] = (char)(st_rand() & 0xFF);
		}

		head = pb_http_head_end(work, n);
		if (head > n) bad++;
		// the whole buffer (usually 400), then just the head as the server would pass it
		b = (char *)malloc(n ? n : 1);
		if (!b) continue;
		memcpy(b, work, n);
		status = pb_http_parse(b, n, &st_req);
		if (status == 0 ? !st_request_ok(&st_req, b, n) :
		    (status != 400 && status != 414 && status != 431 && status != 501 && status != 505)) {
			if (!bad) printf("pb_selftest: fuzz case %u (full) status %d\n", it, status);
			bad++;
		}
		free(b);
		if (head) {
			b = (char *)malloc(head);
			if (!b) continue;
			memcpy(b, work, head);
			status = pb_http_parse(b, head, &st_req);
			if (status == 0 ? !st_request_ok(&st_req, b, head) :
			    (status != 400 && status != 414 && status != 431 && status != 501 && status != 505)) {
				if (!bad) printf("pb_selftest: fuzz case %u (head) status %d\n", it, status);
				bad++;
			}
			free(b);
		}
	}
	if (bad_out) *bad_out = bad;
}

// ---------------------------------------------------------------------------------------------------------------
// ZIP

static uint16_t st_rd16(const unsigned char *p)
{
	return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t st_rd32(const unsigned char *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t st_rd64(const unsigned char *p)
{
	return (uint64_t)st_rd32(p) | ((uint64_t)st_rd32(p + 4) << 32);
}

int pb_selftest_zip_verify(const unsigned char *z, size_t n, size_t expect_count)
{
	const unsigned char *e;
	uint64_t count, cd_size, cd_off, next_local = 0, i;
	size_t cd_end, p;
	int have64 = 0, any64 = 0;

	if (!z || n < 22) return -1;
	e = z + n - 22;
	if (st_rd32(e) != 0x06054b50u || st_rd16(e + 20) != 0) return -2;
	if (st_rd16(e + 4) || st_rd16(e + 6) || st_rd16(e + 8) != st_rd16(e + 10)) return -3;
	count = st_rd16(e + 10);
	cd_size = st_rd32(e + 12);
	cd_off = st_rd32(e + 16);
	cd_end = n - 22;
	if (n >= 22 + 20 + 56 && st_rd32(z + n - 42) == 0x07064b50u) {
		const unsigned char *loc = z + n - 42, *r;
		uint64_t rec = st_rd64(loc + 8);
		if (st_rd32(loc + 4) != 0 || st_rd32(loc + 16) != 1) return -4;
		if (rec != (uint64_t)(n - 42 - 56)) return -5;
		r = z + (size_t)rec;
		if (st_rd32(r) != 0x06064b50u || st_rd64(r + 4) != 44 || st_rd16(r + 4 + 8) != (0x0300 | 45) ||
		    st_rd16(r + 14) != 45 || st_rd32(r + 16) || st_rd32(r + 20)) {
			return -6;
		}
		if (st_rd64(r + 24) != st_rd64(r + 32)) return -7;
		if ((count != 0xFFFF && count != st_rd64(r + 32)) || (cd_size != 0xFFFFFFFFu && cd_size != st_rd64(r + 40)) ||
		    (cd_off != 0xFFFFFFFFu && cd_off != st_rd64(r + 48))) {
			return -8;
		}
		count = st_rd64(r + 32);
		cd_size = st_rd64(r + 40);
		cd_off = st_rd64(r + 48);
		cd_end = (size_t)rec;
		have64 = 1;
	} else if (count == 0xFFFF || cd_size == 0xFFFFFFFFu || cd_off == 0xFFFFFFFFu) {
		return -9;
	}
	if (expect_count != SIZE_MAX && count != (uint64_t)expect_count) return -10;
	if (cd_off > cd_end || cd_size != cd_end - cd_off) return -11;

	p = (size_t)cd_off;
	for (i = 0; i < count; i++) {
		const unsigned char *c = z + p, *name, *x, *xe, *l;
		uint64_t csz, usz, loff, data, ddlen;
		uint32_t crc, ut = 0;
		size_t nl, xl, lnl, lxl;
		unsigned vneed, have_ut = 0;
		int z64 = 0;

		if (cd_end - p < 46) return -12;
		if (st_rd32(c) != 0x02014b50u) return -13;
		vneed = st_rd16(c + 6);
		crc = st_rd32(c + 16);
		csz = st_rd32(c + 20);
		usz = st_rd32(c + 24);
		nl = st_rd16(c + 28);
		xl = st_rd16(c + 30);
		loff = st_rd32(c + 42);
		if (st_rd16(c + 8) != 0x0808 || st_rd16(c + 10) != 0 || st_rd16(c + 32) != 0 || st_rd16(c + 34) != 0 ||
		    st_rd16(c + 36) != 0 || st_rd32(c + 38) != 0x81A40000u) {
			return -14;
		}
		if (cd_end - p - 46 < nl + xl) return -15;
		name = c + 46;
		x = name + nl;
		xe = x + xl;
		while (x < xe) {
			unsigned id, sz;
			const unsigned char *d, *de;
			if (xe - x < 4) return -16;
			id = st_rd16(x);
			sz = st_rd16(x + 2);
			if ((size_t)(xe - x - 4) < sz) return -16;
			d = x + 4;
			de = d + sz;
			if (id == 0x0001) {
				z64 = 1;
				if (usz == 0xFFFFFFFFu) {
					if (de - d < 8) return -17;
					usz = st_rd64(d);
					d += 8;
				}
				if (csz == 0xFFFFFFFFu) {
					if (de - d < 8) return -17;
					csz = st_rd64(d);
					d += 8;
				}
				if (loff == 0xFFFFFFFFu) {
					if (de - d < 8) return -17;
					loff = st_rd64(d);
					d += 8;
				}
				if (d != de) return -18;   // exactly the fields that are needed
			} else if (id == 0x5455) {
				if (sz != 5 || d[0] != 1) return -19;
				have_ut = 1;
				ut = st_rd32(d + 1);
			} else {
				return -19;
			}
			x = de;
		}
		if (!have_ut) return -20;
		if (vneed != (z64 ? 45u : 20u) || st_rd16(c + 4) != (0x0300 | vneed)) return -21;
		if (csz != usz) return -22;
		if (loff != next_local) return -23;
		if (z64) any64 = 1;

		if (loff > cd_off || cd_off - loff < 30) return -24;
		l = z + (size_t)loff;
		if (st_rd32(l) != 0x04034b50u || st_rd16(l + 4) != vneed || st_rd16(l + 6) != 0x0808 || st_rd16(l + 8) != 0 ||
		    st_rd16(l + 10) != st_rd16(c + 12) || st_rd16(l + 12) != st_rd16(c + 14) || st_rd32(l + 14) != 0) {
			return -25;
		}
		if (z64 ? (st_rd32(l + 18) != 0xFFFFFFFFu || st_rd32(l + 22) != 0xFFFFFFFFu) :
		          (st_rd32(l + 18) != 0 || st_rd32(l + 22) != 0)) {
			return -26;
		}
		lnl = st_rd16(l + 26);
		lxl = st_rd16(l + 28);
		if (lnl != nl || cd_off - loff - 30 < lnl + lxl || memcmp(l + 30, name, nl) != 0) return -27;
		if (lxl != (z64 ? 29u : 9u)) return -28;
		x = l + 30 + lnl;
		if (st_rd16(x) != 0x5455 || st_rd16(x + 2) != 5 || x[4] != 1 || st_rd32(x + 5) != ut) return -29;
		if (z64 && (st_rd16(x + 9) != 0x0001 || st_rd16(x + 11) != 16 || st_rd64(x + 13) != usz ||
		            st_rd64(x + 21) != usz)) {
			return -30;
		}
		data = loff + 30 + lnl + lxl;
		ddlen = z64 ? 24 : 16;
		if (cd_off - data < usz || cd_off - data - usz < ddlen) return -31;
		if (pb_crc32(0, z + (size_t)data, (size_t)usz) != crc) return -32;
		x = z + (size_t)(data + usz);
		if (st_rd32(x) != 0x08074b50u || st_rd32(x + 4) != crc) return -33;
		if (z64 ? (st_rd64(x + 8) != usz || st_rd64(x + 16) != usz) :
		          (st_rd32(x + 8) != usz || st_rd32(x + 12) != usz)) {
			return -34;
		}
		next_local = data + usz + ddlen;
		p += 46 + nl + xl;
	}
	if (p != cd_end) return -35;
	if (next_local != cd_off) return -36;
	if (any64 && !have64) return -37;
	return 0;
}

// Reader for the tests: entry `index` holds st_byte(index, offset); knobs make it misbehave
typedef struct {
	const pb_zip_entry *e;
	unsigned char *out;
	size_t len, cap;
	long long emit_limit;   // abort emitting past this many bytes (-1: never)
	int short_reads, fail_open, shrink, grow, err, over;   // entry index for each failure, or -1
	int opened, opens, closes, order_bad;
	uint64_t next_off;
} st_zctx;

static unsigned char st_byte(size_t index, uint64_t off)
{
	return (unsigned char)((off * 131u + (uint64_t)index * 17u + (off >> 9)) & 0xFFu);
}

static int st_zopen(void *ctx, size_t index)
{
	st_zctx *z = (st_zctx *)ctx;
	if ((int)index == z->fail_open) return 1;
	if (z->opened != -1) z->order_bad = 1;
	z->opened = (int)index;
	z->opens++;
	z->next_off = 0;
	return 0;
}

static void st_zclose(void *ctx, size_t index)
{
	st_zctx *z = (st_zctx *)ctx;
	if (z->opened != (int)index) z->order_bad = 1;
	z->opened = -1;
	z->closes++;
}

static long st_zread(void *ctx, size_t index, uint64_t offset, void *buf, size_t len)
{
	st_zctx *z = (st_zctx *)ctx;
	uint64_t size = z->e[index].size, avail;
	size_t n, i;
	unsigned char *b = (unsigned char *)buf;
	if (z->opened != (int)index || len == 0) z->order_bad = 1;
	if (offset < size && offset != z->next_off) z->order_bad = 1;   // reads are sequential
	if ((int)index == z->err) return -1;
	if ((int)index == z->over) return (long)len + 1;
	if ((int)index == z->shrink && size > 0) size--;
	if (offset >= size) {
		if ((int)index == z->grow) {
			b[0] = 0x5A;
			return 1;
		}
		return 0;
	}
	avail = size - offset;
	n = avail < (uint64_t)len ? (size_t)avail : len;
	if (z->short_reads && n > 1) n = 1 + st_rand() % n;
	for (i = 0; i < n; i++) b[i] = st_byte(index, offset + i);
	z->next_off = offset + n;
	return (long)n;
}

static int st_zemit(void *ctx, const void *data, size_t len)
{
	st_zctx *z = (st_zctx *)ctx;
	if (len == 0) z->order_bad = 1;   // never asked to write nothing
	if (z->emit_limit >= 0 && (long long)(z->len + len) > z->emit_limit) return 1;
	if (len > z->cap - z->len) {
		size_t nc = z->cap ? z->cap : 4096;
		unsigned char *nb;
		while (nc - z->len < len) nc *= 2;
		nb = (unsigned char *)realloc(z->out, nc);
		if (!nb) return 1;
		z->out = nb;
		z->cap = nc;
	}
	memcpy(z->out + z->len, data, len);
	z->len += len;
	return 0;
}

static void st_zinit(st_zctx *z, pb_zip_io *io, const pb_zip_entry *e, size_t chunk)
{
	memset(z, 0, sizeof(*z));
	z->e = e;
	z->emit_limit = -1;
	z->fail_open = z->shrink = z->grow = z->err = z->over = -1;
	z->opened = -1;
	memset(io, 0, sizeof(*io));
	io->open = st_zopen;
	io->read = st_zread;
	io->close = st_zclose;
	io->emit = st_zemit;
	io->ctx = z;
	io->chunk = chunk;
}

// Streams entries into memory and checks size, structure and data. Returns 1 when all is well.
static int st_zip_roundtrip(const pb_zip_entry *e, size_t count, size_t chunk, int short_reads)
{
	st_zctx z;
	pb_zip_io io;
	uint64_t total = pb_zip_total_size(e, count);
	int rc, ok, v;
	size_t i;
	st_zinit(&z, &io, e, chunk);
	z.short_reads = short_reads;
	rc = pb_zip_stream(e, count, &io);
	v = rc == 0 ? pb_selftest_zip_verify(z.out, z.len, count) : 99;
	ok = rc == 0 && (uint64_t)z.len == total && v == 0 && !z.order_bad && z.opens == (int)count &&
	     z.closes == (int)count;
	if (ok) {   // the data itself, entry by entry, straight from the archive
		size_t pos = 0;
		for (i = 0; i < count && ok; i++) {
			const unsigned char *l = z.out + pos;
			size_t hl = 30 + st_rd16(l + 26) + st_rd16(l + 28), k;
			int z64 = st_rd16(l + 4) == 45;
			for (k = 0; k < (size_t)e[i].size; k++) {
				if (l[hl + k] != st_byte(i, k)) {
					ok = 0;
					break;
				}
			}
			pos += hl + (size_t)e[i].size + (z64 ? 24 : 16);
		}
	}
	if (!ok) {
		printf("pb_selftest: zip roundtrip (count %u, chunk %u, short %d, zip64 %d): rc %d, len %lu, total %lu, "
		       "verify %d, order %d\n", (unsigned)count, (unsigned)chunk, short_reads, pb_zip_force_zip64, rc,
		       (unsigned long)z.len, (unsigned long)total, v, z.order_bad);
	}
	free(z.out);
	return ok;
}

static void st_zip(void)
{
	static const char *const names[] = { "IMG_0001.JPG", "empty.txt", "Caf\xc3\xa9 \xe6\x97\xa5.MOV", "b", "IMG_0002.JPG" };
	static const uint64_t sizes[] = { 1000, 0, 70001, 1, 300000 };
	pb_zip_entry e[5];
	st_zctx z;
	pb_zip_io io;
	size_t i;
	int force, it;

	// CRC-32 known values
	ST_CHECK(pb_crc32(0, "123456789", 9) == 0xCBF43926u);
	ST_CHECK(pb_crc32(0, "", 0) == 0);
	ST_CHECK(pb_crc32(0, NULL, 0) == 0);
	ST_CHECK(pb_crc32(0, "a", 1) == 0xE8B7BE43u);
	ST_CHECK(pb_crc32(0, "The quick brown fox jumps over the lazy dog", 43) == 0x414FA339u);
	ST_CHECK(pb_crc32(pb_crc32(0, "12345", 5), "6789", 4) == 0xCBF43926u);
	{
		unsigned char zeros[32];
		memset(zeros, 0, sizeof(zeros));
		ST_CHECK(pb_crc32(0, zeros, 32) == 0x190A55ADu);
	}

	for (i = 0; i < 5; i++) {
		e[i].name = names[i];
		e[i].size = sizes[i];
		e[i].mtime = (time_t)(1796683920L - (long)i * 86400L * 400L);
	}

	// Exact sizes for small known layouts
	ST_CHECK(pb_zip_total_size(NULL, 0) == 22);
	{
		pb_zip_entry one;
		one.name = "a";
		one.size = 0;
		one.mtime = 0;
		ST_CHECK(pb_zip_total_size(&one, 1) == 40 + 16 + 56 + 22);
		pb_zip_force_zip64 = 1;
		ST_CHECK(pb_zip_total_size(&one, 1) == 60 + 24 + 84 + 56 + 20 + 22);
		pb_zip_force_zip64 = 0;
		one.size = 0xFFFFFFFEu;   // fits, but pushes the central directory past 4 GB: ZIP64 end records only
		ST_CHECK(pb_zip_total_size(&one, 1) == 40 + 0xFFFFFFFEull + 16 + 56 + 76 + 22);
		one.size = 0xFFFFFFFFu;   // the first size that needs ZIP64
		ST_CHECK(pb_zip_total_size(&one, 1) == 60 + 0xFFFFFFFFull + 24 + 76 + 76 + 22);
		one.name = NULL;
		ST_CHECK(pb_zip_total_size(&one, 1) == 0);
	}
	ST_CHECK(pb_zip_total_size(NULL, 1) == 0);

	// Streams that must be byte-exact and well formed: plain and forced ZIP64, several chunk sizes, short reads
	for (force = 0; force <= 1; force++) {
		pb_zip_force_zip64 = force;
		ST_CHECK(st_zip_roundtrip(e, 5, 0, 0));
		ST_CHECK(st_zip_roundtrip(e, 5, 4093, 1));
		ST_CHECK(st_zip_roundtrip(e, 4, 1, 0));
		ST_CHECK(st_zip_roundtrip(e, 0, 0, 0));
		ST_CHECK(st_zip_roundtrip(e + 1, 1, 0, 0));
	}
	pb_zip_force_zip64 = 0;

	// Random small archives
	{
		static char rnames[12][32];
		pb_zip_entry re[12];
		int bad = 0;
		for (it = 0; it < 60; it++) {
			size_t cnt = st_rand() % 13, chunk = (st_rand() & 1) ? 0 : 1 + st_rand() % 9000;
			for (i = 0; i < cnt; i++) {
				sprintf(rnames[i], "r%u_%u.bin", (unsigned)it, (unsigned)i);
				re[i].name = rnames[i];
				re[i].size = (st_rand() % 4 == 0) ? 0 : st_rand() % 6000;
				re[i].mtime = (time_t)(st_rand() % 2000000000u);
			}
			pb_zip_force_zip64 = (int)(st_rand() & 1);
			if (!st_zip_roundtrip(re, cnt, chunk, (int)(st_rand() & 1))) bad++;
		}
		pb_zip_force_zip64 = 0;
		ST_CHECK(bad == 0);
	}

	// DOS time is local time in 2 second steps (1980..2107); the 0x5455 extra holds the Unix time
	{
		static const struct {
			long long t;
			unsigned dtime, ddate;   // 0 = check against mktime
			uint32_t ut;
		} tv[] = {
			{ 1796644921LL, 0, 0, 1796644921u },                             // December 2026, odd second
			{ 200000000LL, 0, (1u << 5) | 1u, 200000000u },                  // 1976: 1980-01-01 00:00:00
			{ 4420000000LL, (23u << 11) | (59u << 5) | 29u, (127u << 9) | (12u << 5) | 31u, 0x7FFFFFFFu },  // 2110
		};
		for (i = 0; i < sizeof(tv) / sizeof(tv[0]); i++) {
			pb_zip_entry te;
			unsigned dt, dd;
			if (tv[i].t > 0x7FFFFFFFLL && sizeof(time_t) <= 4) continue;   // 32-bit time_t can't hold 2110
			te.name = "t";
			te.size = 0;
			te.mtime = (time_t)tv[i].t;
			st_zinit(&z, &io, &te, 0);
			ST_CHECK(pb_zip_stream(&te, 1, &io) == 0 && z.len > 40);
			if (z.len <= 40) {
				free(z.out);
				continue;
			}
			dt = st_rd16(z.out + 10);
			dd = st_rd16(z.out + 12);
			ST_CHECK(st_rd32(z.out + 36) == tv[i].ut);
			if (tv[i].ddate) {
				ST_CHECK(dt == tv[i].dtime && dd == tv[i].ddate);
			} else {
				struct tm tm;
				memset(&tm, 0, sizeof(tm));
				tm.tm_year = (int)(dd >> 9) + 80;
				tm.tm_mon = (int)((dd >> 5) & 15u) - 1;
				tm.tm_mday = (int)(dd & 31u);
				tm.tm_hour = (int)(dt >> 11);
				tm.tm_min = (int)((dt >> 5) & 63u);
				tm.tm_sec = (int)(dt & 31u) * 2;
				tm.tm_isdst = -1;
				ST_CHECK((long long)mktime(&tm) == tv[i].t - (tv[i].t & 1));
			}
			free(z.out);
		}
	}

	// More than 65534 entries: plain entries, ZIP64 end records, 0xFFFF in the end record's counts
	{
		enum { MANY = 65540 };
		pb_zip_entry *me = (pb_zip_entry *)malloc(MANY * sizeof(pb_zip_entry));
		if (me) {
			const unsigned char *eocd;
			for (i = 0; i < MANY; i++) {
				me[i].name = "e";
				me[i].size = 0;
				me[i].mtime = (time_t)1796644921L;
			}
			st_zinit(&z, &io, me, 0);
			ST_CHECK(pb_zip_stream(me, MANY, &io) == 0 && (uint64_t)z.len == pb_zip_total_size(me, MANY));
			ST_CHECK(pb_selftest_zip_verify(z.out, z.len, MANY) == 0);
			eocd = z.out + z.len - 22;
			ST_CHECK(z.len > 22 && st_rd16(eocd + 8) == 0xFFFF && st_rd16(eocd + 10) == 0xFFFF);
			free(z.out);
			free(me);
		}
	}

	// Failures: each must stop the stream with the documented code and leave no entry open
	st_zinit(&z, &io, e, 0);
	z.shrink = 2;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -2 && z.opens == z.closes && !z.order_bad);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	z.grow = 0;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -2 && z.opens == 1 && z.closes == 1);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	z.grow = 1;   // the empty entry
	ST_CHECK(pb_zip_stream(e, 5, &io) == -2 && z.opens == 2 && z.closes == 2);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	z.err = 4;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -2 && z.opens == 5 && z.closes == 5);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	z.over = 0;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -2 && z.opens == z.closes);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	z.fail_open = 2;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -3 && z.opens == 2 && z.closes == 2);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	z.emit_limit = 50000;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -1 && z.opens == z.closes && z.len <= 50000);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	z.emit_limit = 0;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -1 && z.opens == z.closes);
	free(z.out);
	st_zinit(&z, &io, e, 0);
	ST_CHECK(pb_zip_stream(e, 5, NULL) == -4);
	io.emit = NULL;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -4);
	st_zinit(&z, &io, e, 0);
	io.read = NULL;
	ST_CHECK(pb_zip_stream(e, 5, &io) == -4);
	io.read = st_zread;
	ST_CHECK(pb_zip_stream(NULL, 2, &io) == -4);
	{
		pb_zip_entry bad = e[0];
		bad.name = NULL;
		ST_CHECK(pb_zip_stream(&bad, 1, &io) == -4 && z.len == 0);
	}
	free(z.out);
	st_zinit(&z, &io, e, 0);
	io.open = NULL;   // open and close are optional
	io.close = NULL;
	ST_CHECK(pb_zip_stream(e, 5, &io) == 0 && pb_selftest_zip_verify(z.out, z.len, 5) == 0);
	free(z.out);
	ST_CHECK(pb_selftest_zip_verify(NULL, 0, 0) != 0);
	ST_CHECK(pb_selftest_zip_verify((const unsigned char *)"PK\x05\x06", 4, 0) != 0);
}

static int st_strs(char **v, const char *const *want, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		if (!v[i] || strcmp(v[i], want[i]) != 0) {
			printf("pb_selftest: unique name %u is \"%s\", want \"%s\"\n", (unsigned)i, v[i] ? v[i] : "(null)",
			       want[i]);
			return 0;
		}
	}
	return 1;
}

static char *st_dup(const char *s)
{
	char *d = (char *)malloc(strlen(s) + 1);
	if (d) strcpy(d, s);
	return d;
}

static void st_unique(void)
{
	static const char *const in[] = { "IMG.JPG", "img.jpg", "IMG.JPG", "IMG (2).JPG", "noext", "noext",
	                                  ".hidden", ".hidden", "a.b.c", "A.B.C", "IMG (3).jpg" };
	static const char *const want[] = { "IMG.JPG", "img (4).jpg", "IMG (5).JPG", "IMG (2).JPG", "noext",
	                                    "noext (2)", ".hidden", ".hidden (2)", "a.b.c", "A.B (2).C", "IMG (3).jpg" };
	enum { N = sizeof(in) / sizeof(in[0]), MANY = 5000 };
	char *v[N];
	char **m;
	size_t i;
	int ok = 1;

	for (i = 0; i < N; i++) v[i] = st_dup(in[i]);
	ST_CHECK(pb_zip_unique_names(v, N) == 0 && st_strs(v, want, N));
	for (i = 0; i < N; i++) free(v[i]);
	ST_CHECK(pb_zip_unique_names(NULL, 0) == 0);
	ST_CHECK(pb_zip_unique_names(NULL, 3) == -1);

	// 5000 copies of one name: "IMG.JPG", "IMG (2).JPG" ... "IMG (5000).JPG", in linear time
	m = (char **)calloc(MANY, sizeof(char *));
	if (!m) {
		ST_CHECK(m != NULL);
		return;
	}
	for (i = 0; i < MANY; i++) m[i] = st_dup("IMG.JPG");
	ST_CHECK(pb_zip_unique_names(m, MANY) == 0);
	for (i = 1; i < MANY && ok; i++) {
		char w[32];
		sprintf(w, "IMG (%u).JPG", (unsigned)(i + 1));
		ok = m[i] && strcmp(m[i], w) == 0;
	}
	ST_CHECK(ok && strcmp(m[0], "IMG.JPG") == 0);
	for (i = 0; i < MANY; i++) free(m[i]);
	free(m);
}

int pb_selftest(void)
{
	unsigned fuzz_bad = 0;
	int saved_force = pb_zip_force_zip64;
	st_checks = 0;
	st_failed = 0;
	st_rng = 0x2545F491u;

	st_http_cases();
	st_http_fields();
	st_head_end();
	st_query_decode();
	st_ranges();
	st_misc();
	pb_selftest_http_fuzz(3000, &fuzz_bad);
	ST_CHECK(fuzz_bad == 0);
	st_zip();
	st_unique();

	pb_zip_force_zip64 = saved_force;
	free(st_pbuf);
	st_pbuf = NULL;
	printf("pb_selftest: %d checks, %d failed\n", st_checks, st_failed);
	fflush(stdout);
	return st_failed ? 1 : 0;
}
