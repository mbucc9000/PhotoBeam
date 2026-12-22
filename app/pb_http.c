// pb_http.c: HTTP/1.1 request parsing and small helpers for the PhotoBeam portal (see pb_http.h).
// Portable C99: built with clang for armv7 (iOS 6) and with gcc on Linux for the host tests. No allocation, no
// locale, no libc time functions. Every scan is bounded by the caller's length or a NUL the parser wrote itself.
#include "pb_http.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

// ---------------------------------------------------------------------------------------------------------------
// Small character helpers (ASCII only, never locale dependent)

static int pbh_lower(int c)
{
	return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

static int pbh_is_digit(int c)
{
	return c >= '0' && c <= '9';
}

static int pbh_hex(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

// RFC 9110 tchar (method and header name characters)
static int pbh_is_tchar(int c)
{
	if (pbh_is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return 1;
	switch (c) {
	case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+': case '-': case '.':
	case '^': case '_': case '`': case '|': case '~':
		return 1;
	default:
		return 0;
	}
}

static int pbh_is_ows(int c)
{
	return c == ' ' || c == '\t';
}

// NUL-terminated a vs NUL-terminated b, ASCII case-insensitive
static int pbh_ieq(const char *a, const char *b)
{
	for (;; a++, b++) {
		int x = pbh_lower((unsigned char)*a), y = pbh_lower((unsigned char)*b);
		if (x != y) return 0;
		if (x == 0) return 1;
	}
}

// a[0..alen) vs NUL-terminated b, ASCII case-insensitive
static int pbh_ieqn(const char *a, size_t alen, const char *b)
{
	size_t i;
	for (i = 0; i < alen; i++) {
		if (b[i] == '\0' || pbh_lower((unsigned char)a[i]) != pbh_lower((unsigned char)b[i])) return 0;
	}
	return b[alen] == '\0';
}

// Length (1..4) of the valid UTF-8 sequence at p (NUL-terminated), or 0 if the bytes there are not valid UTF-8
// (overlong forms, surrogates and values past U+10FFFF are invalid). Never reads past a NUL.
static int pbh_utf8(const unsigned char *p, unsigned long *cp_out)
{
	unsigned long cp;
	int n, i;
	unsigned char c = p[0];
	if (c < 0x80) {
		n = 1;
		cp = c;
	} else if (c >= 0xC2 && c <= 0xDF) {
		n = 2;
		cp = c & 0x1Fu;
	} else if (c >= 0xE0 && c <= 0xEF) {
		n = 3;
		cp = c & 0x0Fu;
	} else if (c >= 0xF0 && c <= 0xF4) {
		n = 4;
		cp = c & 0x07u;
	} else {
		return 0;
	}
	for (i = 1; i < n; i++) {
		if ((p[i] & 0xC0) != 0x80) return 0;   // also stops at the terminating NUL
		cp = (cp << 6) | (p[i] & 0x3Fu);
	}
	if (n == 3 && cp < 0x800) return 0;
	if (n == 4 && (cp < 0x10000 || cp > 0x10FFFF)) return 0;
	if (cp >= 0xD800 && cp <= 0xDFFF) return 0;
	if (cp_out) *cp_out = cp;
	return n;
}

// ---------------------------------------------------------------------------------------------------------------
// Request parsing

size_t pb_http_head_end(const char *buf, size_t len)
{
	size_t i = 0;
	if (!buf) return 0;
	// empty lines before the request line are ignored (RFC 9112 section 2.2), as pb_http_parse does
	while (i < len) {
		if (buf[i] == '\n') {
			i++;
		} else if (buf[i] == '\r' && i + 1 < len && buf[i + 1] == '\n') {
			i += 2;
		} else {
			break;
		}
	}
	for (; i < len; i++) {
		if (buf[i] != '\n') continue;
		if (i + 1 < len && buf[i + 1] == '\n') return i + 2;
		if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n') return i + 3;
	}
	return 0;
}

// Cuts the next line out of buf[*pos..len): NUL-terminates it (over its CR or LF) and advances *pos past the LF.
// Returns 1 with the line, 0 when nothing is left, -1 when the line has no LF or contains a bare CR.
static int pbh_next_line(char *buf, size_t len, size_t *pos, char **line, size_t *line_len)
{
	size_t s = *pos, e, l;
	char *nl;
	if (s >= len) return 0;
	nl = memchr(buf + s, '\n', len - s);
	if (!nl) return -1;
	e = (size_t)(nl - buf);
	l = e - s;
	if (l > 0 && buf[e - 1] == '\r') l--;
	if (l > 0 && memchr(buf + s, '\r', l)) return -1;
	buf[s + l] = '\0';
	*line = buf + s;
	*line_len = l;
	*pos = e + 1;
	return 1;
}

static int pbh_known_method(const char *m)
{
	static const char *const methods[] = { "GET", "HEAD", "POST", "PUT", "OPTIONS", "DELETE" };
	size_t i;
	for (i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
		if (strcmp(m, methods[i]) == 0) return 1;
	}
	return 0;
}

// 1 when the decoded path has a segment that is exactly ".."
static int pbh_has_dotdot(const char *p)
{
	const char *s = p;
	for (;;) {
		const char *e = strchr(s, '/');
		size_t n = e ? (size_t)(e - s) : strlen(s);
		if (n == 2 && s[0] == '.' && s[1] == '.') return 1;
		if (!e) return 0;
		s = e + 1;
	}
}

static int pbh_request_line(pb_request *req, char *line, size_t l)
{
	char *sp1, *sp2, *tgt, *ver, *q;
	size_t mlen, rest, tlen, vlen, plen, i;

	sp1 = memchr(line, ' ', l);
	if (!sp1 || sp1 == line) return 400;
	mlen = (size_t)(sp1 - line);
	tgt = sp1 + 1;
	rest = l - mlen - 1;
	sp2 = memchr(tgt, ' ', rest);
	if (!sp2 || sp2 == tgt) return 400;
	tlen = (size_t)(sp2 - tgt);
	ver = sp2 + 1;
	vlen = rest - tlen - 1;

	for (i = 0; i < mlen; i++) {
		if (!pbh_is_tchar((unsigned char)line[i])) return 400;
	}
	if (vlen != 8 || memcmp(ver, "HTTP/", 5) != 0 || !pbh_is_digit((unsigned char)ver[5]) || ver[6] != '.' ||
	    !pbh_is_digit((unsigned char)ver[7])) {
		return 400;
	}
	if (ver[5] != '1') return 505;
	req->minor = ver[7] == '0' ? 0 : 1;   // 1.2 and later minors are treated as 1.1 (RFC 9110 section 2.5)

	if (mlen >= sizeof(req->method)) return 501;
	memcpy(req->method, line, mlen);
	req->method[mlen] = '\0';
	if (!pbh_known_method(req->method)) return 501;

	if (tlen > PB_HTTP_MAX_TARGET) return 414;
	for (i = 0; i < tlen; i++) {
		unsigned char c = (unsigned char)tgt[i];
		if (c <= 0x20 || c == 0x7F) return 400;
	}
	if (tgt[0] != '/') return 400;   // origin-form only (no absolute-form, no "*")
	*sp2 = '\0';
	req->target = tgt;

	q = memchr(tgt, '?', tlen);
	plen = q ? (size_t)(q - tgt) : tlen;
	req->query = q ? q + 1 : tgt + tlen;
	memcpy(req->pathbuf, tgt, plen);
	req->pathbuf[plen] = '\0';
	if (pb_http_url_decode(req->pathbuf) < 0) return 400;
	for (i = 0; req->pathbuf[i]; i++) {
		unsigned char c = (unsigned char)req->pathbuf[i];
		if (c < 0x20 || c == 0x7F) return 400;   // decoded CR, LF and other controls
	}
	if (pbh_has_dotdot(req->pathbuf)) return 400;
	req->path = req->pathbuf;
	return 0;
}

// Content-Length: 1 to 18 digits (anything else, including signs, spaces inside and lists, is invalid)
static int pbh_content_length(const char *v, long long *out)
{
	long long n = 0;
	size_t i;
	for (i = 0; v[i]; i++) {
		if (!pbh_is_digit((unsigned char)v[i]) || i >= 18) return -1;
		n = n * 10 + (v[i] - '0');
	}
	if (i == 0) return -1;
	*out = n;
	return 0;
}

static void pbh_connection_tokens(const char *v, int *has_close, int *has_keep)
{
	while (*v) {
		const char *s, *e;
		while (*v == ',' || pbh_is_ows((unsigned char)*v)) v++;
		s = v;
		while (*v && *v != ',') v++;
		e = v;
		while (e > s && pbh_is_ows((unsigned char)e[-1])) e--;
		if (pbh_ieqn(s, (size_t)(e - s), "close")) *has_close = 1;
		else if (pbh_ieqn(s, (size_t)(e - s), "keep-alive")) *has_keep = 1;
	}
}

// 1 when the last coding in a Transfer-Encoding value is "chunked"
static int pbh_te_ends_chunked(const char *v)
{
	const char *s = strrchr(v, ',');
	const char *e;
	s = s ? s + 1 : v;
	while (pbh_is_ows((unsigned char)*s)) s++;
	e = s + strlen(s);
	while (e > s && pbh_is_ows((unsigned char)e[-1])) e--;
	return pbh_ieqn(s, (size_t)(e - s), "chunked");
}

int pb_http_parse(char *buf, size_t len, pb_request *req)
{
	size_t pos = 0, l = 0;
	char *line = NULL;
	int r, i, status, blank = 0;
	int hosts = 0, te = 0, te_chunked = 0, has_close = 0, has_keep = 0;
	long long cl = -1;

	if (!req) return 400;
	memset(req, 0, sizeof(*req));
	req->pathbuf[0] = '/';
	req->path = req->pathbuf;
	req->target = "";
	req->query = "";
	req->content_length = -1;
	if (!buf || len == 0) return 400;
	if (len > PB_HTTP_MAX_HEAD) return 431;
	if (memchr(buf, '\0', len)) return 400;

	while (pos < len) {   // empty lines before the request line
		if (buf[pos] == '\n') {
			pos++;
		} else if (buf[pos] == '\r' && pos + 1 < len && buf[pos + 1] == '\n') {
			pos += 2;
		} else {
			break;
		}
	}

	if (pbh_next_line(buf, len, &pos, &line, &l) != 1) return 400;
	status = pbh_request_line(req, line, l);
	if (status) return status;

	while ((r = pbh_next_line(buf, len, &pos, &line, &l)) == 1) {
		char *colon, *v, *ve, *p;
		if (l == 0) {
			blank = 1;
			break;
		}
		if (pbh_is_ows((unsigned char)line[0])) return 400;   // obs-fold (or whitespace before the first header)
		colon = memchr(line, ':', l);
		if (!colon || colon == line) return 400;
		for (p = line; p < colon; p++) {
			if (!pbh_is_tchar((unsigned char)*p)) return 400;   // also rejects "Name :" (space before the colon)
		}
		v = colon + 1;
		ve = line + l;
		while (v < ve && pbh_is_ows((unsigned char)*v)) v++;
		while (ve > v && pbh_is_ows((unsigned char)ve[-1])) ve--;
		for (p = v; p < ve; p++) {
			unsigned char c = (unsigned char)*p;
			if (c != '\t' && (c < 0x20 || c == 0x7F)) return 400;
		}
		if (req->nheaders >= PB_HTTP_MAX_HEADERS) return 431;
		*colon = '\0';
		*ve = '\0';
		req->headers[req->nheaders].name = line;
		req->headers[req->nheaders].value = v;
		req->nheaders++;
	}
	if (r < 0 || !blank || pos != len) return 400;

	for (i = 0; i < req->nheaders; i++) {
		const char *name = req->headers[i].name, *value = req->headers[i].value;
		if (pbh_ieq(name, "content-length")) {
			long long v;
			if (pbh_content_length(value, &v) != 0) return 400;
			if (cl >= 0 && v != cl) return 400;
			cl = v;
		} else if (pbh_ieq(name, "transfer-encoding")) {
			te = 1;
			te_chunked = pbh_te_ends_chunked(value);   // the last header's last coding is what counts
		} else if (pbh_ieq(name, "connection")) {
			pbh_connection_tokens(value, &has_close, &has_keep);
		} else if (pbh_ieq(name, "host")) {
			hosts++;
		}
	}
	if (hosts > 1 || (req->minor == 1 && hosts == 0)) return 400;
	if (te && !te_chunked) return 400;

	req->content_length = cl;
	req->chunked = te;
	if (req->minor >= 1) req->keep_alive = !has_close;
	else req->keep_alive = has_keep && !has_close;
	if (te) req->keep_alive = 0;
	return 0;
}

const char *pb_http_header(const pb_request *req, const char *name)
{
	int i;
	if (!req || !name) return NULL;
	for (i = 0; i < req->nheaders && i < PB_HTTP_MAX_HEADERS; i++) {
		if (pbh_ieq(req->headers[i].name, name)) return req->headers[i].value;
	}
	return NULL;
}

// ---------------------------------------------------------------------------------------------------------------
// URL decoding and queries

long pb_http_url_decode(char *s)
{
	char *r, *w;
	if (!s) return -1;
	r = w = s;
	while (*r) {
		if (*r == '%') {
			int hi = pbh_hex((unsigned char)r[1]), lo;
			if (hi < 0) {   // r[1] may be the NUL; nothing past it is read
				*w = '\0';
				return -1;
			}
			lo = pbh_hex((unsigned char)r[2]);
			if (lo < 0 || (hi == 0 && lo == 0)) {
				*w = '\0';
				return -1;
			}
			*w++ = (char)(hi * 16 + lo);
			r += 3;
		} else {
			*w++ = *r++;
		}
	}
	*w = '\0';
	return (long)(w - s);
}

// Decodes form-urlencoded src[0..n) ('+' is a space) into out. Returns the length, or -1 (bad escape, encoded
// NUL, doesn't fit in outlen - 1).
static long pbh_form_decode(const char *src, size_t n, char *out, size_t outlen)
{
	size_t i = 0, o = 0;
	while (i < n) {
		char c = src[i];
		if (c == '%') {
			int hi = i + 1 < n ? pbh_hex((unsigned char)src[i + 1]) : -1;
			int lo = i + 2 < n ? pbh_hex((unsigned char)src[i + 2]) : -1;
			if (hi < 0 || lo < 0 || (hi == 0 && lo == 0)) return -1;
			c = (char)(hi * 16 + lo);
			i += 3;
		} else {
			if (c == '+') c = ' ';
			i++;
		}
		if (o + 1 >= outlen) return -1;
		out[o++] = c;
	}
	out[o] = '\0';
	return (long)o;
}

// 1 when the form-urlencoded key k[0..n) decodes to exactly key
static int pbh_key_matches(const char *k, size_t n, const char *key)
{
	size_t i = 0, j = 0;
	while (i < n) {
		char c = k[i];
		if (c == '%') {
			int hi = i + 1 < n ? pbh_hex((unsigned char)k[i + 1]) : -1;
			int lo = i + 2 < n ? pbh_hex((unsigned char)k[i + 2]) : -1;
			if (hi < 0 || lo < 0) return 0;
			c = (char)(hi * 16 + lo);
			i += 3;
		} else {
			if (c == '+') c = ' ';
			i++;
		}
		if (key[j] == '\0' || key[j] != c) return 0;
		j++;
	}
	return key[j] == '\0';
}

long pb_http_query(const char *query, const char *key, char *out, size_t outlen)
{
	const char *p;
	long r;
	if (out && outlen) out[0] = '\0';
	if (!query || !key || !out || outlen == 0) return -1;
	p = query;
	for (;;) {
		const char *amp = strchr(p, '&');
		const char *end = amp ? amp : p + strlen(p);
		const char *eq = memchr(p, '=', (size_t)(end - p));
		const char *kend = eq ? eq : end;
		if (pbh_key_matches(p, (size_t)(kend - p), key)) {
			const char *v = eq ? eq + 1 : end;
			r = pbh_form_decode(v, (size_t)(end - v), out, outlen);
			if (r < 0) out[0] = '\0';
			return r;
		}
		if (!amp) return -1;
		p = amp + 1;
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Ranges

// Saturating decimal parse; returns the number of digits read
static int pbh_digits(const char **pp, long long *out)
{
	const char *p = *pp;
	long long v = 0;
	int n = 0;
	while (pbh_is_digit((unsigned char)*p)) {
		int d = *p - '0';
		if (v > (LLONG_MAX - d) / 10) v = LLONG_MAX;
		else v = v * 10 + d;
		p++;
		n++;
	}
	*pp = p;
	*out = v;
	return n;
}

static const char *pbh_skip_ows(const char *p)
{
	while (pbh_is_ows((unsigned char)*p)) p++;
	return p;
}

int pb_http_range(const char *value, long long size, long long *start, long long *end)
{
	const char *p;
	long long a = 0, b = -1;
	if (!value || !start || !end || size < 0) return 0;
	p = pbh_skip_ows(value);
	if (!pbh_ieqn(p, 5, "bytes")) return 0;
	p = pbh_skip_ows(p + 5);
	if (*p != '=') return 0;
	p = pbh_skip_ows(p + 1);
	if (strchr(p, ',')) return 0;   // a list of ranges: serve the whole thing

	if (*p == '-') {   // suffix range: the last n bytes
		long long n;
		p++;
		if (pbh_digits(&p, &n) == 0) return 0;
		p = pbh_skip_ows(p);
		if (*p) return 0;
		if (n == 0 || size == 0) return -1;
		*start = n >= size ? 0 : size - n;
		*end = size - 1;
		return 1;
	}
	if (pbh_digits(&p, &a) == 0) return 0;
	p = pbh_skip_ows(p);
	if (*p != '-') return 0;
	p = pbh_skip_ows(p + 1);
	if (pbh_is_digit((unsigned char)*p)) {
		pbh_digits(&p, &b);
		p = pbh_skip_ows(p);
	}
	if (*p) return 0;
	if (b >= 0 && b < a) return 0;   // invalid: ignore the header
	if (a >= size) return -1;
	*start = a;
	*end = (b < 0 || b >= size) ? size - 1 : b;
	return 1;
}

// ---------------------------------------------------------------------------------------------------------------
// Dates, MIME types, reasons

// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's civil_from_days)
static void pbh_civil(long long z, long long *y, int *m, int *d)
{
	long long era, yy;
	unsigned long doe, yoe, doy, mp;
	z += 719468;
	era = (z >= 0 ? z : z - 146096) / 146097;
	doe = (unsigned long)(z - era * 146097);
	yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	yy = (long long)yoe + era * 400;
	doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	mp = (5 * doy + 2) / 153;
	*d = (int)(doy - (153 * mp + 2) / 5 + 1);
	*m = (int)(mp < 10 ? mp + 3 : mp - 9);
	*y = yy + (*m <= 2 ? 1 : 0);
}

static char *pbh_put2(char *o, int v)
{
	o[0] = (char)('0' + v / 10 % 10);
	o[1] = (char)('0' + v % 10);
	return o + 2;
}

void pb_http_date(time_t t, char out[32])
{
	static const char wdays[7][4] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
	static const char months[12][4] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
	                                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
	long long s = (long long)t, days, rem, y;
	int m, d, wd, year;
	char *o = out;

	if (!out) return;
	if (s < 0) s = 0;
	if (s > 253402300799LL) s = 253402300799LL;   // 9999-12-31 23:59:59
	days = s / 86400;
	rem = s % 86400;
	wd = (int)((days + 4) % 7);   // 1970-01-01 was a Thursday
	pbh_civil(days, &y, &m, &d);
	year = (int)y;

	memcpy(o, wdays[wd], 3);
	o += 3;
	*o++ = ',';
	*o++ = ' ';
	o = pbh_put2(o, d);
	*o++ = ' ';
	memcpy(o, months[m - 1], 3);
	o += 3;
	*o++ = ' ';
	o = pbh_put2(o, year / 100);
	o = pbh_put2(o, year % 100);
	*o++ = ' ';
	o = pbh_put2(o, (int)(rem / 3600));
	*o++ = ':';
	o = pbh_put2(o, (int)(rem / 60 % 60));
	*o++ = ':';
	o = pbh_put2(o, (int)(rem % 60));
	memcpy(o, " GMT", 5);   // with the NUL: 30 bytes in all
}

const char *pb_http_mime(const char *ext)
{
	static const char *const map[][2] = {
		{ "jpg", "image/jpeg" },
		{ "jpeg", "image/jpeg" },
		{ "png", "image/png" },
		{ "gif", "image/gif" },
		{ "heic", "image/heic" },
		{ "tif", "image/tiff" },
		{ "tiff", "image/tiff" },
		{ "svg", "image/svg+xml" },
		{ "ico", "image/x-icon" },
		{ "mov", "video/quicktime" },
		{ "mp4", "video/mp4" },
		{ "m4v", "video/x-m4v" },
		{ "html", "text/html; charset=utf-8" },
		{ "htm", "text/html; charset=utf-8" },
		{ "js", "application/javascript; charset=utf-8" },
		{ "css", "text/css; charset=utf-8" },
		{ "json", "application/json; charset=utf-8" },
		{ "txt", "text/plain; charset=utf-8" },
		{ "woff", "font/woff" },
		{ "woff2", "font/woff2" },
		{ "caf", "audio/x-caf" },
		{ "wav", "audio/wav" },
		{ "zip", "application/zip" },
	};
	size_t i;
	if (ext) {
		for (i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
			if (pbh_ieq(ext, map[i][0])) return map[i][1];
		}
	}
	return "application/octet-stream";
}

const char *pb_http_reason(int status)
{
	switch (status) {
	case 100: return "Continue";
	case 101: return "Switching Protocols";
	case 200: return "OK";
	case 201: return "Created";
	case 202: return "Accepted";
	case 204: return "No Content";
	case 206: return "Partial Content";
	case 301: return "Moved Permanently";
	case 302: return "Found";
	case 303: return "See Other";
	case 304: return "Not Modified";
	case 307: return "Temporary Redirect";
	case 308: return "Permanent Redirect";
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 406: return "Not Acceptable";
	case 408: return "Request Timeout";
	case 409: return "Conflict";
	case 410: return "Gone";
	case 411: return "Length Required";
	case 412: return "Precondition Failed";
	case 413: return "Content Too Large";
	case 414: return "URI Too Long";
	case 415: return "Unsupported Media Type";
	case 416: return "Range Not Satisfiable";
	case 417: return "Expectation Failed";
	case 421: return "Misdirected Request";
	case 422: return "Unprocessable Content";
	case 426: return "Upgrade Required";
	case 428: return "Precondition Required";
	case 429: return "Too Many Requests";
	case 431: return "Request Header Fields Too Large";
	case 500: return "Internal Server Error";
	case 501: return "Not Implemented";
	case 502: return "Bad Gateway";
	case 503: return "Service Unavailable";
	case 504: return "Gateway Timeout";
	case 505: return "HTTP Version Not Supported";
	case 507: return "Insufficient Storage";
	default: return "Unknown";
	}
}

// ---------------------------------------------------------------------------------------------------------------
// JSON strings and download names

long pb_http_json_escape(const char *s, char *out, size_t outlen)
{
	static const char hexd[] = "0123456789abcdef";
	const unsigned char *p;
	size_t o = 0;
	if (!out || outlen == 0) return -1;
	out[0] = '\0';
	if (!s) return 0;
	p = (const unsigned char *)s;
	while (*p) {
		char tmp[8];
		const char *src = tmp;
		size_t n;
		unsigned char c = *p;
		if (c == '"' || c == '\\') {
			tmp[0] = '\\';
			tmp[1] = (char)c;
			n = 2;
			p++;
		} else if (c < 0x20) {
			memcpy(tmp, "\\u00", 4);
			tmp[4] = hexd[c >> 4];
			tmp[5] = hexd[c & 15];
			n = 6;
			p++;
		} else if (c < 0x80) {
			tmp[0] = (char)c;
			n = 1;
			p++;
		} else {
			int k = pbh_utf8(p, NULL);
			if (k > 0) {
				src = (const char *)p;
				n = (size_t)k;
				p += k;
			} else {   // not UTF-8: U+FFFD keeps the JSON valid
				src = "\\ufffd";
				n = 6;
				p++;
			}
		}
		if (n >= outlen - o) {
			out[0] = '\0';
			return -1;
		}
		memcpy(out + o, src, n);
		o += n;
	}
	out[o] = '\0';
	return (long)o;
}

static int pbh_name_ascii_ok(unsigned char c)
{
	if (pbh_is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return 1;
	switch (c) {
	case ' ': case '.': case '_': case '-': case '(': case ')': case '\'': case ',':
		return 1;
	default:
		return 0;
	}
}

// Invisible, bidi-control and other code points that can disguise a file name ("IMG_gpj.exe")
static int pbh_name_cp_bad(unsigned long cp)
{
	return (cp >= 0x80 && cp <= 0x9F) || cp == 0xAD || cp == 0x61C || cp == 0x180E ||
	       (cp >= 0x200B && cp <= 0x200F) || (cp >= 0x2028 && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x206F) ||
	       cp == 0xFEFF || (cp >= 0xFFF9 && cp <= 0xFFFB) || cp == 0xFFFE || cp == 0xFFFF ||
	       (cp >= 0xE0000 && cp <= 0xE007F);
}

void pb_http_safe_filename(const char *in, char *out, size_t outlen)
{
	const unsigned char *p;
	size_t o = 0, cap;
	if (!out || outlen == 0) return;
	cap = outlen - 1;
	if (cap > 120) cap = 120;
	p = (const unsigned char *)(in ? in : "");
	while (*p) {
		unsigned long cp = 0;
		int n = pbh_utf8(p, &cp);
		const char *src;
		size_t sn = 1;
		if (n == 0) {
			src = "_";
			p++;
		} else if (n == 1) {
			src = pbh_name_ascii_ok(*p) ? (const char *)p : "_";
			p++;
		} else {
			if (pbh_name_cp_bad(cp)) {
				src = "_";
			} else {
				src = (const char *)p;
				sn = (size_t)n;
			}
			p += n;
		}
		if (o == 0 && sn == 1 && (src[0] == '.' || src[0] == ' ')) continue;   // leading dots and spaces
		if (sn > cap - o) break;   // cap on a UTF-8 boundary
		memcpy(out + o, src, sn);
		o += sn;
	}
	while (o > 0 && (out[o - 1] == ' ' || out[o - 1] == '.')) o--;   // trailing ones too (Windows drops them)
	if (o == 0) {
		o = cap < 4 ? cap : 4;
		memcpy(out, "file", o);
	}
	out[o] = '\0';
}
