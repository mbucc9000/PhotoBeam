// pb_http.h: HTTP/1.1 request parsing and small helpers. Portable C99 (also built with gcc on Linux for tests).
// No allocation: the parser works in place on the caller's buffer.
#ifndef PB_HTTP_H
#define PB_HTTP_H

#include <stddef.h>
#include <time.h>

#define PB_HTTP_MAX_HEADERS 48
#define PB_HTTP_MAX_HEAD 16384     // header block limit (bytes up to and including the blank line)
#define PB_HTTP_MAX_TARGET 4096    // longer request targets get 414

typedef struct {
	const char *name;   // as sent (points into the parsed buffer)
	const char *value;  // trimmed of surrounding spaces/tabs
} pb_header;

typedef struct {
	char method[8];             // "GET", "HEAD", "POST", "PUT", ... (uppercase as sent)
	const char *target;         // raw request target, e.g. "/api/original/ABC?inline=1"
	const char *path;           // percent-decoded path without the query; always starts "/". Points into pathbuf
	                            // (the raw target stays intact), so it lives as long as this struct.
	const char *query;          // raw query after '?', "" when none (NOT decoded; use pb_http_query)
	int minor;                  // HTTP/1.<minor>: 0 or 1
	pb_header headers[PB_HTTP_MAX_HEADERS];
	int nheaders;
	long long content_length;   // -1 when there is no Content-Length header
	int keep_alive;             // 1 when the connection may be reused after this request (version + Connection)
	int chunked;                // 1 when Transfer-Encoding: chunked was sent (the server answers 411/501)
	char pathbuf[PB_HTTP_MAX_TARGET + 1];   // storage for path (internal)
} pb_request;

// Offset just past the "\r\n\r\n" that ends the header block in buf[0..len), or 0 when it is not there yet.
// Also accepts a bare "\n\n".
size_t pb_http_head_end(const char *buf, size_t len);

// Parses one complete header block in place (buf[0..len) must end with the blank line; the parser writes NULs
// into it). Returns 0 on success, otherwise the HTTP status the server should answer with:
// 400 malformed (also: path not starting with '/', bad percent escape, NUL in path, ".." path segment,
// duplicate/invalid Content-Length), 414 target longer than 4096, 431 too many headers, 505 not HTTP/1.x,
// 501 unknown method (anything except GET HEAD POST PUT OPTIONS DELETE).
// Also 400 for: obs-fold, bare CR, NUL or control bytes, a missing (HTTP/1.1) or repeated Host, a
// Transfer-Encoding whose last coding isn't chunked; 431 when len > PB_HTTP_MAX_HEAD. Any Transfer-Encoding
// sets keep_alive = 0 (the body can't be skipped safely).
int pb_http_parse(char *buf, size_t len, pb_request *req);

// Case-insensitive header lookup; the first match, or NULL.
const char *pb_http_header(const pb_request *req, const char *name);

// Finds key in a raw query or application/x-www-form-urlencoded string ("a=1&b=x%20y"), '+' means space,
// percent-decodes the value into out (always NUL-terminated). Returns the decoded length, or -1 when the key is
// missing, the value doesn't fit in outlen-1 bytes, or the escape is bad.
long pb_http_query(const char *query, const char *key, char *out, size_t outlen);

// Decodes %XX in place ('+' is left alone). Returns the new length, or -1 on a bad escape or an encoded NUL.
long pb_http_url_decode(char *s);

// Parses a Range header value against a resource of `size` bytes. Returns
//   1 and sets [*start, *end] (inclusive) for one satisfiable range ("bytes=a-b", "bytes=a-", "bytes=-n";
//     end is clamped to size-1),
//   0 when the header should be ignored (NULL, not "bytes=", malformed, or more than one range: serve 200),
//  -1 when it is a valid single range that can't be satisfied (answer 416).
int pb_http_range(const char *value, long long size, long long *start, long long *end);

// RFC 7231 IMF-fixdate, e.g. "Sat, 07 Dec 2026 20:15:00 GMT" (out must hold 32 bytes).
void pb_http_date(time_t t, char out[32]);

// MIME type for a file extension without the dot, case-insensitive ("jpg" -> "image/jpeg", "mov" ->
// "video/quicktime", "html" -> "text/html; charset=utf-8", "js" -> "application/javascript; charset=utf-8",
// "css", "png", "gif", "svg", "json", "ico", "mp4", "m4v", "woff", "woff2", "txt", "caf", "wav");
// unknown -> "application/octet-stream".
const char *pb_http_mime(const char *ext);

// Reason phrase for a status code ("OK", "Partial Content", "Not Found", ...; unknown -> "Unknown").
const char *pb_http_reason(int status);

// Escapes a string for a JSON string literal body (no surrounding quotes) into out (NUL-terminated).
// Returns the length written, or -1 if it doesn't fit. Escapes " \ and control chars (\u00XX); passes UTF-8 through.
long pb_http_json_escape(const char *s, char *out, size_t outlen);

// Makes a safe download file name: keeps UTF-8 letters/digits/space/._-()' , replaces anything else (including
// / \ : * ? " < > | and control chars) with '_', trims leading dots and spaces, caps at 120 bytes on a UTF-8
// boundary, "" -> "file". Writes into out (NUL-terminated).
void pb_http_safe_filename(const char *in, char *out, size_t outlen);

#endif
