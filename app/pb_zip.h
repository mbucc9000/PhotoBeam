// pb_zip.h: streaming ZIP writer with an exact size known up front. Portable C99 (also built with gcc on Linux).
// Stored entries (no compression: photos and videos don't shrink), general purpose flag bit 3 (sizes and CRC in a
// data descriptor after the data, so nothing has to be read twice) and bit 11 (UTF-8 names). ZIP64 records are
// used only when needed (an entry or offset >= 0xFFFFFFFF, or more than 65534 entries), so small archives are
// plain ZIP that every unzipper opens. Version needed: 20, or 45 when ZIP64 is used.
#ifndef PB_ZIP_H
#define PB_ZIP_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct {
	const char *name;     // UTF-8 entry name, no leading '/', made unique by the caller (see pb_zip_unique_names)
	uint64_t size;        // exact number of data bytes this entry will have
	time_t mtime;         // written as the entry's DOS date/time in LOCAL time (1980..2107 clamped)
} pb_zip_entry;

// Writes bytes to the client. Returns 0 to continue, non-zero to abort the stream.
typedef int (*pb_zip_emit_fn)(void *ctx, const void *data, size_t len);

// Reads up to len bytes of entry `index` starting at `offset` into buf. Returns the number of bytes read (> 0),
// 0 at end of file, or < 0 on error. pb_zip_stream aborts (returns -2) if an entry yields fewer or more bytes than
// its planned size.
typedef long (*pb_zip_read_fn)(void *ctx, size_t index, uint64_t offset, void *buf, size_t len);

// Called before the first and after the last read of an entry (open/close the file). open returns 0 on success.
typedef int (*pb_zip_open_fn)(void *ctx, size_t index);
typedef void (*pb_zip_close_fn)(void *ctx, size_t index);

typedef struct {
	pb_zip_open_fn open;
	pb_zip_read_fn read;
	pb_zip_close_fn close;
	pb_zip_emit_fn emit;
	void *ctx;
	size_t chunk;         // read size; 0 means 256 KB
} pb_zip_io;

// The exact number of bytes pb_zip_stream will emit for these entries (use for Content-Length).
uint64_t pb_zip_total_size(const pb_zip_entry *entries, size_t count);

// Streams the whole archive: for each entry local header, data (CRC32 computed on the fly), data descriptor;
// then the central directory (+ ZIP64 end records when needed) and the end record.
// Returns 0 on success, -1 if emit aborted, -2 if an entry's data didn't match its planned size or a read failed,
// -3 if open failed, -4 on bad arguments or allocation failure. Exactly pb_zip_total_size() bytes are emitted on
// success; on failure the caller must close the connection.
int pb_zip_stream(const pb_zip_entry *entries, size_t count, const pb_zip_io *io);

// CRC-32 (ISO-HDLC, the ZIP one). Start with crc = 0.
uint32_t pb_crc32(uint32_t crc, const void *data, size_t len);

// Makes names unique in place for an archive: names[i] are malloc'd UTF-8 strings; a repeat of an earlier name
// (case-insensitive ASCII compare) becomes "stem (2).ext", "stem (3).ext", ... (freeing and replacing the string).
// Returns 0, or -1 on allocation failure.
int pb_zip_unique_names(char **names, size_t count);

#endif
