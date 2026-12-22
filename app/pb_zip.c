// pb_zip.c: streaming ZIP writer with an exact size known up front (see pb_zip.h). Portable C99.
//
// Layout of every entry (all little endian, APPNOTE 6.3.x):
//   local header   30 + name + extra: 0x5455 extended timestamp (9) [+ 0x0001 ZIP64 (20)]
//   data           stored, exactly entry.size bytes
//   data descriptor 16 bytes (sig, crc, 32-bit sizes), or 24 (64-bit sizes) when the local header has ZIP64
// then the central directory (46 + name + extra each), the ZIP64 end record + locator when needed, and the end
// record. An entry uses ZIP64 when its size or its local header offset is >= 0xFFFFFFFF; such an entry gets the
// ZIP64 extra in its local header (32-bit size fields 0xFFFFFFFF), a 24 byte descriptor, and 0xFFFFFFFF size fields
// in the central directory with the real sizes (and the offset when it doesn't fit) in the central ZIP64 extra.
// That way every reader, whichever record it looks at, agrees on the descriptor size. The local ZIP64 extra holds
// the real sizes, not the zeros flag bit 3 suggests: Info-ZIP unzip 6.0 takes them from there, and with zeros it
// tests an entry of exactly 0xFFFFFFFF bytes as empty (found by tests/host). The 32-bit local sizes and the CRC
// stay 0. Archives without ZIP64 entries and with <= 65534 entries are plain ZIP.
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L   // localtime_r
#endif

#include "pb_zip.h"

#include <stdlib.h>
#include <string.h>

// Test-only knob (extern'd by pb_selftest.c and tests/host, never by the app): when non-zero every entry is
// written as ZIP64 (with the offset in the central extra too) and the end records use the ZIP64 markers, so the
// ZIP64 code paths can be checked with small archives.
extern int pb_zip_force_zip64;
int pb_zip_force_zip64 = 0;

#define PBZ_MAX32 0xFFFFFFFFu
#define PBZ_LOCAL_FIXED 30u
#define PBZ_CENTRAL_FIXED 46u
#define PBZ_UT_LEN 9u        // 0x5455: id, size 5, flags 1 (mtime), mtime
#define PBZ_Z64_LOCAL 20u    // 0x0001: id, size 16, uncompressed, compressed
#define PBZ_DD32 16u
#define PBZ_DD64 24u
#define PBZ_EOCD 22u
#define PBZ_EOCD64 56u
#define PBZ_LOC64 20u
#define PBZ_FLAGS 0x0808u    // bit 3 (data descriptor) + bit 11 (UTF-8 names)
#define PBZ_ATTR 0x81A40000u // regular file, rw-r--r-- (Unix mode in the high 16 bits)
#define PBZ_DEFAULT_CHUNK (256u * 1024u)
#define PBZ_MAX_CHUNK (1u << 30)
#define PBZ_OUTBUF (64u * 1024u)

static const uint32_t pbz_crc_table[256] = {
	0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu,
	0xe963a535u, 0x9e6495a3u, 0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u,
	0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u, 0x1db71064u, 0x6ab020f2u,
	0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
	0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u,
	0xfa0f3d63u, 0x8d080df5u, 0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u,
	0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu, 0x35b5a8fau, 0x42b2986cu,
	0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
	0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u,
	0xcfba9599u, 0xb8bda50fu, 0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u,
	0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du, 0x76dc4190u, 0x01db7106u,
	0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
	0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du,
	0x91646c97u, 0xe6635c01u, 0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu,
	0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u, 0x65b0d9c6u, 0x12b7e950u,
	0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
	0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u,
	0xa4d1c46du, 0xd3d6f4fbu, 0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u,
	0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u, 0x5005713cu, 0x270241aau,
	0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
	0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u,
	0xb7bd5c3bu, 0xc0ba6cadu, 0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au,
	0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u, 0xe3630b12u, 0x94643b84u,
	0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
	0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu,
	0x196c3671u, 0x6e6b06e7u, 0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu,
	0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u, 0xd6d6a3e8u, 0xa1d1937eu,
	0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
	0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u,
	0x316e8eefu, 0x4669be79u, 0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u,
	0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu, 0xc5ba3bbeu, 0xb2bd0b28u,
	0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
	0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu,
	0x72076785u, 0x05005713u, 0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u,
	0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u, 0x86d3d2d4u, 0xf1d4e242u,
	0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
	0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u,
	0x616bffd3u, 0x166ccf45u, 0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u,
	0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu, 0xaed16a4au, 0xd9d65adcu,
	0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
	0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u,
	0x54de5729u, 0x23d967bfu, 0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u,
	0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du,
};

uint32_t pb_crc32(uint32_t crc, const void *data, size_t len)
{
	const unsigned char *p = (const unsigned char *)data;
	crc = ~crc;
	while (len >= 4) {
		crc = pbz_crc_table[(crc ^ p[0]) & 0xFFu] ^ (crc >> 8);
		crc = pbz_crc_table[(crc ^ p[1]) & 0xFFu] ^ (crc >> 8);
		crc = pbz_crc_table[(crc ^ p[2]) & 0xFFu] ^ (crc >> 8);
		crc = pbz_crc_table[(crc ^ p[3]) & 0xFFu] ^ (crc >> 8);
		p += 4;
		len -= 4;
	}
	while (len--) crc = pbz_crc_table[(crc ^ *p++) & 0xFFu] ^ (crc >> 8);
	return ~crc;
}

// ---------------------------------------------------------------------------------------------------------------
// Layout (shared by pb_zip_total_size and pb_zip_stream so the two can never disagree)

// z64: the entry uses ZIP64 records; off64: its local header offset goes into the central ZIP64 extra
static void pbz_entry_flags(uint64_t size, uint64_t offset, int *z64, int *off64)
{
	*off64 = pb_zip_force_zip64 || offset >= PBZ_MAX32;
	*z64 = *off64 || size >= PBZ_MAX32;
}

static uint64_t pbz_local_len(size_t name_len, int z64)
{
	return PBZ_LOCAL_FIXED + (uint64_t)name_len + PBZ_UT_LEN + (z64 ? PBZ_Z64_LOCAL : 0u);
}

static uint64_t pbz_central_extra_len(int z64, int off64)
{
	return PBZ_UT_LEN + (z64 ? 4u + 16u + (off64 ? 8u : 0u) : 0u);
}

static uint64_t pbz_central_len(size_t name_len, int z64, int off64)
{
	return PBZ_CENTRAL_FIXED + (uint64_t)name_len + pbz_central_extra_len(z64, off64);
}

static int pbz_need_end64(size_t count, int any64, uint64_t cd_off, uint64_t cd_size)
{
	return pb_zip_force_zip64 || any64 || (uint64_t)count > 65534u || cd_off >= PBZ_MAX32 || cd_size >= PBZ_MAX32;
}

// Total archive size, or -1 when the entries can't be written (NULL or too long name, size overflow)
static int pbz_layout(const pb_zip_entry *entries, size_t count, uint64_t *total)
{
	uint64_t pos = 0, cd = 0;
	int any64 = 0;
	size_t i;
	if (count && !entries) return -1;
	for (i = 0; i < count; i++) {
		size_t n;
		int z64, off64;
		uint64_t head;
		if (!entries[i].name) return -1;
		n = strlen(entries[i].name);
		if (n > 0xFFFFu) return -1;
		pbz_entry_flags(entries[i].size, pos, &z64, &off64);
		any64 |= z64;
		head = pbz_local_len(n, z64) + (z64 ? PBZ_DD64 : PBZ_DD32);
		if (entries[i].size > UINT64_MAX / 4 || pos > UINT64_MAX / 4) return -1;   // absurd sizes
		pos += head + entries[i].size;
		cd += pbz_central_len(n, z64, off64);
	}
	if (pos > UINT64_MAX / 4 || cd > UINT64_MAX / 4) return -1;
	*total = pos + cd + (pbz_need_end64(count, any64, pos, cd) ? PBZ_EOCD64 + PBZ_LOC64 : 0u) + PBZ_EOCD;
	return 0;
}

uint64_t pb_zip_total_size(const pb_zip_entry *entries, size_t count)
{
	uint64_t total = 0;
	if (pbz_layout(entries, count, &total) != 0) return 0;
	return total;
}

// ---------------------------------------------------------------------------------------------------------------
// Times

static void pbz_dos_time(time_t t, uint16_t *dtime, uint16_t *ddate)
{
	struct tm tm;
	int sec;
	memset(&tm, 0, sizeof(tm));
	if (!localtime_r(&t, &tm) || tm.tm_year < 80) {   // before 1980: 1980-01-01 00:00:00
		*ddate = (uint16_t)((1u << 5) | 1u);
		*dtime = 0;
		return;
	}
	if (tm.tm_year > 207) {   // after 2107: 2107-12-31 23:59:58
		*ddate = (uint16_t)((127u << 9) | (12u << 5) | 31u);
		*dtime = (uint16_t)((23u << 11) | (59u << 5) | 29u);
		return;
	}
	sec = tm.tm_sec > 59 ? 59 : tm.tm_sec;   // leap second
	*ddate = (uint16_t)(((unsigned)(tm.tm_year - 80) << 9) | ((unsigned)(tm.tm_mon + 1) << 5) | (unsigned)tm.tm_mday);
	*dtime = (uint16_t)(((unsigned)tm.tm_hour << 11) | ((unsigned)tm.tm_min << 5) | ((unsigned)sec >> 1));
}

// Unix mtime for the 0x5455 extra (signed 32-bit there): clamped to 1970..2038
static uint32_t pbz_unix32(time_t t)
{
	long long v = (long long)t;
	if (v < 0) v = 0;
	if (v > 0x7FFFFFFFLL) v = 0x7FFFFFFFLL;
	return (uint32_t)v;
}

// ---------------------------------------------------------------------------------------------------------------
// Output: small records are gathered into one buffer so a client socket sees few, large writes

typedef struct {
	unsigned char *buf;
	size_t cap, len;
	pb_zip_emit_fn emit;
	void *ctx;
	uint64_t pos;   // bytes accepted so far (the archive offset)
} pbz_writer;

static int pbz_flush(pbz_writer *w)
{
	if (w->len) {
		if (w->emit(w->ctx, w->buf, w->len) != 0) return -1;
		w->len = 0;
	}
	return 0;
}

static int pbz_put(pbz_writer *w, const void *data, size_t n)
{
	if (n == 0) return 0;
	w->pos += n;
	if (n <= w->cap - w->len) {
		memcpy(w->buf + w->len, data, n);
		w->len += n;
		return 0;
	}
	if (pbz_flush(w) != 0) return -1;
	if (n < w->cap) {
		memcpy(w->buf, data, n);
		w->len = n;
		return 0;
	}
	return w->emit(w->ctx, data, n) != 0 ? -1 : 0;
}

static unsigned char *pbz_le16(unsigned char *p, unsigned v)
{
	p[0] = (unsigned char)(v & 0xFFu);
	p[1] = (unsigned char)((v >> 8) & 0xFFu);
	return p + 2;
}

static unsigned char *pbz_le32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)(v & 0xFFu);
	p[1] = (unsigned char)((v >> 8) & 0xFFu);
	p[2] = (unsigned char)((v >> 16) & 0xFFu);
	p[3] = (unsigned char)((v >> 24) & 0xFFu);
	return p + 4;
}

static unsigned char *pbz_le64(unsigned char *p, uint64_t v)
{
	p = pbz_le32(p, (uint32_t)(v & PBZ_MAX32));
	return pbz_le32(p, (uint32_t)(v >> 32));
}

static uint32_t pbz_u32(uint64_t v)
{
	return v >= PBZ_MAX32 ? PBZ_MAX32 : (uint32_t)v;
}

typedef struct {
	uint64_t offset;
	uint32_t crc;
	uint16_t dtime, ddate;
} pbz_record;

// ---------------------------------------------------------------------------------------------------------------
// Streaming

int pb_zip_stream(const pb_zip_entry *entries, size_t count, const pb_zip_io *io)
{
	pbz_writer w;
	pbz_record *rec = NULL;
	unsigned char *rbuf = NULL;
	unsigned char h[128], *q;
	uint64_t total = 0, cd_off, cd_size;
	size_t chunk, i;
	int rc = 0, any64 = 0, end64;

	memset(&w, 0, sizeof(w));
	if (!io || !io->emit || (count && !io->read)) return -4;
	if (pbz_layout(entries, count, &total) != 0) return -4;
	if (count > ((size_t)-1) / sizeof(pbz_record)) return -4;
	chunk = io->chunk ? io->chunk : PBZ_DEFAULT_CHUNK;
	if (chunk > PBZ_MAX_CHUNK) chunk = PBZ_MAX_CHUNK;

	rec = (pbz_record *)malloc((count ? count : 1) * sizeof(pbz_record));
	rbuf = (unsigned char *)malloc(chunk);
	w.buf = (unsigned char *)malloc(PBZ_OUTBUF);
	if (!rec || !rbuf || !w.buf) {
		rc = -4;
		goto out;
	}
	w.cap = PBZ_OUTBUF;
	w.emit = io->emit;
	w.ctx = io->ctx;

	for (i = 0; i < count; i++) {
		const pb_zip_entry *e = &entries[i];
		size_t n = strlen(e->name);
		uint64_t off = 0, size = e->size;
		uint32_t crc = 0;
		int z64, off64;
		long r;

		rec[i].offset = w.pos;
		pbz_entry_flags(size, w.pos, &z64, &off64);
		any64 |= z64;
		pbz_dos_time(e->mtime, &rec[i].dtime, &rec[i].ddate);

		q = pbz_le32(h, 0x04034b50u);
		q = pbz_le16(q, z64 ? 45u : 20u);   // version needed
		q = pbz_le16(q, PBZ_FLAGS);
		q = pbz_le16(q, 0);                 // stored
		q = pbz_le16(q, rec[i].dtime);
		q = pbz_le16(q, rec[i].ddate);
		q = pbz_le32(q, 0);                 // crc (in the descriptor)
		q = pbz_le32(q, z64 ? PBZ_MAX32 : 0u);
		q = pbz_le32(q, z64 ? PBZ_MAX32 : 0u);
		q = pbz_le16(q, (unsigned)n);
		q = pbz_le16(q, PBZ_UT_LEN + (z64 ? PBZ_Z64_LOCAL : 0u));
		if (pbz_put(&w, h, (size_t)(q - h)) || pbz_put(&w, e->name, n)) {
			rc = -1;
			goto out;
		}
		q = pbz_le16(h, 0x5455u);
		q = pbz_le16(q, 5);
		*q++ = 1;                           // mtime present
		q = pbz_le32(q, pbz_unix32(e->mtime));
		if (z64) {
			q = pbz_le16(q, 0x0001u);
			q = pbz_le16(q, 16);
			q = pbz_le64(q, size);          // uncompressed (known up front; see the top of this file)
			q = pbz_le64(q, size);          // compressed
		}
		if (pbz_put(&w, h, (size_t)(q - h))) {
			rc = -1;
			goto out;
		}

		if (io->open && io->open(io->ctx, i) != 0) {
			rc = -3;
			goto out;
		}
		while (off < size) {
			uint64_t left = size - off;
			size_t want = left < (uint64_t)chunk ? (size_t)left : chunk;
			r = io->read(io->ctx, i, off, rbuf, want);
			if (r <= 0 || (unsigned long)r > (unsigned long)want) {   // error, early end of file, or a bad reader
				rc = -2;
				break;
			}
			crc = pb_crc32(crc, rbuf, (size_t)r);
			if (pbz_put(&w, rbuf, (size_t)r)) {
				rc = -1;
				break;
			}
			off += (uint64_t)r;
		}
		if (rc == 0) {   // one more read must find the end of the file (it grew otherwise); a read error here is ignored
			r = io->read(io->ctx, i, size, rbuf, 1);
			if (r > 0) rc = -2;
		}
		if (io->close) io->close(io->ctx, i);
		if (rc) goto out;
		rec[i].crc = crc;

		q = pbz_le32(h, 0x08074b50u);
		q = pbz_le32(q, crc);
		if (z64) {
			q = pbz_le64(q, size);
			q = pbz_le64(q, size);
		} else {
			q = pbz_le32(q, (uint32_t)size);
			q = pbz_le32(q, (uint32_t)size);
		}
		if (pbz_put(&w, h, (size_t)(q - h))) {
			rc = -1;
			goto out;
		}
	}

	cd_off = w.pos;
	for (i = 0; i < count; i++) {
		const pb_zip_entry *e = &entries[i];
		size_t n = strlen(e->name);
		int z64, off64;
		unsigned ver;

		pbz_entry_flags(e->size, rec[i].offset, &z64, &off64);
		ver = z64 ? 45u : 20u;
		q = pbz_le32(h, 0x02014b50u);
		q = pbz_le16(q, 0x0300u | ver);     // made by: Unix
		q = pbz_le16(q, ver);
		q = pbz_le16(q, PBZ_FLAGS);
		q = pbz_le16(q, 0);
		q = pbz_le16(q, rec[i].dtime);
		q = pbz_le16(q, rec[i].ddate);
		q = pbz_le32(q, rec[i].crc);
		q = pbz_le32(q, z64 ? PBZ_MAX32 : (uint32_t)e->size);
		q = pbz_le32(q, z64 ? PBZ_MAX32 : (uint32_t)e->size);
		q = pbz_le16(q, (unsigned)n);
		q = pbz_le16(q, (unsigned)pbz_central_extra_len(z64, off64));
		q = pbz_le16(q, 0);                 // comment
		q = pbz_le16(q, 0);                 // disk
		q = pbz_le16(q, 0);                 // internal attributes
		q = pbz_le32(q, PBZ_ATTR);
		q = pbz_le32(q, off64 ? PBZ_MAX32 : (uint32_t)rec[i].offset);
		if (pbz_put(&w, h, (size_t)(q - h)) || pbz_put(&w, e->name, n)) {
			rc = -1;
			goto out;
		}
		q = pbz_le16(h, 0x5455u);
		q = pbz_le16(q, 5);
		*q++ = 1;
		q = pbz_le32(q, pbz_unix32(e->mtime));
		if (z64) {
			q = pbz_le16(q, 0x0001u);
			q = pbz_le16(q, off64 ? 24u : 16u);
			q = pbz_le64(q, e->size);       // uncompressed
			q = pbz_le64(q, e->size);       // compressed
			if (off64) q = pbz_le64(q, rec[i].offset);
		}
		if (pbz_put(&w, h, (size_t)(q - h))) {
			rc = -1;
			goto out;
		}
	}
	cd_size = w.pos - cd_off;

	end64 = pbz_need_end64(count, any64, cd_off, cd_size);
	if (end64) {
		uint64_t rec64 = w.pos;
		q = pbz_le32(h, 0x06064b50u);
		q = pbz_le64(q, PBZ_EOCD64 - 12u);  // size of the rest of this record
		q = pbz_le16(q, 0x0300u | 45u);
		q = pbz_le16(q, 45);
		q = pbz_le32(q, 0);                 // this disk
		q = pbz_le32(q, 0);                 // disk with the central directory
		q = pbz_le64(q, (uint64_t)count);
		q = pbz_le64(q, (uint64_t)count);
		q = pbz_le64(q, cd_size);
		q = pbz_le64(q, cd_off);
		q = pbz_le32(q, 0x07064b50u);       // locator
		q = pbz_le32(q, 0);
		q = pbz_le64(q, rec64);
		q = pbz_le32(q, 1);                 // total disks
		if (pbz_put(&w, h, (size_t)(q - h))) {
			rc = -1;
			goto out;
		}
	}
	q = pbz_le32(h, 0x06054b50u);
	q = pbz_le16(q, 0);
	q = pbz_le16(q, 0);
	if (pb_zip_force_zip64) {
		q = pbz_le16(q, 0xFFFFu);
		q = pbz_le16(q, 0xFFFFu);
		q = pbz_le32(q, PBZ_MAX32);
		q = pbz_le32(q, PBZ_MAX32);
	} else {
		unsigned c16 = count >= 0xFFFFu ? 0xFFFFu : (unsigned)count;
		q = pbz_le16(q, c16);
		q = pbz_le16(q, c16);
		q = pbz_le32(q, pbz_u32(cd_size));
		q = pbz_le32(q, pbz_u32(cd_off));
	}
	q = pbz_le16(q, 0);                     // comment
	if (pbz_put(&w, h, (size_t)(q - h)) || pbz_flush(&w)) {
		rc = -1;
		goto out;
	}
	if (w.pos != total) rc = -4;            // can't happen: the layout is shared; the caller closes the connection

out:
	free(w.buf);
	free(rbuf);
	free(rec);
	return rc;
}

// ---------------------------------------------------------------------------------------------------------------
// Unique names

typedef struct {
	const char *key;      // not owned
	uint32_t hash;
	unsigned char orig;   // the name appears in the input
	unsigned char used;   // the name is taken in the output
	unsigned long next;   // next " (n)" to try for duplicates of this name
} pbz_slot;

static int pbz_lower(int c)
{
	return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

static uint32_t pbz_ihash(const char *s)
{
	uint32_t h = 2166136261u;
	for (; *s; s++) {
		h ^= (uint32_t)pbz_lower((unsigned char)*s);
		h *= 16777619u;
	}
	return h;
}

static int pbz_ieq(const char *a, const char *b)
{
	for (;; a++, b++) {
		int x = pbz_lower((unsigned char)*a), y = pbz_lower((unsigned char)*b);
		if (x != y) return 0;
		if (x == 0) return 1;
	}
}

static pbz_slot *pbz_find(pbz_slot *t, size_t mask, const char *key, uint32_t hash)
{
	size_t i = (size_t)hash & mask;
	while (t[i].key) {
		if (t[i].hash == hash && pbz_ieq(t[i].key, key)) return &t[i];
		i = (i + 1) & mask;
	}
	return &t[i];
}

// "stem (k).ext" into out (which has room for strlen(name) + 24)
static void pbz_numbered(const char *name, unsigned long k, char *out)
{
	const char *dot = strrchr(name, '.');
	size_t stem, o;
	char digits[24];
	int nd = 0;
	if (!dot || dot == name) dot = name + strlen(name);   // no extension (or a dot file like ".hidden")
	stem = (size_t)(dot - name);
	memcpy(out, name, stem);
	o = stem;
	out[o++] = ' ';
	out[o++] = '(';
	do {
		digits[nd++] = (char)('0' + k % 10);
		k /= 10;
	} while (k && nd < (int)sizeof(digits));
	while (nd) out[o++] = digits[--nd];
	out[o++] = ')';
	strcpy(out + o, dot);
}

int pb_zip_unique_names(char **names, size_t count)
{
	pbz_slot *t;
	size_t cap = 16, mask, i;
	if (count == 0) return 0;
	if (!names) return -1;
	while (cap / 4 < count) {   // load factor <= 1/2 with every input name and every made-up name in the table
		if (cap > ((size_t)-1) / 2 / sizeof(pbz_slot)) return -1;
		cap *= 2;
	}
	mask = cap - 1;
	t = (pbz_slot *)calloc(cap, sizeof(pbz_slot));
	if (!t) return -1;

	for (i = 0; i < count; i++) {   // every input name is reserved, so a made-up name never takes a later real one
		uint32_t h;
		pbz_slot *s;
		if (!names[i]) continue;
		h = pbz_ihash(names[i]);
		s = pbz_find(t, mask, names[i], h);
		if (!s->key) {
			s->key = names[i];   // the first occurrence: it always keeps its name, so the pointer stays valid
			s->hash = h;
			s->orig = 1;
		}
	}
	for (i = 0; i < count; i++) {
		pbz_slot *s;
		unsigned long k;
		char *cand;
		if (!names[i]) continue;
		s = pbz_find(t, mask, names[i], pbz_ihash(names[i]));
		if (!s->used) {
			s->used = 1;
			continue;
		}
		cand = (char *)malloc(strlen(names[i]) + 24);
		if (!cand) {
			free(t);
			return -1;
		}
		for (k = s->next < 2 ? 2 : s->next;; k++) {
			uint32_t h;
			pbz_slot *c;
			pbz_numbered(names[i], k, cand);
			h = pbz_ihash(cand);
			c = pbz_find(t, mask, cand, h);
			if (c->key) continue;   // an input name or a name made earlier
			c->key = cand;
			c->hash = h;
			c->used = 1;
			s->next = k + 1;
			break;
		}
		free(names[i]);
		names[i] = cand;
	}
	free(t);
	return 0;
}
