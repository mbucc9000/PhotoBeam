// PBServer.m: the portal's HTTP/1.1 server (DESIGN.md sections 2 to 4).
//
// Threads. Main owns the state machine (start/stop, Wi-Fi changes, retries, Bonjour, the 10 Hz stats timer, the
// history). Binding runs on a private serial queue (the port 80 helper can take a moment). One listener thread per
// listening socket polls the socket and a wake pipe, accepts, and starts one detached pthread per connection.
// Connection threads use blocking I/O with poll() deadlines, own one 256 KB buffer (32 KB for request heads, the
// rest for bodies), and never touch UIKit. Main never waits on a connection thread.
//
// Stopping. -stop marks the listener stopped and writes to its wake pipe; the listener thread closes its own socket
// (no other thread ever closes it, so its number can't be reused under it). Every live connection fd sits in a
// locked table; stop shuts each one down, so blocked reads and writes return at once. A connection thread takes
// its fd out of the table (under the lock) before it closes it, so stop never shuts down a reused fd number.
#import "PBServer.h"
#import "PBLibrary.h"
#import "PBLog.h"
#import "PBNetwork.h"
#import "PBSettings.h"
#import "PBTrust.h"
#import "PBDeletes.h"
#import "PBCert.h"
#import <Security/Security.h>
#import <Security/SecureTransport.h>
#import <CommonCrypto/CommonDigest.h>
#include "pb_http.h"
#include "pb_x509.h"
#include "pb_zip.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <libkern/OSAtomic.h>
#include <mach/mach_time.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PB_HELPER_PATH "/usr/libexec/photobeambind"

enum {
	kPBMaxConnections = 24,
	kPBMaxPerAddress = 16,            // from one device: 6 thumbnails, 3 originals, polls, a long poll, video ranges
	kPBConnSlots = kPBMaxConnections + 8,   // also holds connections closed to make room, until their threads end
	kPBMemSize = 256 * 1024,          // per connection: request area + I/O area
	kPBReqArea = 32 * 1024,           // request heads (max 16 KB) plus whatever arrives right behind them
	kPBMaxRequests = 1000,            // per connection
	kPBFirstPort = 8080,              // fallback ports when the helper can't give us 80
	kPBLastPort = 8089,
	kPBFirstTLSPort = 8443,           // fallback ports for the secure address when 443 can't be had
	kPBLastTLSPort = 8449,
	kPBBacklog = 64,
	kPBZipChunk = 128 * 1024,
	kPBHistoryMax = 100,
	kPBMaxZipItems = 5000,
	kPBDoneJobsMax = 64,              // finished download jobs /api/status lists
};

static const double kPBIdleSeconds = 15;      // keep-alive: wait this long for the next request
static const double kPBHeadSeconds = 20;      // a whole header block must arrive within this
static const int kPBBodyMs = 20000;           // body inactivity
static const double kPBSmallBodySeconds = 30;  // a whole small body (pair, zip form) must arrive within this
static const int kPBRecvTimeout = 20;         // SO_RCVTIMEO backstop
static const int kPBSendTimeout = 30;         // SO_SNDTIMEO
static const double kPBLingerSeconds = 2;     // read-and-discard after our last response before closing
static const long long kPBLingerMax = 4LL * 1024 * 1024;
static const long long kPBDrainMax = 32LL * 1024 * 1024;   // an unread body this small is read before an early answer
static const double kPBDrainSeconds = 30;
static const double kPBEvictIdle = 1;         // a connection idle this long may be closed to make room
static const double kPBLateSaveCleanup = 1800;   // a Camera Roll save past its wait keeps its file this long
static const long long kPBMaxUpload = 4LL * 1024 * 1024 * 1024;
static const long long kPBMaxPhotoUpload = 64LL * 1024 * 1024;   // same cap as PBLibrary's image save
static const long long kPBZipBodyCap = 512 * 1024;
static const long long kPBPairBodyCap = 4096;
static const long long kPBDeleteBodyCap = 256 * 1024;   // 5000 ids in JSON is about 200 KB
static const long long kPBFreeMargin = 100LL * 1024 * 1024;
static const double kPBPairWait = 25;
static const double kPBSeenWindow = 10;       // a computer is "connected" if it made a request this recently
static const double kPBBusyWindow = 0.5;
static const double kPBEmaTau = 0.7;
static const NSTimeInterval kPBRetryDelay = 10;
static const NSTimeInterval kPBLibraryWait = 8;
static const double kPBHandshakeSeconds = 15;  // a TLS handshake must finish within this

static const char kPBCSP[] = "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; "
                             "style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
                             "frame-ancestors 'none'";

static NSString *const kPBDeniedMessage =
	@"PhotoBeam isn't allowed to see your photos. Turn it on in Settings > Privacy > Photos.";

#pragma mark - shared state for connection threads

// Byte counters (8-byte aligned for the 64-bit atomics on armv7). All: every byte in or out. Media: file bodies
// only (thumbs, previews, originals, ZIPs, uploads), which is what "busy" means.
static volatile int64_t gPBBytesAll __attribute__((aligned(8)));
static volatile int64_t gPBBytesMedia __attribute__((aligned(8)));
static volatile int64_t gPBUploadReserved __attribute__((aligned(8)));
static volatile int32_t gPBHttpsPort;   // the secure address's port while its listener runs, else 0   // bytes promised to uploads in flight

typedef struct {
	int fd;
	in_addr_t peer;             // the computer's address (network order)
	double idleSince;           // PBNow() when it began waiting for its next request; 0 while busy
	BOOL evicted;               // shut down to make room and on its way out: no longer counted
} PBConnSlot;

static pthread_mutex_t gPBLock = PTHREAD_MUTEX_INITIALIZER;   // guards everything below; never held while blocking
static PBConnSlot gPBConns[kPBConnSlots];
static int gPBConnCount;
static NSMutableDictionary *gPBSeen;        // "t:<token prefix>" or "i:<ip>" -> NSNumber (PBNow() of the last request)
static NSMutableArray *gPBActivities;       // of PBActivity, oldest first
static NSMutableDictionary *gPBPairOwners;  // pair request id -> @[ip, NSNumber created]
static NSMutableArray *gPBDoneJobs;         // download job ids whose whole body was sent, oldest first (max 64)

static double PBNow(void) {
	static mach_timebase_info_data_t tb;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ mach_timebase_info(&tb); });
	return (double)mach_absolute_time() * (double)tb.numer / (double)tb.denom / 1e9;
}

static int64_t PBAtomicRead(volatile int64_t *v) {
	return OSAtomicAdd64Barrier(0, v);
}

// The connection (from peer, or from anyone when anyPeer) that has waited longest for its next request, if that
// has been at least kPBEvictIdle; -1 if none. Lock held.
static int PBIdlestConnLocked(in_addr_t peer, BOOL anyPeer, double now) {
	int best = -1;
	for (int i = 0; i < gPBConnCount; i++) {
		const PBConnSlot *s = &gPBConns[i];
		if (s->evicted || s->idleSince <= 0 || now - s->idleSince < kPBEvictIdle) continue;
		if (!anyPeer && s->peer != peer) continue;
		if (best < 0 || s->idleSince < gPBConns[best].idleSince) best = i;
	}
	return best;
}

// Lock held. Its thread sees the end of the stream, takes it out of the table and closes it.
static void PBEvictConnLocked(int i) {
	gPBConns[i].evicted = YES;
	shutdown(gPBConns[i].fd, SHUT_RDWR);
}

// Takes a new connection into the table. When the table, or this computer's share of it, is full, the connection
// idle the longest makes room (a browser opens a new one when it needs it again), so idle keep-alive connections
// can't lock anyone out. NO when nothing can make room (all busy): the new one is then closed at once.
static BOOL PBRegisterConn(int fd, in_addr_t peer) {
	BOOL ok = NO;
	double now = PBNow();
	pthread_mutex_lock(&gPBLock);
	if (gPBConnCount < kPBConnSlots) {
		int live = 0, mine = 0;
		for (int i = 0; i < gPBConnCount; i++) {
			if (gPBConns[i].evicted) continue;
			live++;
			if (gPBConns[i].peer == peer) mine++;
		}
		ok = YES;
		if (mine >= kPBMaxPerAddress) {
			int v = PBIdlestConnLocked(peer, NO, now);
			if (v >= 0) {
				PBEvictConnLocked(v);
				live--;
			} else {
				ok = NO;
			}
		}
		if (ok && live >= kPBMaxConnections) {
			int v = PBIdlestConnLocked(peer, YES, now);
			if (v >= 0) PBEvictConnLocked(v);
			else ok = NO;
		}
		if (ok) {
			PBConnSlot *s = &gPBConns[gPBConnCount++];
			s->fd = fd;
			s->peer = peer;
			s->idleSince = 0;
			s->evicted = NO;
		}
	}
	pthread_mutex_unlock(&gPBLock);
	return ok;
}

static void PBUnregisterConn(int fd) {
	pthread_mutex_lock(&gPBLock);
	for (int i = 0; i < gPBConnCount; i++) {
		if (gPBConns[i].fd == fd) {
			gPBConns[i] = gPBConns[--gPBConnCount];
			break;
		}
	}
	pthread_mutex_unlock(&gPBLock);
}

// A connection thread: waiting for its next request (it may then be closed to make room), or busy again.
static void PBSetConnIdle(int fd, BOOL idle) {
	double now = idle ? PBNow() : 0;
	pthread_mutex_lock(&gPBLock);
	for (int i = 0; i < gPBConnCount; i++) {
		if (gPBConns[i].fd == fd) {
			gPBConns[i].idleSince = now;
			break;
		}
	}
	pthread_mutex_unlock(&gPBLock);
}

static void PBShutdownAllConnections(void) {
	pthread_mutex_lock(&gPBLock);
	for (int i = 0; i < gPBConnCount; i++) shutdown(gPBConns[i].fd, SHUT_RDWR);
	pthread_mutex_unlock(&gPBLock);
}

static void PBMarkSeen(NSString *key) {
	if (!key.length) return;
	NSNumber *now = @(PBNow());
	pthread_mutex_lock(&gPBLock);
	if (!gPBSeen) gPBSeen = [NSMutableDictionary dictionary];
	gPBSeen[key] = now;
	pthread_mutex_unlock(&gPBLock);
}

@interface PBActivity : NSObject
@property (nonatomic, copy) NSString *text;
@end

@implementation PBActivity
@end

static PBActivity *PBActivityBegin(NSString *text) {
	PBActivity *a = [[PBActivity alloc] init];
	a.text = text;
	pthread_mutex_lock(&gPBLock);
	if (!gPBActivities) gPBActivities = [NSMutableArray array];
	[gPBActivities addObject:a];
	pthread_mutex_unlock(&gPBLock);
	return a;
}

static void PBActivityEnd(PBActivity *a) {
	if (!a) return;
	pthread_mutex_lock(&gPBLock);
	[gPBActivities removeObjectIdenticalTo:a];
	pthread_mutex_unlock(&gPBLock);
}

static void PBSetPairOwner(NSString *requestId, NSString *ip) {
	double now = PBNow();
	pthread_mutex_lock(&gPBLock);
	if (!gPBPairOwners) gPBPairOwners = [NSMutableDictionary dictionary];
	NSMutableArray *old = [NSMutableArray array];
	for (NSString *k in gPBPairOwners) {
		if (now - [gPBPairOwners[k][1] doubleValue] > 600) [old addObject:k];
	}
	[gPBPairOwners removeObjectsForKeys:old];
	gPBPairOwners[requestId] = @[ ip ?: @"", @(now) ];
	pthread_mutex_unlock(&gPBLock);
}

static NSString *PBPairOwner(NSString *requestId) {
	NSString *ip = nil;
	pthread_mutex_lock(&gPBLock);
	ip = gPBPairOwners[requestId][0];
	pthread_mutex_unlock(&gPBLock);
	return ip;
}

// Download jobs (DESIGN 3): the page tags each download with ?job= (or a "job" form field on /api/zip) and learns
// from /api/status which ones the iPhone sent in full. The "job" value from a raw query or form body when it is 8 to
// 32 of [0-9a-f]; nil otherwise (anything else is ignored, not an error).
static NSString *PBJobId(const char *query) {
	char v[40];
	long n = query ? pb_http_query(query, "job", v, sizeof v) : -1;
	if (n < 8 || n > 32) return nil;
	for (long i = 0; i < n; i++) {
		if (!((v[i] >= '0' && v[i] <= '9') || (v[i] >= 'a' && v[i] <= 'f'))) return nil;
	}
	return [[NSString alloc] initWithBytes:v length:(NSUInteger)n encoding:NSASCIIStringEncoding];
}

// A download's whole body went out: remember its job (the newest 64, oldest first; a repeat moves to the end).
static void PBJobDone(NSString *job) {
	if (!job.length) return;
	pthread_mutex_lock(&gPBLock);
	if (!gPBDoneJobs) gPBDoneJobs = [NSMutableArray array];
	[gPBDoneJobs removeObject:job];
	[gPBDoneJobs addObject:job];
	while (gPBDoneJobs.count > kPBDoneJobsMax) [gPBDoneJobs removeObjectAtIndex:0];
	pthread_mutex_unlock(&gPBLock);
}

static NSArray *PBDoneJobs(void) {
	pthread_mutex_lock(&gPBLock);
	NSArray *list = gPBDoneJobs ? [gPBDoneJobs copy] : @[];
	pthread_mutex_unlock(&gPBLock);
	return list;
}

#pragma mark - socket I/O (every byte goes through these two)

// A connection thread on the secure address registers its SecureTransport context here; PBSendAll and PBRecv then
// go through it for that fd (DESIGN 4.7). One context per thread, set before the first byte and cleared at the end.
typedef struct {
	SSLContextRef ctx;
	int fd;
	double deadline;   // PBNow() by which the current handshake, read or write must be done (0 = none)
} PBTLSConn;


// Waits until fd is readable (or writable) or the connection's deadline passes. NO on timeout or error.
static BOOL PBTLSWait(PBTLSConn *t, BOOL write) {
	for (;;) {
		int ms = 20000;
		if (t->deadline > 0) {
			double left = t->deadline - PBNow();
			if (left <= 0) return NO;
			ms = (int)(left * 1000.0) + 1;
		}
		struct pollfd p;
		p.fd = t->fd;
		p.events = write ? POLLOUT : POLLIN;
		p.revents = 0;
		int r = poll(&p, 1, ms);
		if (r < 0 && errno == EINTR) continue;
		return r > 0;
	}
}

static pthread_key_t gPBTLSKey;
static pthread_once_t gPBTLSOnce = PTHREAD_ONCE_INIT;

static void PBTLSKeyInit(void) {
	pthread_key_create(&gPBTLSKey, NULL);
}

static PBTLSConn *PBTLSFor(int fd) {
	pthread_once(&gPBTLSOnce, PBTLSKeyInit);
	PBTLSConn *t = pthread_getspecific(gPBTLSKey);
	return (t && t->fd == fd && t->ctx) ? t : NULL;
}

// SecureTransport's I/O on the blocking socket (SO_RCVTIMEO / SO_SNDTIMEO bound every wait).
static OSStatus PBTLSRead(SSLConnectionRef conn, void *data, size_t *len) {
	PBTLSConn *t = (PBTLSConn *)conn;
	int fd = t->fd;
	size_t want = *len, got = 0;
	while (got < want) {
		ssize_t n = recv(fd, (uint8_t *)data + got, want - got, MSG_DONTWAIT);   // poll only when nothing is there
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (!PBTLSWait(t, NO)) {
				*len = got;
				return errSSLWouldBlock;
			}
			continue;
		}
		if (n > 0) {
			got += (size_t)n;
			OSAtomicAdd64Barrier(n, &gPBBytesAll);
			continue;
		}
		*len = got;
		if (n == 0) return errSSLClosedGraceful;
		if (errno == EINTR) continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK) return errSSLWouldBlock;
		return errSSLClosedAbort;
	}
	*len = got;
	return noErr;
}

static OSStatus PBTLSWrite(SSLConnectionRef conn, const void *data, size_t *len) {
	PBTLSConn *t = (PBTLSConn *)conn;
	int fd = t->fd;
	size_t want = *len, put = 0;
	while (put < want) {
		ssize_t n = send(fd, (const uint8_t *)data + put, want - put, MSG_DONTWAIT);   // poll only when the buffer is full
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (!PBTLSWait(t, YES)) {
				*len = put;
				return errSSLWouldBlock;
			}
			continue;
		}
		if (n > 0) {
			put += (size_t)n;
			continue;
		}
		*len = put;
		if (n < 0 && errno == EINTR) continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return errSSLWouldBlock;
		return errSSLClosedAbort;
	}
	*len = put;
	return noErr;
}

// Which suites to offer (DESIGN 4.7). Mode from defaults key "tlsCipherMode" (for testing over SSH):
// 0 = AES-CBC with RSA key exchange only (TLS_RSA_WITH_AES_*_CBC_SHA[256]): the safest bet for iOS 6's server code;
// 1 = mode 0 plus ECDHE-RSA AES-CBC; 2 = everything AES that iOS lists; 3 = RSA AES-CBC with SHA-1 MACs only
// AES-128 only (002f); 5 = 002f + 0035; 4 = mode 5 plus ECDHE-RSA AES-CBC-SHA (c013, c014). Default 3 (Safari 26
// used 0035 when both were offered, 2026-12-12; 002f is cheaper on the iPod's A5).
// iOS 6's server can't do ECDHE (-9801 negotiation) and sends no RFC 5746 renegotiation_info (Safari accepts that),
// so RSA key exchange it is; that needs the identity PBCert makes with SecIdentityCreate (see PBMakeIdentity).
static void PBTLSPickCiphers(SSLContextRef ctx) {
	NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
	int mode = [ud objectForKey:@"tlsCipherMode"] ? (int)[ud integerForKey:@"tlsCipherMode"] : 3;
	size_t n = 0;
	if (SSLGetNumberSupportedCiphers(ctx, &n) != noErr || !n) return;
	SSLCipherSuite *all = calloc(n, sizeof *all), *keep = calloc(n, sizeof *keep);
	size_t k = 0;
	if (all && keep && SSLGetSupportedCiphers(ctx, all, &n) == noErr) {
		static volatile int32_t listed;
		if (OSAtomicCompareAndSwap32Barrier(0, 1, &listed)) {
			NSMutableString *l = [NSMutableString string];
			for (size_t i = 0; i < n; i++) [l appendFormat:@"%04x ", (unsigned)all[i]];
			PBLog(@"server: TLS suites iOS supports: %@(mode %d)", l, mode);
		}
		for (size_t i = 0; i < n; i++) {
			BOOL rsaCBC = all[i] == TLS_RSA_WITH_AES_128_CBC_SHA || all[i] == TLS_RSA_WITH_AES_256_CBC_SHA ||
			              all[i] == TLS_RSA_WITH_AES_128_CBC_SHA256 || all[i] == TLS_RSA_WITH_AES_256_CBC_SHA256;
			BOOL ecdheCBC = all[i] == TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA || all[i] == TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA ||
			                all[i] == TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 || all[i] == TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384;
			BOOL gcm = all[i] == TLS_RSA_WITH_AES_128_GCM_SHA256 || all[i] == TLS_RSA_WITH_AES_256_GCM_SHA384 ||
			           all[i] == TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 || all[i] == TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384;
			BOOL sha1 = all[i] == TLS_RSA_WITH_AES_128_CBC_SHA || all[i] == TLS_RSA_WITH_AES_256_CBC_SHA;
			BOOL ecdheSha1 = all[i] == TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA || all[i] == TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA;
			BOOL take = mode == 3 ? all[i] == TLS_RSA_WITH_AES_128_CBC_SHA   // AES-128: less CPU on the A5
			          : mode == 5 ? sha1 : mode == 4 ? (sha1 || ecdheSha1)
			          : (rsaCBC || (mode >= 1 && ecdheCBC) || (mode >= 2 && gcm));
			if (take) keep[k++] = all[i];
		}
		if (k) SSLSetEnabledCiphers(ctx, keep, k);
	}
	free(all);
	free(keep);
}

// Sends everything or fails. Counts bytes (media = a file body, for the "busy" lamp).
static BOOL PBSendAll(int fd, const void *data, size_t len, BOOL media) {
	const uint8_t *p = data;
	PBTLSConn *tls = PBTLSFor(fd);
	if (tls) {
		while (len > 0) {
			size_t want = len > (1u << 20) ? (1u << 20) : len, put = 0;
			tls->deadline = PBNow() + kPBSendTimeout;
			OSStatus st = SSLWrite(tls->ctx, p, want, &put);
			tls->deadline = 0;
			if (put > 0) {
				OSAtomicAdd64Barrier((int64_t)put, &gPBBytesAll);
				if (media) OSAtomicAdd64Barrier((int64_t)put, &gPBBytesMedia);
				p += put;
				len -= put;
			}
			if (st != noErr) return NO;   // a stall past the send timeout fails, as on the plain address
		}
		return YES;
	}
	while (len > 0) {
		size_t want = len > (1u << 20) ? (1u << 20) : len;
		ssize_t n = send(fd, p, want, 0);
		if (n < 0) {
			if (errno == EINTR) continue;
			return NO;   // EPIPE/ECONNRESET, or EAGAIN after SO_SNDTIMEO (the computer stopped reading)
		}
		if (n == 0) return NO;
		OSAtomicAdd64Barrier(n, &gPBBytesAll);
		if (media) OSAtomicAdd64Barrier(n, &gPBBytesMedia);
		p += n;
		len -= (size_t)n;
	}
	return YES;
}

// Waits up to timeoutMs for data, then reads. > 0 bytes, 0 at end of stream, -1 on error or timeout (errno
// ETIMEDOUT).
static ssize_t PBRecv(int fd, void *buf, size_t len, int timeoutMs) {
	PBTLSConn *tls = PBTLSFor(fd);
	if (tls) {
		size_t buffered = 0;
		if (SSLGetBufferedReadSize(tls->ctx, &buffered) != noErr) buffered = 0;
		if (!buffered) {
			for (;;) {
				struct pollfd p;
				p.fd = fd;
				p.events = POLLIN;
				p.revents = 0;
				int r = poll(&p, 1, timeoutMs < 0 ? 0 : timeoutMs);
				if (r < 0 && errno == EINTR) continue;
				if (r < 0) return -1;
				if (r == 0) {
					errno = ETIMEDOUT;
					return -1;
				}
				break;
			}
		}
		if (buffered && len > buffered) len = buffered;   // never wait for a further record when some are ready
		size_t got = 0;
		tls->deadline = PBNow() + (timeoutMs > 0 ? timeoutMs / 1000.0 : 0) + 5;   // a record that started must end
		OSStatus st = SSLRead(tls->ctx, buf, len, &got);
		tls->deadline = 0;
		if (got > 0) return (ssize_t)got;   // (gPBBytesAll counted the ciphertext in PBTLSRead)
		if (st == errSSLClosedGraceful || st == errSSLClosedNoNotify) return 0;
		if (st == errSSLWouldBlock) errno = ETIMEDOUT;
		else errno = ECONNRESET;
		return -1;
	}
	for (;;) {
		struct pollfd p;
		p.fd = fd;
		p.events = POLLIN;
		p.revents = 0;
		int r = poll(&p, 1, timeoutMs < 0 ? 0 : timeoutMs);
		if (r < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (r == 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		ssize_t n = recv(fd, buf, len, 0);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			errno = ETIMEDOUT;
			return -1;
		}
		if (n > 0) OSAtomicAdd64Barrier(n, &gPBBytesAll);
		return n;
	}
}

static BOOL PBWriteFileAll(int fd, const uint8_t *p, size_t len) {
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return NO;
		}
		if (n == 0) {
			errno = EIO;
			return NO;
		}
		p += n;
		len -= (size_t)n;
	}
	return YES;
}

#pragma mark - small helpers

static NSString *PBAppVersion(void) {
	static NSString *v;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		id x = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
		v = ([x isKindOfClass:[NSString class]] && [(NSString *)x length]) ? [x copy] : @"1.0.0";
	});
	return v;
}

static NSString *PBAccessString(PBAccess a) {
	switch (a) {
	case PBAccessAllowed: return @"allowed";
	case PBAccessDenied: return @"denied";
	default: return @"unknown";
	}
}

// "0123ABCD-...": exactly 36 of [A-Fa-f0-9-], uppercased. nil otherwise.
static NSString *PBItemIdFromC(const char *s, size_t n) {
	if (!s || n != 36) return nil;
	char up[37];
	for (size_t i = 0; i < 36; i++) {
		char c = s[i];
		if (c >= 'a' && c <= 'f') c = (char)(c - 32);
		else if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || c == '-')) return nil;
		up[i] = c;
	}
	up[36] = 0;
	return [NSString stringWithUTF8String:up];
}

static NSString *PBItemId(const char *s) {
	return s ? PBItemIdFromC(s, strlen(s)) : nil;
}

static BOOL PBIsHexString(const char *s, size_t n) {
	if (!s || strlen(s) != n) return NO;
	for (size_t i = 0; i < n; i++) {
		char c = s[i];
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return NO;
	}
	return YES;
}

// Splits "host" or "host:port" (no IPv6 literal, user info or path). The host is lowercased into out, without one
// trailing dot; *port is 0 when none was given.
static BOOL PBSplitHost(const char *s, char *out, size_t outlen, int *port) {
	size_t n = strlen(s);
	const char *colon = memchr(s, ':', n);
	size_t hl = colon ? (size_t)(colon - s) : n;
	if (hl == 0 || hl >= outlen) return NO;
	for (size_t i = 0; i < hl; i++) {
		char c = s[i];
		if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) return NO;
		out[i] = c;
	}
	if (hl > 1 && out[hl - 1] == '.') hl--;
	out[hl] = 0;
	*port = 0;
	if (colon) {
		const char *p = colon + 1;
		size_t pl = strlen(p);
		if (pl == 0 || pl > 5) return NO;
		long v = 0;
		for (size_t i = 0; i < pl; i++) {
			if (p[i] < '0' || p[i] > '9') return NO;
			v = v * 10 + (p[i] - '0');
		}
		if (v < 1 || v > 65535) return NO;
		*port = (int)v;
	}
	return YES;
}

// "Chrome on Windows" from a User-Agent, or nil. Edge, Opera and Vivaldi say "Chrome" too, so they go first; the
// phones say "Mac OS X" too, so they go before Mac.
static NSString *PBGuessComputer(const char *ua) {
	if (!ua || !*ua) return nil;
	NSString *browser = nil, *os = nil;
	if (strstr(ua, "Edg/") || strstr(ua, "Edge/") || strstr(ua, "EdgA/")) browser = @"Edge";
	else if (strstr(ua, "OPR/") || strstr(ua, "Opera")) browser = @"Opera";
	else if (strstr(ua, "Vivaldi/")) browser = @"Vivaldi";
	else if (strstr(ua, "Firefox/") || strstr(ua, "FxiOS/")) browser = @"Firefox";
	else if (strstr(ua, "Chrome/") || strstr(ua, "CriOS/") || strstr(ua, "Chromium/")) browser = @"Chrome";
	else if (strstr(ua, "Safari/")) browser = @"Safari";
	if (strstr(ua, "Windows")) os = @"Windows";
	else if (strstr(ua, "CrOS")) os = @"Chromebook";
	else if (strstr(ua, "Android")) os = @"Android";
	else if (strstr(ua, "iPhone")) os = @"iPhone";
	else if (strstr(ua, "iPad")) os = @"iPad";
	else if (strstr(ua, "Macintosh") || strstr(ua, "Mac OS X")) os = @"Mac";
	else if (strstr(ua, "Linux")) os = @"Linux";
	if (browser && os) return [NSString stringWithFormat:@"%@ on %@", browser, os];
	if (browser) return browser;
	if (os) return [NSString stringWithFormat:@"Browser on %@", os];
	return nil;
}

// pb_http_safe_filename, except that a name too long for its 120 bytes keeps its extension (letters and digits,
// at most 15): the stem is cut, not ".jpg" (the type of an upload is decided by it). out needs 32 bytes or more.
static void PBSafeFilename(const char *in, char *out, size_t outlen) {
	pb_http_safe_filename(in, out, outlen);
	if (!in || outlen < 32) return;
	size_t cap = outlen - 1 < 120 ? outlen - 1 : 120;   // pb_http_safe_filename's limit
	const char *dot = strrchr(in, '.');
	if (strlen(in) <= cap || !dot || dot == in) return;  // nothing was cut (a clean name never grows)
	const char *ext = dot + 1;
	size_t el = strlen(ext), ol = strlen(out);
	if (el == 0 || el > 15) return;
	for (size_t i = 0; i < el; i++) {
		char c = ext[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return;
	}
	if (ol > el && out[ol - el - 1] == '.' && memcmp(out + ol - el, ext, el) == 0) return;   // still has it
	char stem[1024];
	size_t sl = (size_t)(dot - in);
	if (sl >= sizeof stem) return;
	memcpy(stem, in, sl);
	stem[sl] = 0;
	pb_http_safe_filename(stem, out, cap - el);   // at most cap - el - 1 bytes: room for "." and the extension
	ol = strlen(out);
	out[ol] = '.';
	memcpy(out + ol + 1, ext, el + 1);
}

// Content-Disposition with a plain ASCII fallback name and the real UTF-8 name (RFC 6266 / 5987).
static NSString *PBContentDisposition(BOOL isInline, NSString *name) {
	char safe[256];
	PBSafeFilename(name.UTF8String ?: "", safe, sizeof safe);
	char ascii[256];
	size_t j = 0;
	for (size_t i = 0; safe[i] && j < sizeof ascii - 1;) {
		unsigned char ch = (unsigned char)safe[i];
		if (ch < 0x80) {
			ascii[j++] = (ch < 0x20 || ch == 0x7F || ch == '"' || ch == '\\' || ch == '%') ? '_' : (char)ch;
			i++;
		} else {
			ascii[j++] = '_';   // one '_' per UTF-8 character
			i++;
			while (safe[i] && ((unsigned char)safe[i] & 0xC0) == 0x80) i++;
		}
	}
	ascii[j] = 0;
	NSMutableString *pct = [NSMutableString stringWithCapacity:strlen(safe) * 3];
	for (size_t i = 0; safe[i]; i++) {
		unsigned char ch = (unsigned char)safe[i];
		BOOL plain = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
		             (ch && strchr("!#$&+-.^_`|~", ch) != NULL);
		if (plain) [pct appendFormat:@"%c", ch];
		else [pct appendFormat:@"%%%02X", ch];
	}
	return [NSString stringWithFormat:@"%s; filename=\"%s\"; filename*=UTF-8''%@", isInline ? "inline" : "attachment",
	                                  ascii, pct];
}

static NSString *PBSafeName(const char *raw) {
	char safe[256];
	PBSafeFilename(raw ?: "", safe, sizeof safe);
	NSString *s = [NSString stringWithUTF8String:safe];
	return s.length ? s : @"file";
}

static NSString *PBItemsText(NSUInteger n) {
	return n == 1 ? @"1 item" : [NSString stringWithFormat:@"%lu items", (unsigned long)n];
}

static NSString *PBStatusSentence(int status) {
	switch (status) {
	case 400: return @"That request didn't make sense.";
	case 408: return @"The request took too long.";
	case 411: return @"Send the request with a Content-Length.";
	case 414: return @"That address is too long.";
	case 417: return @"That Expect header isn't supported.";
	case 431: return @"The request headers are too large.";
	case 501: return @"That method isn't supported.";
	case 505: return @"Only HTTP/1.0 and HTTP/1.1 are supported.";
	default: return @"Something went wrong.";
	}
}

// Static web files: listed once from the bundle's web folder; only names in this list are ever served.
static BOOL PBIsStaticName(NSString *name) {
	if (name.length == 0 || name.length > 100 || [name hasPrefix:@"."]) return NO;
	NSCharacterSet *ok =
		[NSCharacterSet characterSetWithCharactersInString:
			@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
	return [name rangeOfCharacterFromSet:[ok invertedSet]].location == NSNotFound;
}

static NSDictionary *PBWebFiles(void) {
	static NSDictionary *files;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		NSMutableDictionary *m = [NSMutableDictionary dictionary];
		NSString *dir = [[NSBundle mainBundle] pathForResource:@"web" ofType:nil];
		NSArray *names = dir ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:NULL] : nil;
		unsigned long long total = 0;
		for (NSString *name in names) {
			if (!PBIsStaticName(name)) continue;
			NSString *path = [dir stringByAppendingPathComponent:name];
			struct stat st;
			if (lstat(path.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) continue;
			if (st.st_size > 4 * 1024 * 1024 || total + (unsigned long long)st.st_size > 16 * 1024 * 1024) continue;
			NSData *d = [NSData dataWithContentsOfFile:path];
			if (!d) continue;
			total += d.length;
			m[name] = d;
		}
		// The page asks for static files with "?v=<app version>" and they are cached for a day; a new build with the
		// same version would keep the old script. So the version tag becomes a hash of what is actually bundled.
		NSData *page = m[@"index.html"];
		if (page) {
			CC_SHA256_CTX c;
			CC_SHA256_Init(&c);
			for (NSString *name in [[m allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
				NSData *d = m[name];
				CC_SHA256_Update(&c, d.bytes, (CC_LONG)d.length);
			}
			uint8_t h[32];
			CC_SHA256_Final(h, &c);
			NSString *tag = [NSString stringWithFormat:@"?v=%02x%02x%02x%02x%02x%02x", h[0], h[1], h[2], h[3], h[4], h[5]];
			NSString *html = [[NSString alloc] initWithData:page encoding:NSUTF8StringEncoding];
			NSString *was = [@"?v=" stringByAppendingString:PBAppVersion()];
			if (html) m[@"index.html"] = [[html stringByReplacingOccurrencesOfString:was withString:tag]
				dataUsingEncoding:NSUTF8StringEncoding];
		}
		files = [m copy];
		if (!files[@"index.html"]) PBLogE(@"server: the web folder has no index.html (%lu files)", (unsigned long)m.count);
	});
	return files;
}

#pragma mark - PBTransfer

@interface PBTransfer ()
- (instancetype)initIncoming:(BOOL)incoming title:(NSString *)title count:(NSUInteger)count bytes:(long long)bytes
                    computer:(NSString *)computer date:(NSDate *)date;
@end

@implementation PBTransfer

- (instancetype)initIncoming:(BOOL)incoming title:(NSString *)title count:(NSUInteger)count bytes:(long long)bytes
                    computer:(NSString *)computer date:(NSDate *)date {
	if ((self = [super init])) {
		_incoming = incoming;
		_title = [title copy] ?: @"File";
		_count = count;
		_bytes = bytes;
		_computer = [computer copy] ?: @"a device";
		_date = date ?: [NSDate date];
	}
	return self;
}

- (void)encodeWithCoder:(NSCoder *)c {
	[c encodeBool:_incoming forKey:@"incoming"];
	[c encodeObject:_title forKey:@"title"];
	[c encodeInt64:(int64_t)_count forKey:@"count"];
	[c encodeInt64:_bytes forKey:@"bytes"];
	[c encodeObject:_computer forKey:@"computer"];
	[c encodeObject:_date forKey:@"date"];
}

- (instancetype)initWithCoder:(NSCoder *)c {
	if ((self = [super init])) {
		_incoming = [c decodeBoolForKey:@"incoming"];
		id t = [c decodeObjectForKey:@"title"];
		_title = [t isKindOfClass:[NSString class]] ? [t copy] : @"File";
		int64_t n = [c decodeInt64ForKey:@"count"];
		_count = n > 0 ? (NSUInteger)n : 1;
		_bytes = [c decodeInt64ForKey:@"bytes"];
		id who = [c decodeObjectForKey:@"computer"];
		_computer = [who isKindOfClass:[NSString class]] ? [who copy] : @"a device";
		id d = [c decodeObjectForKey:@"date"];
		_date = [d isKindOfClass:[NSDate class]] ? d : [NSDate dateWithTimeIntervalSince1970:0];
	}
	return self;
}

@end

@class PBListener;

@interface PBServer ()
- (void)addTransfer:(PBTransfer *)t;
- (void)listenerDied:(PBListener *)listener;
@end

static void PBRecordTransfer(BOOL incoming, NSString *title, NSUInteger count, long long bytes, NSString *computer) {
	PBTransfer *t = [[PBTransfer alloc] initIncoming:incoming title:title count:count bytes:bytes computer:computer
	                                            date:[NSDate date]];
	dispatch_async(dispatch_get_main_queue(), ^{ [[PBServer shared] addTransfer:t]; });
}

#pragma mark - listener

@interface PBListener : NSObject {
@public
	int _fd;                   // the listening socket; closed by the listener thread when it ends
	int _wake[2];              // -stop writes a byte to [1]; both ends closed in dealloc
	volatile int32_t _stopped;
	uint16_t _port;
	BOOL _tls;                 // the secure address: every connection starts with a TLS handshake
	struct in_addr _addr;
	struct in_addr _mask;      // the Wi-Fi subnet's netmask, 0 when unknown
	char _hostIP[INET_ADDRSTRLEN];
	char _hostLocal[80];       // "<bonjour host>.local" lowercased, or ""
	dispatch_semaphore_t _exited;
}
@property (nonatomic, copy) NSString *address;
@property (nonatomic, copy) NSString *bonjourHost;
- (instancetype)initWithFd:(int)fd address:(NSString *)address port:(uint16_t)port bonjourHost:(NSString *)host;
- (BOOL)start;
- (void)stop;
- (BOOL)waitExited:(double)seconds;
@end

@interface PBConn : NSObject
- (instancetype)initWithFd:(int)fd listener:(PBListener *)listener ip:(NSString *)ip;
- (BOOL)ready;
- (void)run;
- (void)finish;
@end

static void *PBConnMain(void *arg) {
	pthread_setname_np("conn");
	@autoreleasepool {
		PBConn *c = (__bridge_transfer PBConn *)arg;
		[c run];
		[c finish];
	}
	return NULL;
}

// The netmask of the interface that has addr, or 0 when it can't be found. A netmask sockaddr may be shorter than
// a sockaddr_in (BSD trims trailing zero bytes), so only its own length is copied.
static in_addr_t PBNetmaskFor(struct in_addr addr) {
	struct ifaddrs *list = NULL;
	in_addr_t mask = 0;
	if (getifaddrs(&list) != 0) return 0;
	for (struct ifaddrs *a = list; a; a = a->ifa_next) {
		if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET || !a->ifa_netmask) continue;
		struct sockaddr_in sin, nm;
		memcpy(&sin, a->ifa_addr, sizeof sin);
		if (sin.sin_addr.s_addr != addr.s_addr) continue;
		memset(&nm, 0, sizeof nm);
		size_t n = a->ifa_netmask->sa_len;
		memcpy(&nm, a->ifa_netmask, n < sizeof nm ? n : sizeof nm);
		mask = nm.sin_addr.s_addr;
		break;
	}
	freeifaddrs(list);
	return mask;
}

// Another computer on the Wi-Fi network: not the iPhone itself (an app on the phone could otherwise get around
// its own Photos permission), not loopback, and inside the Wi-Fi subnet, so routed and VPN peers aren't served.
// A /31, /32 or unknown netmask can't tell, so then only the first two rules apply.
static BOOL PBPeerAllowed(PBListener *L, struct in_addr peer) {
	uint32_t me = ntohl(L->_addr.s_addr), them = ntohl(peer.s_addr), mask = ntohl(L->_mask.s_addr);
	if (them == me || (them >> 24) == 127) return NO;
	if (mask == 0 || mask >= 0xFFFFFFFEu) return YES;
	return ((them ^ me) & mask) == 0;
}

static void PBAccept(PBListener *L, int c) {
	(void)fcntl(c, F_SETFD, FD_CLOEXEC);
	int fl = fcntl(c, F_GETFL);
	if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(c, F_SETFL, fl & ~O_NONBLOCK);   // BSD: inherited from listener

	// only connections that arrived on the Wi-Fi address we bound, from another computer on that Wi-Fi network
	// (DESIGN 3, check 2)
	struct sockaddr_in peer, local;
	socklen_t pl = sizeof peer, ll = sizeof local;
	memset(&peer, 0, sizeof peer);
	memset(&local, 0, sizeof local);
	if (getpeername(c, (struct sockaddr *)&peer, &pl) != 0 || peer.sin_family != AF_INET ||
	    getsockname(c, (struct sockaddr *)&local, &ll) != 0 || local.sin_family != AF_INET ||
	    local.sin_addr.s_addr != L->_addr.s_addr) {
		close(c);
		return;
	}
	if (!PBPeerAllowed(L, peer.sin_addr)) {
		static double lastComplaint;   // the listener thread only
		if (PBNow() - lastComplaint > 60) {
			lastComplaint = PBNow();
			char who[INET_ADDRSTRLEN];
			PBLog(@"server: refused %s, it isn't another computer on this Wi-Fi network",
			      inet_ntop(AF_INET, &peer.sin_addr, who, sizeof who) ? who : "an address");
		}
		close(c);
		return;
	}
	int one = 1;
	if (setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) != 0) {   // never risk SIGPIPE
		close(c);
		return;
	}
	(void)setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
	struct timeval rt = { kPBRecvTimeout, 0 }, st = { kPBSendTimeout, 0 };
	(void)setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &rt, sizeof rt);
	(void)setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &st, sizeof st);
	int bufsz = 256 * 1024;
	(void)setsockopt(c, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
	(void)setsockopt(c, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);

	if (!PBRegisterConn(c, peer.sin_addr.s_addr)) {   // too many and none idle: closed at once
		close(c);
		return;
	}
	char ipbuf[INET_ADDRSTRLEN];
	NSString *ip = inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof ipbuf) ? [NSString stringWithUTF8String:ipbuf] : @"";
	PBConn *conn = [[PBConn alloc] initWithFd:c listener:L ip:ip];   // owns c from here (dealloc closes it)
	if (![conn ready]) return;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_t t;
	void *arg = (__bridge_retained void *)conn;
	if (pthread_create(&t, &attr, PBConnMain, arg) != 0) {
		(void)CFBridgingRelease(arg);   // dealloc unregisters and closes the socket
		PBLogE(@"server: can't start a connection thread (errno %d)", errno);
	}
	pthread_attr_destroy(&attr);
}

static void *PBListenMain(void *arg) {
	pthread_setname_np("listen");
	@autoreleasepool {
		PBListener *L = (__bridge_transfer PBListener *)arg;
		BOOL died = NO;
		double lastComplaint = 0;
		while (!L->_stopped) {
			struct pollfd p[2];
			p[0].fd = L->_fd;
			p[0].events = POLLIN;
			p[0].revents = 0;
			p[1].fd = L->_wake[0];
			p[1].events = POLLIN;
			p[1].revents = 0;
			int r = poll(p, 2, -1);
			if (r < 0) {
				if (errno == EINTR) continue;
				died = YES;
				break;
			}
			if (p[1].revents) break;
			if (p[0].revents & (POLLERR | POLLNVAL)) {
				died = YES;
				break;
			}
			if (!(p[0].revents & POLLIN)) continue;
			int c = accept(L->_fd, NULL, NULL);
			if (c < 0) {
				int e = errno;
				if (e == EINTR || e == EAGAIN || e == EWOULDBLOCK || e == ECONNABORTED || e == EPROTO) continue;
				if (e == EMFILE || e == ENFILE || e == ENOBUFS || e == ENOMEM) {
					if (PBNow() - lastComplaint > 10) {
						lastComplaint = PBNow();
						PBLogE(@"server: accept is out of resources (errno %d)", e);
					}
					usleep(200 * 1000);
					continue;
				}
				PBLogE(@"server: accept failed (errno %d)", e);
				died = YES;
				break;
			}
			@autoreleasepool {
				PBAccept(L, c);
			}
		}
		close(L->_fd);
		L->_fd = -1;
		dispatch_semaphore_signal(L->_exited);
		if (died && !L->_stopped) {
			dispatch_async(dispatch_get_main_queue(), ^{ [[PBServer shared] listenerDied:L]; });
		}
	}
	return NULL;
}

@implementation PBListener

- (instancetype)initWithFd:(int)fd address:(NSString *)address port:(uint16_t)port bonjourHost:(NSString *)host {
	if ((self = [super init])) {
		_fd = fd;
		_wake[0] = _wake[1] = -1;
		_port = port;
		_address = [address copy];
		_bonjourHost = [host copy];
		_exited = dispatch_semaphore_create(0);
		memset(&_addr, 0, sizeof _addr);
		inet_pton(AF_INET, address.UTF8String ?: "", &_addr);
		_mask.s_addr = PBNetmaskFor(_addr);
		snprintf(_hostIP, sizeof _hostIP, "%s", address.UTF8String ?: "");
		_hostLocal[0] = 0;
		if (host.length && host.length < 60) {
			snprintf(_hostLocal, sizeof _hostLocal, "%s.local", [host lowercaseString].UTF8String);
		}
	}
	return self;
}

- (BOOL)start {
	if (pipe(_wake) != 0) {
		_wake[0] = _wake[1] = -1;
		dispatch_semaphore_signal(_exited);
		return NO;
	}
	for (int i = 0; i < 2; i++) {
		(void)fcntl(_wake[i], F_SETFD, FD_CLOEXEC);
		int fl = fcntl(_wake[i], F_GETFL);
		if (fl >= 0) (void)fcntl(_wake[i], F_SETFL, fl | O_NONBLOCK);
	}
	int fl = fcntl(_fd, F_GETFL);
	if (fl >= 0) (void)fcntl(_fd, F_SETFL, fl | O_NONBLOCK);   // poll, then accept: never block in accept
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_t t;
	void *arg = (__bridge_retained void *)self;
	int rc = pthread_create(&t, &attr, PBListenMain, arg);
	pthread_attr_destroy(&attr);
	if (rc != 0) {
		(void)CFBridgingRelease(arg);
		dispatch_semaphore_signal(_exited);
		return NO;
	}
	return YES;
}

- (void)stop {
	if (OSAtomicCompareAndSwap32Barrier(0, 1, &_stopped) && _wake[1] >= 0) {
		char b = 1;
		ssize_t w = write(_wake[1], &b, 1);   // the read end stays open until dealloc: no SIGPIPE
		(void)w;
	}
}

- (BOOL)waitExited:(double)seconds {
	long r = dispatch_semaphore_wait(_exited, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC)));
	if (r == 0) dispatch_semaphore_signal(_exited);   // leave it signaled for anyone else
	return r == 0;
}

- (void)dealloc {
	if (_fd >= 0) close(_fd);   // only when the thread never ran
	if (_wake[0] >= 0) close(_wake[0]);
	if (_wake[1] >= 0) close(_wake[1]);
}

@end

#pragma mark - binding (bind queue)

static BOOL PBCheckListener(int fd, const struct in_addr *ina, uint16_t port) {
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISSOCK(st.st_mode)) return NO;
	int type = 0, acc = 0;
	socklen_t tl = sizeof type, al = sizeof acc;
	if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 || type != SOCK_STREAM) return NO;
	if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &al) != 0 || !acc) return NO;
	struct sockaddr_in sin;
	socklen_t sl = sizeof sin;
	memset(&sin, 0, sizeof sin);
	if (getsockname(fd, (struct sockaddr *)&sin, &sl) != 0 || sin.sin_family != AF_INET) return NO;
	return sin.sin_addr.s_addr == ina->s_addr && ntohs(sin.sin_port) == port;
}

// One fd passed with SCM_RIGHTS, waiting at most timeoutMs. Extra fds (never expected) are closed.
static int PBRecvFd(int sock, int timeoutMs) {
	double deadline = PBNow() + timeoutMs / 1000.0;
	for (;;) {
		int left = (int)((deadline - PBNow()) * 1000.0);
		if (left <= 0) return -1;
		struct pollfd p;
		p.fd = sock;
		p.events = POLLIN;
		p.revents = 0;
		int r = poll(&p, 1, left);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) return -1;
		break;
	}
	char byte = 0;
	struct iovec iov;
	iov.iov_base = &byte;
	iov.iov_len = 1;
	union {
		struct cmsghdr hdr;
		unsigned char buf[CMSG_SPACE(sizeof(int) * 4)];
	} ctl;
	memset(&ctl, 0, sizeof ctl);
	struct msghdr msg;
	memset(&msg, 0, sizeof msg);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = ctl.buf;
	msg.msg_controllen = sizeof ctl.buf;
	ssize_t n;
	do {
		n = recvmsg(sock, &msg, 0);
	} while (n < 0 && errno == EINTR);
	if (n <= 0) return -1;
	int fd = -1;
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
		if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) continue;
		size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
		for (size_t i = 0; i < count; i++) {
			int got;
			memcpy(&got, CMSG_DATA(c) + i * sizeof(int), sizeof got);
			if (got < 0) continue;
			(void)fcntl(got, F_SETFD, FD_CLOEXEC);
			if (fd < 0) fd = got;
			else close(got);
		}
	}
	if (fd >= 0 && (byte != 'P' || (msg.msg_flags & MSG_CTRUNC))) {
		close(fd);
		fd = -1;
	}
	return fd;
}

// The helper's exit code, or -1 if it died or had to be killed.
static int PBReap(pid_t pid, double timeout) {
	double deadline = PBNow() + timeout;
	int st = 0;
	for (;;) {
		pid_t r = waitpid(pid, &st, WNOHANG);
		if (r == pid) break;
		if (r < 0 && errno != EINTR) return -1;
		if (PBNow() >= deadline) {
			kill(pid, SIGKILL);   // its real uid is ours, so we may
			while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
			}
			return -1;
		}
		usleep(20 * 1000);
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// Port 80 or 443 through the setuid helper (DESIGN 4.1). The listening fd, or -1.
static int PBBindViaHelper(const char *ip, const struct in_addr *ina, uint16_t port) {
	if (access(PB_HELPER_PATH, X_OK) != 0) {
		PBLog(@"server: no port %u helper (errno %d), using a fallback port", (unsigned)port, errno);
		return -1;
	}
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
	int child = fcntl(sv[1], F_DUPFD, 10);   // never 0..3, so the dup2 to 3 below is a real dup
	close(sv[1]);
	if (child < 0) {
		close(sv[0]);
		return -1;
	}
	(void)fcntl(sv[0], F_SETFD, FD_CLOEXEC);
	(void)fcntl(child, F_SETFD, FD_CLOEXEC);
	int one = 1;
	(void)setsockopt(sv[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);

	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	posix_spawn_file_actions_init(&fa);
	posix_spawnattr_init(&at);
	posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
	posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
	posix_spawn_file_actions_adddup2(&fa, 1, 2);
	posix_spawn_file_actions_adddup2(&fa, child, 3);
	// only 0..3 reach the helper: none of our sockets or files leak into a root process
	posix_spawnattr_setflags(&at, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK);
	sigset_t none;
	sigemptyset(&none);
	posix_spawnattr_setsigmask(&at, &none);
	char portArg[8];
	snprintf(portArg, sizeof portArg, "%u", (unsigned)port);
	char *argv[] = { (char *)PB_HELPER_PATH, (char *)ip, portArg, NULL };
	char *envp[] = { NULL };
	pid_t pid = 0;
	int rc = posix_spawn(&pid, PB_HELPER_PATH, &fa, &at, argv, envp);
	posix_spawn_file_actions_destroy(&fa);
	posix_spawnattr_destroy(&at);
	close(child);
	if (rc != 0) {
		close(sv[0]);
		PBLogE(@"server: can't run the port %u helper (error %d)", (unsigned)port, rc);
		return -1;
	}
	int fd = PBRecvFd(sv[0], 3000);
	close(sv[0]);
	int code = PBReap(pid, 3.0);
	if (code != 0) {
		if (fd >= 0) close(fd);
		if (code == 6) PBLog(@"server: port %u is busy, using a fallback port", (unsigned)port);
		else PBLogE(@"server: the port %u helper failed (exit %d)", (unsigned)port, code);
		return -1;
	}
	if (fd >= 0 && !PBCheckListener(fd, ina, port)) {
		PBLogE(@"server: the port %u helper sent an unexpected socket", (unsigned)port);
		close(fd);
		fd = -1;
	}
	return fd;
}

static int PBBindDirect(const struct in_addr *ina, uint16_t port, int *err) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		*err = errno;
		return -1;
	}
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof sin);
	sin.sin_len = sizeof sin;
	sin.sin_family = AF_INET;
	sin.sin_port = htons(port);
	sin.sin_addr = *ina;
	if (bind(fd, (struct sockaddr *)&sin, sizeof sin) != 0 || listen(fd, kPBBacklog) != 0) {
		*err = errno;
		close(fd);
		return -1;
	}
	return fd;
}

// The listening socket for addr: port 80 (directly, else through the helper), else 8080..8089. -1 and *why on failure.
static int PBBindListener(NSString *addr, uint16_t *port, BOOL *viaHelper, NSString **why) {
	*port = 0;
	*viaHelper = NO;
	*why = nil;
	const char *ip = addr.UTF8String;
	struct in_addr ina;
	if (!ip || inet_pton(AF_INET, ip, &ina) != 1) {
		*why = @"The Wi-Fi address isn't usable. Trying again soon.";
		return -1;
	}
	// Port 80 straight away first: iOS's kernel may not reserve low ports, and then the setuid helper isn't needed.
	int err = 0;
	int fd = PBBindDirect(&ina, 80, &err);
	if (fd >= 0) {
		*port = 80;
		return fd;
	}
	PBLog(@"server: port 80 directly: errno %d, asking the helper", err);
	fd = PBBindViaHelper(ip, &ina, 80);
	if (fd >= 0) {
		*port = 80;
		*viaHelper = YES;
		return fd;
	}
	err = 0;
	for (int p = kPBFirstPort; p <= kPBLastPort; p++) {
		fd = PBBindDirect(&ina, (uint16_t)p, &err);
		if (fd >= 0) {
			*port = (uint16_t)p;
			return fd;
		}
		if (err != EADDRINUSE) break;
	}
	if (err == EADDRINUSE) *why = @"Every port PhotoBeam can use is busy. Trying again soon.";
	else if (err == EADDRNOTAVAIL) *why = @"Wi-Fi isn't ready yet. Trying again soon.";
	else *why = @"PhotoBeam couldn't start sharing. Trying again soon.";
	PBLogE(@"server: can't bind %@ (errno %d)", addr, err);
	return -1;
}

// The secure address's listening socket: 443 (directly, else through the helper), else 8443..8449. -1 on failure.
static int PBBindTLSListener(NSString *addr, uint16_t *port) {
	*port = 0;
	struct in_addr ina;
	const char *ip = addr.UTF8String;
	if (!ip || inet_pton(AF_INET, ip, &ina) != 1) return -1;
	int err = 0;
	int fd = PBBindDirect(&ina, 443, &err);
	if (fd < 0) fd = PBBindViaHelper(ip, &ina, 443);
	if (fd >= 0) {
		*port = 443;
		return fd;
	}
	for (int p = kPBFirstTLSPort; p <= kPBLastTLSPort; p++) {
		fd = PBBindDirect(&ina, (uint16_t)p, &err);
		if (fd >= 0) {
			*port = (uint16_t)p;
			return fd;
		}
		if (err != EADDRINUSE) break;
	}
	PBLogE(@"server: can't bind a secure port on %@ (errno %d)", addr, err);
	return -1;
}

static NSString *PBIncomingDir(void) {
	NSString *dir = [PBDataDirectory() stringByAppendingPathComponent:@"Incoming"];
	if (mkdir(dir.fileSystemRepresentation, 0700) != 0 && errno != EEXIST) return nil;
	return dir;
}

// Leftovers from an upload cut short by a crash or a kill: every file last written before this launch (an upload
// in this run writes its file after it, so none of those is touched).
static void PBCleanIncoming(time_t launched) {
	NSString *dir = PBIncomingDir();
	if (!dir) return;
	for (NSString *name in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:NULL]) {
		NSString *path = [dir stringByAppendingPathComponent:name];
		struct stat st;
		if (lstat(path.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode) && st.st_mtime < launched)
			unlink(path.fileSystemRepresentation);
	}
}

// An upload whose Camera Roll save outlived its wait: the save may still be reading the file, so it goes later (or
// at the next launch, whichever comes first).
static void PBDeleteLater(NSString *path) {
	NSString *p = [path copy];
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kPBLateSaveCleanup * NSEC_PER_SEC)),
	               dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
		unlink(p.fileSystemRepresentation);
	});
}

#pragma mark - zip streaming callbacks

@interface PBZipCtx : NSObject {
@public
	int _fd;
	PBListener *_listener;
	NSArray *_items;            // of PBItem, index = entry index
	NSArray *_sizes;            // of NSNumber, planned sizes
	id<PBOriginalReader> _reader;
}
@end

@implementation PBZipCtx
@end

static int PBZipOpen(void *ctx, size_t index) {
	@autoreleasepool {
		PBZipCtx *z = (__bridge PBZipCtx *)ctx;
		if (z->_reader) {
			[z->_reader close];
			z->_reader = nil;
		}
		if (index >= z->_items.count || z->_listener->_stopped) return -1;
		NSString *err = nil;
		id<PBOriginalReader> r = [[PBLibrary shared] openOriginalForItem:z->_items[index] error:&err];
		if (!r) {
			PBLogE(@"zip: can't open %@: %@", [(PBItem *)z->_items[index] filename], err ?: @"no reason");
			return -1;
		}
		if (r.size != [z->_sizes[index] longLongValue]) {
			PBLogE(@"zip: %@ changed size", [(PBItem *)z->_items[index] filename]);
			[r close];
			return -1;
		}
		z->_reader = r;
		return 0;
	}
}

static long PBZipRead(void *ctx, size_t index, uint64_t offset, void *buf, size_t len) {
	(void)index;
	PBZipCtx *z = (__bridge PBZipCtx *)ctx;
	if (!z->_reader) return -1;
	long n;
	@autoreleasepool {
		n = [z->_reader readAtOffset:(long long)offset into:buf length:len];
	}
	return n;
}

static void PBZipClose(void *ctx, size_t index) {
	(void)index;
	@autoreleasepool {
		PBZipCtx *z = (__bridge PBZipCtx *)ctx;
		if (z->_reader) {
			[z->_reader close];
			z->_reader = nil;
		}
	}
}

static int PBZipEmit(void *ctx, const void *data, size_t len) {
	PBZipCtx *z = (__bridge PBZipCtx *)ctx;
	if (z->_listener->_stopped) return -1;
	return PBSendAll(z->_fd, data, len, YES) ? 0 : -1;
}

#pragma mark - routes

typedef enum {
	PBRouteNone = 0,
	PBRouteIndex,
	PBRouteStatic,
	PBRouteFavicon,
	PBRouteHello,
	PBRoutePair,
	PBRoutePairPoll,
	PBRouteLibrary,
	PBRouteStatus,
	PBRouteThumb,
	PBRoutePreview,
	PBRouteOriginal,
	PBRouteZip,
	PBRouteUpload,
	PBRouteDelete,
	PBRouteDeletePoll,
	PBRouteTLS,
	PBRouteProfile,
} PBRoute;

static PBRoute PBMatchRoute(const char *path, const char **arg) {
	*arg = NULL;
	if (!strcmp(path, "/")) return PBRouteIndex;
	if (!strcmp(path, "/favicon.ico")) return PBRouteFavicon;
	if (!strcmp(path, "/PhotoBeam.mobileconfig")) return PBRouteProfile;
	if (!strncmp(path, "/static/", 8)) {
		*arg = path + 8;
		return PBRouteStatic;
	}
	if (strncmp(path, "/api/", 5) != 0) return PBRouteNone;
	const char *a = path + 5;
	if (!strcmp(a, "hello")) return PBRouteHello;
	if (!strcmp(a, "pair")) return PBRoutePair;
	if (!strcmp(a, "library")) return PBRouteLibrary;
	if (!strcmp(a, "status")) return PBRouteStatus;
	if (!strcmp(a, "zip")) return PBRouteZip;
	if (!strcmp(a, "upload")) return PBRouteUpload;
	if (!strcmp(a, "delete")) return PBRouteDelete;
	if (!strcmp(a, "tls")) return PBRouteTLS;
	static const struct {
		const char *prefix;
		size_t len;
		PBRoute route;
	} prefixed[] = {
		{ "pair/", 5, PBRoutePairPoll },
		{ "delete/", 7, PBRouteDeletePoll },
		{ "thumb/", 6, PBRouteThumb },
		{ "preview/", 8, PBRoutePreview },
		{ "original/", 9, PBRouteOriginal },
	};
	for (size_t i = 0; i < sizeof prefixed / sizeof prefixed[0]; i++) {
		if (!strncmp(a, prefixed[i].prefix, prefixed[i].len)) {
			*arg = a + prefixed[i].len;
			return prefixed[i].route;
		}
	}
	return PBRouteNone;
}

// The routes a computer may use before it is trusted (DESIGN 3, check 3).
static BOOL PBRouteIsOpen(PBRoute r) {
	return r == PBRouteIndex || r == PBRouteStatic || r == PBRouteFavicon || r == PBRouteHello || r == PBRoutePair ||
	       r == PBRoutePairPoll || r == PBRouteTLS || r == PBRouteProfile;
}

static const char *PBRouteMethod(PBRoute r) {
	switch (r) {
	case PBRoutePair:
	case PBRouteDelete:
	case PBRouteZip: return "POST";
	case PBRouteUpload: return "PUT";
	default: return "GET";
	}
}

#pragma mark - connection

@implementation PBConn {
	int _fd;
	PBListener *_listener;
	NSString *_ip;
	uint8_t *_mem;
	uint8_t *_req;              // request area: kPBReqArea bytes at the start of _mem
	uint8_t *_io;               // I/O area: the rest
	size_t _ioSize;
	size_t _have;               // bytes in the request area
	unsigned _served;
	BOOL _mustClose;
	// the current request
	pb_request _r;
	size_t _headLen;
	size_t _extraUsed;          // bytes after the head taken as body
	long long _bodyLeft;        // body bytes not read yet
	double _bodyDeadline;       // PBNow() by which the body must be complete, 0 for none (uploads)
	BOOL _headOnly;
	BOOL _expect100;
	BOOL _sent100;
	BOOL _responded;
	int _status;
	BOOL _authorized;
	PBComputer *_computer;
	NSString *_computerName;
	PBTLSConn _tls;             // the secure address only (ctx NULL otherwise)
}

- (instancetype)initWithFd:(int)fd listener:(PBListener *)listener ip:(NSString *)ip {
	if ((self = [super init])) {
		_fd = fd;
		_listener = listener;
		_ip = [ip copy];
		_mem = malloc(kPBMemSize);
		_req = _mem;
		_io = _mem ? _mem + kPBReqArea : NULL;
		_ioSize = kPBMemSize - kPBReqArea;
	}
	return self;
}

- (BOOL)ready {
	return _mem != NULL;
}

- (void)dealloc {
	if (_fd >= 0) {
		PBUnregisterConn(_fd);
		close(_fd);
	}
	if (_tls.ctx) CFRelease(_tls.ctx);
	free(_mem);
}

// On the connection thread, before anything else on the secure address: SecureTransport as the server with this
// iPhone's certificate. NO closes the connection quietly (the browser shows its own error).
// The name the browser asked for (SNI), peeked from the ClientHello before SecureTransport reads it, or nil.
- (NSString *)peekSNI:(double)deadline {
	uint8_t *buf = _io;   // free until the first request; a ClientHello record is at most PB_TLS_PEEK_MAX bytes
	size_t cap = _ioSize < PB_TLS_PEEK_MAX ? _ioSize : PB_TLS_PEEK_MAX;
	for (;;) {
		double left = deadline - PBNow();
		if (left <= 0) return nil;
		struct pollfd p;
		p.fd = _fd;
		p.events = POLLIN;
		p.revents = 0;
		int r = poll(&p, 1, (int)(left * 1000.0) + 1);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) return nil;
		ssize_t n = recv(_fd, buf, cap, MSG_PEEK);
		if (n <= 0) return nil;
		char name[PB_TLS_SNI_CAP];
		int got = pb_tls_sni(buf, (size_t)n, name, sizeof name);
		if (got == 1) return [NSString stringWithUTF8String:name];
		if (got != -1 || pb_tls_sni_need(buf, (size_t)n) > cap) return nil;   // no SNI, not TLS, or too big
		usleep(20 * 1000);                                                  // the rest is on its way
	}
}

- (BOOL)startTLS {
	// the Let's Encrypt certificate for "<id>.pb.marcusisthebest.org" (DESIGN 4.8) when the browser asks for that
	// name, else this iPhone's own certificate (the IP address and the .local name, for a profile-trusted phone)
	PBCert *pc = [PBCert shared];
	NSString *pubHost = [pc publicHostForAddress:_listener.address];
	NSArray *pubCerts = pubHost ? [pc publicCertificatesForAddress:_listener.address] : nil;
	NSArray *own = [pc sslCertificatesForAddress:_listener.address];
	NSArray *certs = own ?: pubCerts;
	if (pubCerts && own) {
		NSString *sni = [self peekSNI:PBNow() + 5];
		if (sni && [sni caseInsensitiveCompare:pubHost] == NSOrderedSame) certs = pubCerts;
	}
	if (!certs.count) return NO;
	SSLContextRef ctx = SSLCreateContext(NULL, kSSLServerSide, kSSLStreamType);
	if (!ctx) return NO;
	_tls.ctx = ctx;
	_tls.fd = _fd;
	_tls.deadline = 0;
	if (SSLSetIOFuncs(ctx, PBTLSRead, PBTLSWrite) != noErr ||
	    SSLSetConnection(ctx, (SSLConnectionRef)&_tls) != noErr ||
	    SSLSetCertificate(ctx, (__bridge CFArrayRef)certs) != noErr) {
		PBLogE(@"server: TLS setup failed");
		return NO;
	}
	if (![[NSUserDefaults standardUserDefaults] boolForKey:@"tlsAllowOld"])
		(void)SSLSetProtocolVersionMin(ctx, kTLSProtocol12);
	PBTLSPickCiphers(ctx);
	_tls.deadline = PBNow() + kPBHandshakeSeconds;
	OSStatus st;
	do {
		st = SSLHandshake(ctx);
	} while (st == errSSLWouldBlock && PBNow() < _tls.deadline && !_listener->_stopped);
	_tls.deadline = 0;
	if (st != noErr) {
		// -9806 closed (the browser didn't trust us and gave up), -9824/-9836 protocol, -9847 no shared cipher
		SSLCipherSuite cs = 0;
		SSLGetNegotiatedCipher(ctx, &cs);
		PBLog(@"server: TLS handshake with %@ ended (%d)%@ cipher %04x", _ip, (int)st,
		      certs == pubCerts ? @" [public certificate]" : @" [own certificate]", (unsigned)cs);
		return NO;
	}
	static volatile int32_t logged;
	if (OSAtomicCompareAndSwap32Barrier(0, 1, &logged)) {
		SSLCipherSuite cs = 0;
		SSLProtocol pv = kSSLProtocolUnknown;
		SSLGetNegotiatedCipher(ctx, &cs);
		SSLGetNegotiatedProtocolVersion(ctx, &pv);
		PBLog(@"server: first TLS connection: cipher 0x%04x, protocol %d", (unsigned)cs, (int)pv);
	}
	pthread_once(&gPBTLSOnce, PBTLSKeyInit);
	pthread_setspecific(gPBTLSKey, &_tls);
	return YES;
}

// Half-closes, reads and drops what the computer still sends (so our last response isn't lost to a reset when it
// has unread bytes in flight), then closes. Stays in the fd table meanwhile, so -stop can cut this short.
- (void)finish {
	if (_fd < 0) return;
	if (_tls.ctx) {
		_tls.deadline = PBNow() + 2;   // a stalled peer can't hold the close_notify for long
		if (PBTLSFor(_fd)) SSLClose(_tls.ctx);   // close_notify; then plain lingering below
		pthread_once(&gPBTLSOnce, PBTLSKeyInit);
		pthread_setspecific(gPBTLSKey, NULL);
	}
	shutdown(_fd, SHUT_WR);
	if (_mem) {
		double deadline = PBNow() + kPBLingerSeconds;
		long long dropped = 0;
		for (;;) {
			double left = deadline - PBNow();
			if (left <= 0 || dropped > kPBLingerMax) break;
			ssize_t n = PBRecv(_fd, _io, _ioSize, (int)(left * 1000.0) + 1);
			if (n <= 0) break;
			dropped += n;
		}
	}
	PBUnregisterConn(_fd);
	close(_fd);
	_fd = -1;
}

#pragma mark reading

// Finds the end of the header block, resuming where the last look stopped (leading empty lines were already
// dropped). Same rule as pb_http_head_end: a LF followed by LF or CRLF.
static size_t PBFindHeadEnd(const uint8_t *buf, size_t len, size_t *scanned) {
	size_t i = *scanned >= 2 ? *scanned - 2 : 0;
	for (; i < len; i++) {
		if (buf[i] != '\n') continue;
		if (i + 1 < len && buf[i + 1] == '\n') return i + 2;
		if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n') return i + 3;
	}
	*scanned = len;
	return 0;
}

// 1 when a header block is in the request area (_headLen set), 0 to close quietly (the computer left or idled
// out), or a status to answer before closing (408 slow head, 431 too big).
- (int)readHead {
	size_t scanned = 0;
	BOOL started = NO, idle = NO;
	double deadline = PBNow() + kPBIdleSeconds;
	for (;;) {
		size_t skip = 0;
		while (skip < _have && (_req[skip] == '\r' || _req[skip] == '\n')) skip++;
		if (skip) {
			memmove(_req, _req + skip, _have - skip);
			_have -= skip;
			scanned = 0;
		}
		if (_have && !started) {
			started = YES;   // the whole head must now arrive in time (slowloris)
			deadline = PBNow() + kPBHeadSeconds;
		}
		if (_have) {
			size_t end = PBFindHeadEnd(_req, _have, &scanned);
			if (end) {
				if (end > PB_HTTP_MAX_HEAD) return 431;
				_headLen = end;
				return 1;
			}
			if (_have >= PB_HTTP_MAX_HEAD) return 431;
		}
		if (_listener->_stopped) return 0;
		double left = deadline - PBNow();
		if (left <= 0) return started ? 408 : 0;
		if (!_have && !idle) {   // waiting for the next request: may be closed to make room for a new connection
			PBSetConnIdle(_fd, YES);
			idle = YES;
		}
		ssize_t n = PBRecv(_fd, _req + _have, kPBReqArea - _have, (int)(left * 1000.0) + 1);
		if (n == 0) return 0;
		if (n < 0) return (errno == ETIMEDOUT && started) ? 408 : 0;
		if (idle) {
			PBSetConnIdle(_fd, NO);
			idle = NO;
		}
		_have += (size_t)n;
	}
}

// Up to max body bytes into dst: first what arrived with the head, then the socket (after "100 Continue" when the
// computer asked for it). > 0 bytes, 0 when the body is done, -1 when the computer stopped sending.
- (long)readBodyInto:(uint8_t *)dst max:(size_t)max {
	if (_bodyLeft <= 0 || max == 0) return 0;
	if ((long long)max > _bodyLeft) max = (size_t)_bodyLeft;
	size_t extra = _have - _headLen - _extraUsed;
	if (extra > 0) {
		size_t n = extra < max ? extra : max;
		memcpy(dst, _req + _headLen + _extraUsed, n);
		_extraUsed += n;
		_bodyLeft -= (long long)n;
		return (long)n;
	}
	if (_expect100 && !_sent100) {
		_sent100 = YES;
		static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
		if (!PBSendAll(_fd, cont, sizeof cont - 1, NO)) return -1;
	}
	if (_listener->_stopped) return -1;
	int timeoutMs = kPBBodyMs;
	if (_bodyDeadline > 0) {
		double left = _bodyDeadline - PBNow();
		if (left <= 0) return -1;
		if (left * 1000.0 < timeoutMs) timeoutMs = (int)(left * 1000.0) + 1;
	}
	ssize_t n = PBRecv(_fd, dst, max, timeoutMs);
	if (n <= 0) return -1;
	_bodyLeft -= n;
	return (long)n;
}

// The whole (already size-checked, small) body, or nil when the computer stopped sending or was too slow.
- (NSData *)readWholeBody {
	_bodyDeadline = PBNow() + kPBSmallBodySeconds;
	NSMutableData *d = [NSMutableData dataWithCapacity:(NSUInteger)(_bodyLeft > 0 ? _bodyLeft : 0)];
	while (_bodyLeft > 0) {
		long n = [self readBodyInto:_io max:_ioSize];
		if (n <= 0) return nil;
		[d appendBytes:_io length:(NSUInteger)n];
	}
	return d;
}

#pragma mark responding

// An answer before the request body was read (401, 403, 415, 507 and the like on an upload): the computer is still
// sending, and closing with its data unread makes the kernel send a reset that can take our answer with it (the
// page would then say it can't reach the iPhone). A body up to kPBDrainMax is read and dropped first, so the answer
// arrives (and the connection can stay open). Not when closing anyway, nor when the computer waits for "100
// Continue" before it sends. A bigger body isn't worth the wait: the page checks maxUpload before it sends.
- (void)dropUnreadBody {
	if (_bodyLeft <= 0 || _bodyLeft > kPBDrainMax || _mustClose || _listener->_stopped) return;
	if (pb_http_header(&_r, "Expect") && !_sent100) return;
	_bodyDeadline = PBNow() + kPBDrainSeconds;
	while (_bodyLeft > 0) {
		if ([self readBodyInto:_io max:_ioSize] <= 0) {
			_mustClose = YES;
			return;
		}
	}
}

// Status line and headers. length is the full body length (sent even for HEAD). Decides keep-alive: never when
// part of the request body is still unread, the computer asked to close, or the server is stopping.
- (BOOL)sendHead:(int)status type:(const char *)type length:(long long)length extra:(NSString *)extra {
	[self dropUnreadBody];
	BOOL keep = !_mustClose && _r.keep_alive && _bodyLeft == 0 && _served < kPBMaxRequests && !_listener->_stopped;
	if (!keep) _mustClose = YES;
	_responded = YES;
	_status = status;
	char date[32];
	pb_http_date(time(NULL), date);
	NSMutableString *h = [NSMutableString stringWithCapacity:512];
	[h appendFormat:@"HTTP/1.1 %d %s\r\nDate: %s\r\nServer: PhotoBeam/1.0\r\n", status, pb_http_reason(status), date];
	if (type) [h appendFormat:@"Content-Type: %s\r\n", type];
	[h appendFormat:@"Content-Length: %lld\r\n", length];
	[h appendString:keep ? @"Connection: keep-alive\r\n" : @"Connection: close\r\n"];
	if (keep && _r.minor == 0) [h appendString:@"Keep-Alive: timeout=15\r\n"];
	[h appendString:@"X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"];
	if (type && !strncmp(type, "text/html", 9)) {
		// the plain page probes the secure address with an image to see whether this phone trusts it yet
		int hp = (int)gPBHttpsPort;
		if (!_listener->_tls && hp) {
			NSString *portPart = hp == 443 ? @"" : [NSString stringWithFormat:@":%d", hp];
			NSString *probe = [NSString stringWithFormat:@"https://%s%@", _listener->_hostIP, portPart];
			if (_listener->_hostLocal[0])
				probe = [probe stringByAppendingFormat:@" https://%s%@", _listener->_hostLocal, portPart];
			NSString *pub = [[PBCert shared] publicHostForAddress:_listener.address];
			if (pub) probe = [probe stringByAppendingFormat:@" https://%@%@", pub, portPart];
			NSString *csp = [[NSString stringWithUTF8String:kPBCSP]
				stringByReplacingOccurrencesOfString:@"img-src 'self' blob: data:;"
				                          withString:[NSString stringWithFormat:@"img-src 'self' blob: data: %@;", probe]];
			[h appendFormat:@"Content-Security-Policy: %@\r\n", csp];
		} else {
			[h appendFormat:@"Content-Security-Policy: %s\r\n", kPBCSP];
		}
	}
	if (extra.length) [h appendString:extra];
	[h appendString:@"\r\n"];
	NSData *d = [h dataUsingEncoding:NSUTF8StringEncoding];
	if (!d || !PBSendAll(_fd, d.bytes, d.length, NO)) {
		_mustClose = YES;
		return NO;
	}
	return YES;
}

- (void)respond:(int)status type:(const char *)type extra:(NSString *)extra body:(NSData *)body media:(BOOL)media {
	if (![self sendHead:status type:type length:(long long)body.length extra:extra]) return;
	if (!_headOnly && body.length && !PBSendAll(_fd, body.bytes, body.length, media)) _mustClose = YES;
}

// Messages say "the iPhone" in the source; on an iPod touch they name what it is. "a newer iPhone" (the phone that
// reads the page) stays as it is.
static NSString *PBDeviceWords(NSString *msg) {
	static NSString *model;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		NSString *m = [PBNetwork modelName] ?: @"iPhone";
		model = [m hasPrefix:@"iPod"] ? @"iPod touch" : [m hasPrefix:@"iPad"] ? @"iPad" : @"iPhone";
	});
	if (!msg.length || [model isEqualToString:@"iPhone"]) return msg;
	for (NSString *w in @[ @"the ", @"this ", @"your ", @"The ", @"This ", @"Your " ]) {
		msg = [msg stringByReplacingOccurrencesOfString:[w stringByAppendingString:@"iPhone"]
		                                     withString:[w stringByAppendingString:model]];
	}
	return msg;
}

- (void)respondJSON:(int)status object:(id)obj extra:(NSString *)extra {
	if ([obj isKindOfClass:[NSDictionary class]] && [obj[@"error"] isKindOfClass:[NSString class]]) {
		NSMutableDictionary *m = [obj mutableCopy];
		m[@"error"] = PBDeviceWords(obj[@"error"]);
		obj = m;
	}
	NSData *d = obj ? [NSJSONSerialization dataWithJSONObject:obj options:0 error:NULL] : nil;
	if (!d) d = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
	NSString *headers = extra.length ? [@"Cache-Control: no-store\r\n" stringByAppendingString:extra]
	                                 : @"Cache-Control: no-store\r\n";
	[self respond:status type:"application/json; charset=utf-8" extra:headers body:d media:NO];
}

- (void)fail:(int)status message:(NSString *)message fields:(NSDictionary *)fields extra:(NSString *)extra {
	NSMutableDictionary *o = [NSMutableDictionary dictionaryWithObject:message ?: @"Something went wrong."
	                                                            forKey:@"error"];
	if (fields) [o addEntriesFromDictionary:fields];
	[self respondJSON:status object:o extra:extra];
}

- (void)fail:(int)status message:(NSString *)message {
	[self fail:status message:message fields:nil extra:nil];
}

- (void)logRequest {
	if (_status < 400 || _status == 401) return;
	char path[128], method[sizeof _r.method];
	const char *p = _r.path ? _r.path : "?";
	if (!strncmp(p, "/api/pair/", 10)) p = "/api/pair/<id>";   // request ids are secrets until answered
	snprintf(path, sizeof path, "%s", p);
	memcpy(method, _r.method, sizeof method);
	method[sizeof method - 1] = 0;
	if (!method[0]) snprintf(method, sizeof method, "?");
	for (char *q = path; *q; q++)
		if ((unsigned char)*q < 0x20 || (unsigned char)*q >= 0x7F) *q = '?';
	for (char *q = method; *q; q++)
		if ((unsigned char)*q < 0x20 || (unsigned char)*q >= 0x7F) *q = '?';
	PBLog(@"http: %s %s -> %d (%@)", method, path, _status, _ip);
}

#pragma mark the loop

- (void)resetRequest {
	memset(&_r, 0, sizeof _r);
	_extraUsed = 0;
	_bodyLeft = 0;
	_bodyDeadline = 0;
	_headOnly = NO;
	_expect100 = NO;
	_sent100 = NO;
	_responded = NO;
	_status = 0;
	_authorized = NO;
	_computer = nil;
	_computerName = @"a device";
}

- (void)run {
	if (!_mem) return;
	if (_listener->_tls && ![self startTLS]) {
		_mustClose = YES;
		return;
	}
	while (!_mustClose && _served < kPBMaxRequests && !_listener->_stopped) {
		int got = [self readHead];
		if (got == 0) return;
		[self resetRequest];
		if (got != 1) {
			_mustClose = YES;
			[self fail:got message:PBStatusSentence(got)];
			[self logRequest];
			return;
		}
		_served++;
		int perr = pb_http_parse((char *)_req, _headLen, &_r);
		if (perr) {
			_mustClose = YES;
			[self fail:perr message:PBStatusSentence(perr)];
			[self logRequest];
			return;
		}
		@autoreleasepool {
			[self handle];
			if (!_responded) {
				_mustClose = YES;
				[self fail:500 message:@"Something went wrong."];
			}
			[self logRequest];
		}
		if (_mustClose || _bodyLeft > 0) return;
		// whatever came in behind this request is the start of the next one
		size_t used = _headLen + _extraUsed;
		if (used > _have) used = _have;
		memmove(_req, _req + used, _have - used);
		_have -= used;
	}
}

- (BOOL)hostAllowed:(const char *)host {
	char h[256];
	int port = 0;
	if (!PBSplitHost(host, h, sizeof h, &port)) return NO;
	if (port != 0 && port != _listener->_port) return NO;
	if (!strcmp(h, _listener->_hostIP)) return YES;
	if (_listener->_hostLocal[0] && !strcmp(h, _listener->_hostLocal)) return YES;
	NSString *pub = [[PBCert shared] publicHostForAddress:_listener.address];   // DESIGN 4.8
	return pub && !strcasecmp(h, pub.UTF8String);
}

// POST/PUT need "X-PhotoBeam: 1" or an Origin naming this very host and port (DESIGN 3, check 4).
- (BOOL)unsafeAllowed {
	const char *x = pb_http_header(&_r, "X-PhotoBeam");
	if (x && !strcmp(x, "1")) return YES;
	const char *origin = pb_http_header(&_r, "Origin");
	const char *host = pb_http_header(&_r, "Host");
	if (!origin || !host) return NO;
	BOOL https = _listener->_tls;
	const char *scheme = https ? "https://" : "http://";
	size_t sl = strlen(scheme);
	if (strncasecmp(origin, scheme, sl) != 0) return NO;
	char a[256], b[256];
	int pa = 0, pb = 0, def = https ? 443 : 80;
	if (!PBSplitHost(origin + sl, a, sizeof a, &pa) || !PBSplitHost(host, b, sizeof b, &pb)) return NO;
	return !strcmp(a, b) && (pa ? pa : def) == (pb ? pb : def);
}

// pb_token from the Cookie header(s), if it looks like a token.
- (NSString *)cookieToken {
	for (int i = 0; i < _r.nheaders; i++) {
		if (strcasecmp(_r.headers[i].name, "Cookie") != 0) continue;
		const char *p = _r.headers[i].value;
		while (*p) {
			while (*p == ' ' || *p == '\t' || *p == ';') p++;
			const char *start = p;
			while (*p && *p != ';') p++;
			size_t len = (size_t)(p - start);
			while (len && (start[len - 1] == ' ' || start[len - 1] == '\t')) len--;
			if (len < 9 || strncmp(start, "pb_token=", 9) != 0) continue;
			const char *v = start + 9;
			size_t vl = len - 9;
			if (vl >= 2 && v[0] == '"' && v[vl - 1] == '"') {
				v++;
				vl -= 2;
			}
			if (vl != 64) continue;
			char tok[65];
			memcpy(tok, v, 64);
			tok[64] = 0;
			if (PBIsHexString(tok, 64)) return [[NSString alloc] initWithBytes:tok length:64 encoding:NSASCIIStringEncoding];
		}
	}
	return nil;
}

- (void)authenticate {
	BOOL ask = [PBSettings askBeforeConnecting];
	NSString *token = [self cookieToken];
	_computer = token ? [[PBTrust shared] computerForToken:token ip:_ip] : nil;
	_authorized = !ask || _computer != nil;
	if (_computer) {
		_computerName = _computer.name.length ? _computer.name : @"a device";
		PBMarkSeen([@"t:" stringByAppendingString:[_computer.token substringToIndex:16]]);
	} else if (!ask) {
		_computerName = PBGuessComputer(pb_http_header(&_r, "User-Agent")) ?: @"a device";
		PBMarkSeen([@"i:" stringByAppendingString:_ip ?: @""]);
	} else {
		_computerName = @"a device";
	}
}

- (void)handle {
	_headOnly = !strcmp(_r.method, "HEAD");
	_bodyLeft = _r.content_length > 0 ? _r.content_length : 0;

	// 1. DNS rebinding guard (DESIGN 3)
	const char *host = pb_http_header(&_r, "Host");
	if (!host || ![self hostAllowed:host]) {
		_mustClose = YES;   // not our page (DNS rebinding): don't keep its connection around
		[self fail:421 message:@"Open PhotoBeam with the address shown on your iPhone."];
		return;
	}
	// framing we don't take: chunked bodies (or any Transfer-Encoding), unknown expectations
	if (_r.chunked || pb_http_header(&_r, "Transfer-Encoding")) {
		_mustClose = YES;
		[self fail:411 message:PBStatusSentence(411)];
		return;
	}
	const char *expect = pb_http_header(&_r, "Expect");
	if (expect) {
		if (strcasecmp(expect, "100-continue") != 0) {
			_mustClose = YES;
			[self fail:417 message:PBStatusSentence(417)];
			return;
		}
		_expect100 = _r.minor >= 1;
	}

	const char *arg = NULL;
	PBRoute route = PBMatchRoute(_r.path, &arg);

	// 3. trusted computers only, except the pages that let a computer ask
	[self authenticate];
	if (!_authorized && !PBRouteIsOpen(route)) {
		[self fail:401 message:@"This device isn't connected to the iPhone yet." fields:@{ @"auth": @"needed" }
		     extra:nil];
		return;
	}
	if (route == PBRouteNone) {
		[self fail:404 message:@"Not found."];
		return;
	}
	const char *want = PBRouteMethod(route);
	BOOL isGet = !strcmp(want, "GET");
	if (strcmp(_r.method, want) != 0 && !(isGet && _headOnly)) {
		NSString *allow = [NSString stringWithFormat:@"Allow: %s\r\n", isGet ? "GET, HEAD" : want];
		[self fail:405 message:@"That method isn't allowed here." fields:nil extra:allow];
		return;
	}
	// 4. unsafe methods must come from the portal itself
	if (!isGet && ![self unsafeAllowed]) {
		[self fail:403 message:@"This request isn't allowed."];
		return;
	}

	switch (route) {
	case PBRouteIndex: [self serveWebFile:@"index.html" cache:@"no-cache"]; break;
	case PBRouteFavicon: [self serveWebFile:@"favicon.png" cache:@"max-age=86400"]; break;
	case PBRouteStatic: {
		NSString *name = arg ? [NSString stringWithUTF8String:arg] : nil;
		if (!name || !PBIsStaticName(name)) [self fail:404 message:@"Not found."];
		else [self serveWebFile:name cache:@"max-age=86400"];
		break;
	}
	case PBRouteHello: [self serveHello]; break;
	case PBRoutePair: [self servePair]; break;
	case PBRoutePairPoll: [self servePairPoll:arg]; break;
	case PBRouteLibrary: [self serveLibrary]; break;
	case PBRouteStatus: [self serveStatus]; break;
	case PBRouteThumb: [self serveImage:arg preview:NO]; break;
	case PBRoutePreview: [self serveImage:arg preview:YES]; break;
	case PBRouteOriginal: [self serveOriginal:arg]; break;
	case PBRouteZip: [self serveZip]; break;
	case PBRouteUpload: [self serveUpload]; break;
	case PBRouteDelete: [self serveDelete]; break;
	case PBRouteDeletePoll: [self serveDeletePoll:arg]; break;
	case PBRouteTLS: [self serveTLSInfo]; break;
	case PBRouteProfile: [self serveProfile]; break;
	case PBRouteNone: [self fail:404 message:@"Not found."]; break;
	}
}

#pragma mark static and small JSON routes

- (void)serveWebFile:(NSString *)name cache:(NSString *)cache {
	NSData *d = PBWebFiles()[name];
	if (!d) {
		[self fail:404 message:@"Not found."];
		return;
	}
	const char *type = pb_http_mime([name pathExtension].UTF8String ?: "");
	[self respond:200 type:type extra:[NSString stringWithFormat:@"Cache-Control: %@\r\n", cache] body:d media:NO];
}

// A computer that isn't connected yet learns only what the pairing card needs (the name is public over Bonjour
// anyway); the model, iOS version, device id and settings come once it is (the page asks again after pairing).
- (void)serveHello {
	NSMutableDictionary *o = [NSMutableDictionary dictionaryWithDictionary:@{
		@"app": @"PhotoBeam",
		@"version": PBAppVersion(),
		@"device": [PBNetwork deviceName] ?: @"iPhone",
		@"auth": _authorized ? @"ok" : @"needed",
		@"approval": [PBSettings askBeforeConnecting] ? @YES : @NO,
	}];
	if (_authorized) {
		o[@"model"] = [PBNetwork modelName] ?: @"iPhone";
		o[@"ios"] = [PBNetwork systemVersion] ?: @"";
		o[@"deviceId"] = [PBSettings deviceId] ?: @"";
		o[@"uploads"] = [PBSettings allowUploads] ? @YES : @NO;
		o[@"deletes"] = [PBSettings allowDeleting] ? @YES : @NO;
		o[@"access"] = PBAccessString([PBLibrary shared].access);
	}
	[self respondJSON:200 object:o extra:nil];
}

// The biggest upload that fits right now, by the same rule as serveUpload (twice its size plus the margin, next to
// the uploads already in flight), so the page can say so before it sends a file the iPhone would refuse.
static long long PBUploadRoom(void) {
	struct statfs sf;
	if (statfs(PBDataDirectory().fileSystemRepresentation, &sf) != 0) return 0;
	long long freeBytes = (long long)sf.f_bavail * (long long)sf.f_bsize;
	long long room = (freeBytes - PBAtomicRead(&gPBUploadReserved) - kPBFreeMargin) / 2;
	if (room < 0) return 0;
	return room > kPBMaxUpload ? kPBMaxUpload : room;
}

- (void)serveStatus {
	PBLibrary *lib = [PBLibrary shared];
	NSDictionary *o = @{
		@"version": @((unsigned long long)lib.version),
		@"access": PBAccessString(lib.access),
		@"uploads": [PBSettings allowUploads] ? @YES : @NO,
		@"deletes": [PBSettings allowDeleting] ? @YES : @NO,
		@"maxUpload": @(PBUploadRoom()),
		@"done": PBDoneJobs(),
	};
	[self respondJSON:200 object:o extra:nil];
}

// YES when the library index can answer; otherwise the 403/503 has been sent.
- (BOOL)libraryReady {
	PBLibrary *lib = [PBLibrary shared];
	if (lib.access != PBAccessDenied && [lib waitUntilReady:kPBLibraryWait]) return YES;
	if (lib.access == PBAccessDenied) {
		[self fail:403 message:kPBDeniedMessage fields:@{ @"access": @"denied" } extra:nil];
	} else {
		[self fail:503 message:@"Still reading your library. Try again in a moment." fields:@{ @"retry": @YES }
		     extra:@"Retry-After: 2\r\n"];
	}
	return NO;
}

- (void)serveLibrary {
	if (![self libraryReady]) return;
	NSData *d = [[PBLibrary shared] libraryJSON];
	if (!d) {
		[self fail:503 message:@"Still reading your library. Try again in a moment." fields:@{ @"retry": @YES }
		     extra:@"Retry-After: 2\r\n"];
		return;
	}
	[self respond:200 type:"application/json; charset=utf-8" extra:@"Cache-Control: no-store\r\n" body:d media:NO];
}

- (PBItem *)itemForArg:(const char *)arg {
	NSString *iid = PBItemId(arg);
	if (!iid) {
		[self fail:404 message:@"That photo isn't on this iPhone."];
		return nil;
	}
	if (![self libraryReady]) return nil;
	PBItem *item = [[PBLibrary shared] itemWithId:iid];
	if (!item) [self fail:404 message:@"That photo isn't on this iPhone anymore."];
	return item;
}

- (void)serveImage:(const char *)arg preview:(BOOL)preview {
	PBItem *item = [self itemForArg:arg];
	if (!item) return;
	PBLibrary *lib = [PBLibrary shared];
	NSData *d = preview ? [lib previewJPEGForItem:item] : [lib thumbnailJPEGForItem:item];
	if (!d.length) {
		[self fail:404 message:@"That photo isn't on this iPhone anymore."];
		return;
	}
	[self respond:200 type:"image/jpeg" extra:@"Cache-Control: private, max-age=31536000\r\n" body:d media:YES];
}

#pragma mark originals

- (BOOL)queryFlag:(const char *)key {
	char v[8];
	long n = pb_http_query(_r.query, key, v, sizeof v);
	return n == 1 && v[0] == '1';
}

- (void)serveOriginal:(const char *)arg {
	PBItem *item = [self itemForArg:arg];
	if (!item) return;
	NSString *err = nil;
	id<PBOriginalReader> reader = [[PBLibrary shared] openOriginalForItem:item error:&err];
	if (!reader) {
		[self fail:500 message:err ?: @"This file couldn't be read right now. Try again."];
		return;
	}
	long long size = reader.size;
	if (size < 0) size = 0;
	BOOL isInline = [self queryFlag:"inline"];
	NSString *name = item.filename.length ? item.filename : @"file";
	NSString *ext = [[name pathExtension] lowercaseString];
	const char *type = (isInline && [ext isEqualToString:@"mov"]) ? "video/mp4" : pb_http_mime(ext.UTF8String ?: "");
	char lastModified[32];
	pb_http_date((time_t)item.date.timeIntervalSince1970, lastModified);
	NSString *etag = [NSString stringWithFormat:@"\"%@-%lld\"", item.itemId, size];

	int status = 200;
	long long start = 0, end = size - 1;
	const char *range = pb_http_header(&_r, "Range");
	if (range) {
		const char *ifRange = pb_http_header(&_r, "If-Range");
		BOOL honor = !ifRange || !strcmp(ifRange, etag.UTF8String) || !strcmp(ifRange, lastModified);
		int rr = honor ? pb_http_range(range, size, &start, &end) : 0;
		if (rr < 0) {
			[reader close];
			[self fail:416 message:@"That part of the file doesn't exist." fields:nil
			     extra:[NSString stringWithFormat:@"Content-Range: bytes */%lld\r\n", size]];
			return;
		}
		if (rr == 1) {
			status = 206;
		} else {
			start = 0;
			end = size - 1;
		}
	}
	long long length = size > 0 ? end - start + 1 : 0;

	NSMutableString *extra = [NSMutableString stringWithCapacity:512];
	[extra appendFormat:@"Accept-Ranges: bytes\r\nETag: %@\r\nLast-Modified: %s\r\n", etag, lastModified];
	[extra appendString:@"Cache-Control: private, no-cache\r\n"];
	[extra appendFormat:@"Content-Disposition: %@\r\n", PBContentDisposition(isInline, name)];
	if (status == 206) [extra appendFormat:@"Content-Range: bytes %lld-%lld/%lld\r\n", start, end, size];
	if (![self sendHead:status type:type length:length extra:extra]) {
		[reader close];
		return;
	}
	// a whole download (not a viewer, a HEAD or a part): history, and its job id once every byte has gone out
	BOOL fullDownload = status == 200 && !isInline;
	NSString *job = fullDownload && !_headOnly ? PBJobId(_r.query) : nil;
	if (_headOnly || length == 0) {
		[reader close];
		if (!_headOnly && fullDownload) {
			PBRecordTransfer(NO, name, 1, size, _computerName);
			PBJobDone(job);
		}
		return;
	}

	PBActivity *act = PBActivityBegin([@"Sending " stringByAppendingString:name]);
	long long off = start, stop = start + length;
	BOOL ok = YES;
	while (off < stop) {
		if (_listener->_stopped) {
			ok = NO;
			break;
		}
		size_t want = (size_t)MIN((long long)_ioSize, stop - off);
		long n;
		@autoreleasepool {
			n = [reader readAtOffset:off into:_io length:want];
		}
		if (n <= 0 || (size_t)n > want) {   // the file shrank or can't be read: the browser sees a short body
			PBLogE(@"http: reading %@ failed at %lld of %lld", name, off, size);
			ok = NO;
			break;
		}
		if (!PBSendAll(_fd, _io, (size_t)n, YES)) {
			ok = NO;
			break;
		}
		off += n;
	}
	[reader close];
	PBActivityEnd(act);
	if (!ok) {
		_mustClose = YES;
		return;
	}
	if (fullDownload) {
		PBRecordTransfer(NO, name, 1, size, _computerName);
		PBJobDone(job);
	}
}

#pragma mark zip

- (void)serveZip {
	if (_r.content_length < 0) {
		_mustClose = YES;
		[self fail:411 message:PBStatusSentence(411)];
		return;
	}
	if (_r.content_length > kPBZipBodyCap) {
		[self fail:413 message:@"Too many items at once. Pick fewer and try again."];
		return;
	}
	NSData *body = [self readWholeBody];
	if (!body) {
		_mustClose = YES;
		return;
	}
	size_t blen = body.length;
	char *text = malloc(blen + 1);
	char *ids = malloc(blen + 1);
	if (!text || !ids) {
		free(text);
		free(ids);
		[self fail:500 message:@"The iPhone is out of memory. Try fewer items."];
		return;
	}
	memcpy(text, body.bytes, blen);
	text[blen] = 0;
	char rawName[512];
	long idsLen = pb_http_query(text, "ids", ids, blen + 1);
	long nameLen = pb_http_query(text, "name", rawName, sizeof rawName);
	NSString *job = PBJobId(text);
	free(text);

	NSMutableOrderedSet *wanted = [NSMutableOrderedSet orderedSet];
	BOOL tooMany = NO;
	if (idsLen > 0) {
		char *save = NULL;
		for (char *tok = strtok_r(ids, ", \t\r\n", &save); tok; tok = strtok_r(NULL, ", \t\r\n", &save)) {
			NSString *iid = PBItemId(tok);
			if (!iid) continue;
			[wanted addObject:iid];
			if (wanted.count > kPBMaxZipItems) {
				tooMany = YES;
				break;
			}
		}
	}
	free(ids);
	if (tooMany) {
		[self fail:413 message:@"Pick 5000 items or fewer."];
		return;
	}
	if (!wanted.count) {
		[self fail:400 message:@"Pick at least one photo or video."];
		return;
	}
	if (![self libraryReady]) return;

	PBLibrary *lib = [PBLibrary shared];
	NSMutableArray *items = [NSMutableArray arrayWithCapacity:wanted.count];
	NSMutableArray *sizes = [NSMutableArray arrayWithCapacity:wanted.count];
	for (NSString *iid in wanted) {
		@autoreleasepool {
			PBItem *it = [lib itemWithId:iid];
			if (!it) continue;
			long long sz = it.byteSize;
			if (sz <= 0) {   // unknown in the index: ask the file itself
				NSString *e = nil;
				id<PBOriginalReader> r = [lib openOriginalForItem:it error:&e];
				sz = r ? r.size : -1;
				[r close];
			}
			if (sz < 0) {
				PBLogE(@"zip: skipping %@, can't read its size", it.filename);
				continue;
			}
			[items addObject:it];
			[sizes addObject:@(sz)];
		}
		if (_listener->_stopped) {
			_mustClose = YES;
			return;
		}
	}
	if (!items.count) {
		[self fail:404 message:@"Those items aren't on this iPhone anymore."];
		return;
	}

	size_t count = items.count;
	pb_zip_entry *entries = calloc(count, sizeof *entries);
	char **names = calloc(count, sizeof *names);
	BOOL okNames = entries && names;
	for (size_t i = 0; okNames && i < count; i++) {
		PBItem *it = items[i];
		char safe[256];
		pb_http_safe_filename(it.filename.UTF8String ?: "", safe, sizeof safe);
		names[i] = strdup(safe);
		if (!names[i]) okNames = NO;
	}
	if (okNames && pb_zip_unique_names(names, count) != 0) okNames = NO;
	if (!okNames) {
		for (size_t i = 0; names && i < count; i++) free(names[i]);
		free(names);
		free(entries);
		[self fail:500 message:@"The iPhone is out of memory. Try fewer items."];
		return;
	}
	for (size_t i = 0; i < count; i++) {
		PBItem *it = items[i];
		entries[i].name = names[i];
		entries[i].size = (uint64_t)[sizes[i] longLongValue];
		entries[i].mtime = (time_t)it.date.timeIntervalSince1970;
	}
	uint64_t total = pb_zip_total_size(entries, count);

	NSString *zipName = nil;
	if (nameLen > 0) {
		NSString *n = PBSafeName(rawName);
		if ([[n lowercaseString] hasSuffix:@".zip"]) n = [n substringToIndex:n.length - 4];
		n = [n stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
		if (n.length) zipName = n;
	}
	if (!zipName) {
		time_t now = time(NULL);
		struct tm tm;
		localtime_r(&now, &tm);
		char day[16];
		strftime(day, sizeof day, "%Y-%m-%d", &tm);
		NSString *model = [PBNetwork modelName] ?: @"iPhone";
		zipName = [NSString stringWithFormat:@"%@ Photos %s", [model hasPrefix:@"iPod"] ? @"iPod" : @"iPhone", day];
	}
	NSString *extra = [NSString stringWithFormat:@"Cache-Control: no-store\r\nContent-Disposition: %@\r\n",
	                                             PBContentDisposition(NO, [zipName stringByAppendingString:@".zip"])];
	// every item stays held for the whole stream, so a delete can't take one away before its turn comes
	NSMutableArray *heldIds = [NSMutableArray arrayWithCapacity:count];
	for (PBItem *it in items) {
		if (it.itemId) [heldIds addObject:it.itemId];
	}
	if (![[PBLibrary shared] holdItemIds:heldIds]) {
		for (size_t i = 0; i < count; i++) free(names[i]);
		free(names);
		free(entries);
		[self fail:409 message:@"Some of these items are being deleted on the iPhone."];
		return;
	}
	int rc = -1;
	if ([self sendHead:200 type:"application/zip" length:(long long)total extra:extra]) {
		PBActivity *act = PBActivityBegin([@"Sending " stringByAppendingString:PBItemsText(count)]);
		PBZipCtx *z = [[PBZipCtx alloc] init];
		z->_fd = _fd;
		z->_listener = _listener;
		z->_items = items;
		z->_sizes = sizes;
		pb_zip_io io;
		memset(&io, 0, sizeof io);
		io.open = PBZipOpen;
		io.read = PBZipRead;
		io.close = PBZipClose;
		io.emit = PBZipEmit;
		io.ctx = (__bridge void *)z;
		io.chunk = kPBZipChunk;
		rc = pb_zip_stream(entries, count, &io);
		if (z->_reader) {   // after a failed open or an aborted emit
			[z->_reader close];
			z->_reader = nil;
		}
		PBActivityEnd(act);
	}
	[[PBLibrary shared] releaseItemIds:heldIds];
	for (size_t i = 0; i < count; i++) free(names[i]);
	free(names);
	free(entries);
	if (rc != 0) {
		if (_responded) PBLogE(@"zip: %lu items stopped early (%d)", (unsigned long)count, rc);
		_mustClose = YES;
		return;
	}
	PBRecordTransfer(NO, [NSString stringWithFormat:@"%@ (ZIP)", PBItemsText(count)], count, (long long)total,
	                 _computerName);
	PBJobDone(job);
}

#pragma mark upload

static NSString *PBUploadError(NSString *err, int *status) {
	if (!err.length) {
		*status = 500;
		return @"The iPhone couldn't save this file.";
	}
	if ([err rangeOfString:@"allowed"].location != NSNotFound) *status = 403;
	else if ([err rangeOfString:@"too long"].location != NSNotFound) *status = 504;
	else if ([err rangeOfString:@"can't be"].location != NSNotFound || [err hasPrefix:@"Only "]) *status = 415;
	else *status = 500;
	return err;
}

- (void)serveUpload {
	if (![PBSettings allowUploads]) {
		[self fail:403 message:@"Uploads are turned off on the iPhone."];
		return;
	}
	const char *x = pb_http_header(&_r, "X-PhotoBeam");
	if (!x || strcmp(x, "1") != 0) {
		[self fail:403 message:@"This request isn't allowed."];
		return;
	}
	if (_r.content_length < 0) {
		_mustClose = YES;
		[self fail:411 message:@"Send the file with a Content-Length."];
		return;
	}
	if (_r.content_length == 0) {
		[self fail:400 message:@"That file is empty."];
		return;
	}
	if (_r.content_length > kPBMaxUpload) {
		[self fail:413 message:@"Files over 4 GB can't be added."];
		return;
	}
	char raw[1024];
	if (pb_http_query(_r.query, "name", raw, sizeof raw) <= 0) {
		[self fail:400 message:@"The file name is missing or too long."];
		return;
	}
	NSString *display = PBSafeName(raw);
	NSString *ext = [[display pathExtension] lowercaseString];
	if ([ext isEqualToString:@"heic"] || [ext isEqualToString:@"heif"]) {
		[self fail:415 message:@"HEIC photos can't be opened on iOS 6. Export them as JPEG first."];
		return;
	}
	static NSSet *allowed;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		allowed = [NSSet setWithObjects:@"jpg", @"jpeg", @"png", @"gif", @"mov", @"mp4", @"m4v", nil];
	});
	if (![allowed containsObject:ext]) {
		[self fail:415 message:@"PhotoBeam can add JPEG, PNG and GIF photos and MOV, MP4 and M4V videos."];
		return;
	}
	// the Camera Roll takes an image as one in-memory copy (PBLibrary refuses big ones): say so before the body comes
	BOOL isImage = [ext isEqualToString:@"jpg"] || [ext isEqualToString:@"jpeg"] || [ext isEqualToString:@"png"] ||
	               [ext isEqualToString:@"gif"];
	if (isImage && _r.content_length > kPBMaxPhotoUpload) {
		[self fail:413 message:@"Photos over 64 MB can't be added."];
		return;
	}
	if ([PBLibrary shared].access == PBAccessDenied) {
		[self fail:403 message:kPBDeniedMessage fields:@{ @"access": @"denied" } extra:nil];
		return;
	}
	NSString *dir = PBIncomingDir();
	struct statfs sf;
	if (!dir || statfs(dir.fileSystemRepresentation, &sf) != 0) {
		[self fail:500 message:@"The iPhone couldn't make room for this file."];
		return;
	}
	long long size = _r.content_length;
	// room for the temporary file AND the Camera Roll's own copy of it, plus a margin
	long long need = 2 * size;
	unsigned long long freeBytes = (unsigned long long)sf.f_bavail * (unsigned long long)sf.f_bsize;
	int64_t reserved = OSAtomicAdd64Barrier(need, &gPBUploadReserved);   // this upload plus any others in flight
	if (freeBytes < (unsigned long long)reserved + (unsigned long long)kPBFreeMargin) {
		OSAtomicAdd64Barrier(-need, &gPBUploadReserved);
		[self fail:507 message:@"There isn't enough free space on the iPhone for this file."];
		return;
	}

	uint8_t rnd[8];
	arc4random_buf(rnd, sizeof rnd);
	NSString *tmpName = [NSString stringWithFormat:@"%02x%02x%02x%02x%02x%02x%02x%02x.%@", rnd[0], rnd[1], rnd[2],
	                                               rnd[3], rnd[4], rnd[5], rnd[6], rnd[7], ext];
	NSString *path = [dir stringByAppendingPathComponent:tmpName];
	const char *cpath = path.fileSystemRepresentation;
	int fd = open(cpath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	if (fd < 0) {
		OSAtomicAdd64Barrier(-need, &gPBUploadReserved);
		[self fail:500 message:@"The iPhone couldn't make room for this file."];
		return;
	}
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);

	PBActivity *act = PBActivityBegin([@"Receiving " stringByAppendingString:display]);
	BOOL ok = YES;
	int failStatus = 0;
	while (_bodyLeft > 0) {
		long n = [self readBodyInto:_io max:_ioSize];
		if (n <= 0) {   // the computer stopped sending: nobody to answer
			ok = NO;
			break;
		}
		OSAtomicAdd64Barrier(n, &gPBBytesMedia);
		if (!PBWriteFileAll(fd, _io, (size_t)n)) {
			ok = NO;
			failStatus = errno == ENOSPC ? 507 : 500;
			break;
		}
	}
	if (close(fd) != 0 && ok) {
		ok = NO;
		failStatus = 500;
	}
	if (!ok) {
		unlink(cpath);
		OSAtomicAdd64Barrier(-need, &gPBUploadReserved);
		PBActivityEnd(act);
		_mustClose = YES;
		if (failStatus == 507) [self fail:507 message:@"There isn't enough free space on the iPhone for this file."];
		else if (failStatus) [self fail:500 message:@"The iPhone couldn't save this file."];
		else PBLog(@"http: upload of %@ from %@ stopped early", display, _ip);
		return;
	}

	NSString *err = nil;
	BOOL saved = [[PBLibrary shared] saveFileToCameraRoll:path filename:display error:&err];
	int st = 500;
	NSString *msg = saved ? nil : PBUploadError(err, &st);
	BOOL stillSaving = !saved && st == 504;   // past the wait, but the Camera Roll may still be copying it
	if (stillSaving) PBDeleteLater(path);
	else unlink(cpath);
	OSAtomicAdd64Barrier(-need, &gPBUploadReserved);
	PBActivityEnd(act);
	if (stillSaving) {
		// Telling the page it failed would invite Try Again and a second copy once this one lands: it is accepted,
		// and the file stays for the Camera Roll until it is surely done with it.
		PBLogE(@"http: saving %@ is taking long, left to finish on its own", display);
		[self respondJSON:202 object:@{ @"ok": @YES, @"saving": @YES } extra:nil];
		PBRecordTransfer(YES, display, 1, size, _computerName);
		return;
	}
	if (!saved) {
		PBLogE(@"http: saving %@ failed: %@", display, msg);
		[self fail:st message:msg];
		return;
	}
	[self respondJSON:200 object:@{ @"ok": @YES } extra:nil];
	PBRecordTransfer(YES, display, 1, size, _computerName);
}

#pragma mark pairing

- (void)servePair {
	if (![PBSettings askBeforeConnecting]) {   // nothing to ask: an alert would only be noise (or a token for later)
		[self fail:409 message:@"This iPhone lets devices connect without asking now. Reload this page."];
		return;
	}
	if (_r.content_length < 0) {
		_mustClose = YES;
		[self fail:411 message:PBStatusSentence(411)];
		return;
	}
	if (_r.content_length > kPBPairBodyCap) {
		[self fail:413 message:@"That request is too large."];
		return;
	}
	NSData *body = [self readWholeBody];
	if (!body) {
		_mustClose = YES;
		return;
	}
	NSString *name = nil;
	if (body.length) {
		// only a flat {"computer": "..."} is expected: deep nesting never reaches the parser, which recurses on this
		// thread's 512 KB stack
		const uint8_t *b = body.bytes;
		NSUInteger opens = 0;
		for (NSUInteger i = 0; i < body.length; i++) {
			if (b[i] == '[' || b[i] == '{') opens++;
		}
		if (opens > 16) {
			[self fail:400 message:PBStatusSentence(400)];
			return;
		}
		id j = [NSJSONSerialization JSONObjectWithData:body options:0 error:NULL];
		id v = [j isKindOfClass:[NSDictionary class]] ? [(NSDictionary *)j objectForKey:@"computer"] : nil;
		if ([v isKindOfClass:[NSString class]]) {
			name = [(NSString *)v stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
		}
	}
	if (!name.length) name = PBGuessComputer(pb_http_header(&_r, "User-Agent")) ?: @"A device";
	PBPairRequest *req = [[PBTrust shared] requestApprovalWithName:name ip:_ip];   // PBTrust trims to 40
	if (!req) {
		[self fail:429 message:@"Too many devices are waiting. Answer them on the iPhone first."];
		return;
	}
	PBSetPairOwner(req.requestId, _ip);
	[self respondJSON:200 object:@{ @"request": req.requestId ?: @"", @"code": req.code ?: @"" } extra:nil];
}

// GET /api/tls (open): whether the secure address runs, where, and what the profile installs (DESIGN 4.7).
- (void)serveTLSInfo {
	int hp = (int)gPBHttpsPort;
	NSMutableDictionary *o = [NSMutableDictionary dictionary];
	o[@"https"] = hp ? @YES : @NO;
	o[@"secure"] = _listener->_tls ? @YES : @NO;
	if (hp) o[@"port"] = @(hp);
	NSString *fp = [[PBCert shared] caFingerprint];
	if (fp) o[@"fingerprint"] = fp;
	NSString *cn = [[PBCert shared] caName];
	if (cn) o[@"caName"] = cn;
	NSString *pub = hp ? [[PBCert shared] publicHostForAddress:_listener.address] : nil;
	if (pub) o[@"publicHost"] = pub;   // trusted everywhere: the page moves there without any setup
	o[@"profile"] = @"/PhotoBeam.mobileconfig";
	[self respondJSON:200 object:o extra:nil];
}

// GET /PhotoBeam.mobileconfig (open): the profile that makes the other phone trust this iPhone's CA. Public data
// (a certificate), so it needs no pairing; trusting it is the person's own choice in Settings on that phone.
- (void)serveProfile {
	NSData *d = [[PBCert shared] profileForDevice:[PBNetwork deviceName]];
	if (!d.length) {
		[self fail:503 message:@"The secure address isn't ready yet. Try again in a minute."];
		return;
	}
	[self respond:200 type:"application/x-apple-aspen-config"
	        extra:@"Cache-Control: no-store\r\nContent-Disposition: attachment; filename=\"PhotoBeam.mobileconfig\"\r\n"
	         body:d media:NO];
}

// POST /api/delete {"ids": [...]} (DESIGN 3): asks the iPhone; the answer comes from GET /api/delete/<request>.
- (void)serveDelete {
	if (_r.content_length < 0) {
		_mustClose = YES;
		[self fail:411 message:PBStatusSentence(411)];
		return;
	}
	if (_r.content_length > kPBDeleteBodyCap) {
		[self fail:413 message:@"That's too many items at once. Delete up to 5,000 at a time."];
		return;
	}
	NSData *body = [self readWholeBody];
	if (!body) {
		_mustClose = YES;
		return;
	}
	// a flat {"ids": ["...", ...]} only: deep nesting never reaches the parser (it recurses on a 512 KB stack)
	const uint8_t *b = body.bytes;
	NSUInteger opens = 0;
	for (NSUInteger i = 0; i < body.length; i++) {
		if (b[i] == '[' || b[i] == '{') opens++;
	}
	id j = opens <= 4 && body.length ? [NSJSONSerialization JSONObjectWithData:body options:0 error:NULL] : nil;
	id list = [j isKindOfClass:[NSDictionary class]] ? [(NSDictionary *)j objectForKey:@"ids"] : nil;
	if (![list isKindOfClass:[NSArray class]] || ![(NSArray *)list count]) {
		[self fail:400 message:@"No items were named."];
		return;
	}
	NSMutableArray *ids = [NSMutableArray arrayWithCapacity:[(NSArray *)list count]];
	NSUInteger bad = 0;
	for (id v in (NSArray *)list) {
		const char *c = [v isKindOfClass:[NSString class]] ? [(NSString *)v UTF8String] : NULL;
		BOOL ok = c && strlen(c) == 36;
		for (size_t k = 0; ok && k < 36; k++) ok = isxdigit((unsigned char)c[k]) || c[k] == '-';
		if (ok)
			[ids addObject:[(NSString *)v uppercaseString]];
		else
			bad++;
	}
	NSUInteger skipped = 0;
	int status = 400;
	NSString *why = nil;
	PBDeleteRequest *req = [[PBDeletes shared] requestDeleteOf:ids computer:_computerName ip:_ip skipped:&skipped
	                                                    status:&status error:&why];
	if (!req) {
		[self fail:status message:why ?: PBStatusSentence(status)];
		return;
	}
	[self respondJSON:202 object:@{ @"request": req.requestId ?: @"", @"count": @(req.itemIds.count),
	                                @"skipped": @(skipped + bad) } extra:nil];
}

// GET /api/delete/<request>: long-polls up to kPBPairWait for the next change.
- (void)serveDeletePoll:(const char *)arg {
	if (!arg || !PBIsHexString(arg, 16)) {
		[self respondJSON:200 object:@{ @"state": @"expired" } extra:nil];
		return;
	}
	NSString *rid = [[NSString stringWithUTF8String:arg] lowercaseString];
	PBDeletes *d = [PBDeletes shared];
	double deadline = PBNow() + kPBPairWait;
	NSDictionary *first = [d waitForRequest:rid ip:_ip timeout:0], *answer = first;
	NSString *st = first[@"state"];
	if ([st isEqualToString:@"pending"] || [st isEqualToString:@"deleting"]) {
		for (;;) {
			double left = deadline - PBNow();
			double slice = left < 1.0 ? (left > 0 ? left : 0) : 1.0;
			answer = [d waitForRequest:rid ip:_ip timeout:slice];
			if (![answer isEqual:first] || left <= 1.0) break;
			if (_listener->_stopped || [self peerClosed]) {   // nobody left to tell
				_mustClose = YES;
				_responded = YES;
				return;
			}
		}
	}
	[self respondJSON:200 object:answer ?: @{ @"state": @"expired" } extra:nil];
}

// The computer hung up (or is gone). Data waiting to be read is a pipelined request, not a hang-up.
- (BOOL)peerClosed {
	struct pollfd p;
	p.fd = _fd;
	p.events = POLLIN;
	p.revents = 0;
	if (poll(&p, 1, 0) <= 0) return NO;
	if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return YES;
	if (p.revents & POLLIN) {
		char c;
		ssize_t n = recv(_fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
		if (n == 0) return YES;
		if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return YES;
		// on the secure address a TLS alert record (close_notify) arrives before the FIN: the browser has gone
		if (n == 1 && (unsigned char)c == 0x15 && PBTLSFor(_fd)) return YES;
	}
	return NO;
}

- (void)servePairPoll:(const char *)arg {
	if (!arg || !PBIsHexString(arg, 16)) {
		[self respondJSON:200 object:@{ @"state": @"expired" } extra:nil];
		return;
	}
	NSString *rid = [[NSString stringWithUTF8String:arg] lowercaseString];
	// only the address that asked may collect the answer (and the cookie with it)
	NSString *owner = PBPairOwner(rid);
	if (!owner || ![owner isEqualToString:_ip]) {
		[self respondJSON:200 object:@{ @"state": @"expired" } extra:nil];
		return;
	}
	PBTrust *trust = [PBTrust shared];
	double deadline = PBNow() + kPBPairWait;
	NSString *state = @"pending", *token = nil;
	for (;;) {
		double left = deadline - PBNow();
		double slice = left < 1.0 ? (left > 0 ? left : 0) : 1.0;
		state = [trust waitForRequest:rid timeout:slice newToken:&token];
		if (![state isEqualToString:@"pending"] || left <= 1.0) break;
		if (_listener->_stopped || [self peerClosed]) {   // nobody left to tell
			_mustClose = YES;
			_responded = YES;
			return;
		}
	}
	NSString *extra = nil;
	if (token.length) {
		extra = [NSString stringWithFormat:@"Set-Cookie: pb_token=%@; Path=/; Max-Age=31536000; HttpOnly; "
		                                   @"SameSite=Strict\r\n", token];
	}
	[self respondJSON:200 object:@{ @"state": state ?: @"expired" } extra:extra];
	if (token.length) PBLog(@"http: %@ is now trusted", _ip);
}

@end

#pragma mark - PBServer

@interface PBServer () <NSNetServiceDelegate>
@property (nonatomic, readwrite) PBServerState state;
@property (nonatomic, readwrite, copy) NSString *address;
@property (nonatomic, readwrite) uint16_t port;
@property (nonatomic, readwrite, copy) NSString *urlString;
@property (nonatomic, readwrite, copy) NSString *bonjourURLString;
@property (nonatomic, readwrite, copy) NSString *lastError;
@property (nonatomic, readwrite) double bytesPerSecond;
@property (nonatomic, readwrite) BOOL busy;
@property (nonatomic, readwrite) NSUInteger connectedComputers;
@property (nonatomic, readwrite, copy) NSString *activity;
@end

@implementation PBServer {
	BOOL _wantOn;
	NSUInteger _gen;              // bumped by every teardown: a bind that finishes for an older gen is thrown away
	BOOL _binding;
	NSString *_bindingAddress;
	PBListener *_listener;
	PBListener *_lastListener;    // the one most recently stopped (the next bind waits for its thread to end)
	PBListener *_tlsListener;     // the secure address (DESIGN 4.7), next to _listener for the same Wi-Fi address
	PBListener *_lastTLSListener;
	BOOL _tlsBinding;
	NSTimer *_retryTimer;
	NSTimer *_statsTimer;
	NSNetService *_bonjour;
	NSMutableArray *_history;     // of PBTransfer, newest first
	dispatch_queue_t _bindQueue;
	dispatch_queue_t _ioQueue;
	double _lastTick;
	int64_t _lastAll;
	int64_t _lastMedia;
	double _lastMediaMove;
}

+ (instancetype)shared {
	static PBServer *s;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ s = [[PBServer alloc] init]; });
	return s;
}

- (instancetype)init {
	if ((self = [super init])) {
		_bindQueue = dispatch_queue_create("com.mbucc9000.photobeam.bind", DISPATCH_QUEUE_SERIAL);
		_ioQueue = dispatch_queue_create("com.mbucc9000.photobeam.history", DISPATCH_QUEUE_SERIAL);
		_history = [self loadHistory];
		[[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(networkChanged:)
		                                             name:PBNetworkChangedNotification object:nil];
		[[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(certReady:)
		                                             name:PBCertReadyNotification object:nil];
		time_t launched = time(NULL);
		dispatch_async(_ioQueue, ^{
			@autoreleasepool {
				PBCleanIncoming(launched);
			}
		});
	}
	return self;
}

#pragma mark state machine (main)

- (void)start {
	if (!_wantOn) {
		_wantOn = YES;
		PBLog(@"server: start");
		[[PBNetwork shared] start];
	}
	[self reconcile];
}

- (void)stop {
	if (!_wantOn && self.state == PBServerStateOff) return;
	_wantOn = NO;
	PBLog(@"server: stop");
	[self teardown];
	[self setState:PBServerStateOff address:nil port:0 error:nil];
}

- (void)networkChanged:(NSNotification *)n {
	(void)n;
	if (_wantOn) [self reconcile];
}

// Brings the listener in line with the switch and the current Wi-Fi address.
- (void)reconcile {
	if (!_wantOn) return;
	NSString *addr = [PBNetwork shared].wifiAddress;
	if (!addr.length) {
		[self teardown];
		[self setState:PBServerStateNoWifi address:nil port:0 error:nil];
		return;
	}
	if (_listener && !_listener->_stopped && [_listener.address isEqualToString:addr]) return;   // serving already
	if (_binding && [_bindingAddress isEqualToString:addr]) return;                             // on its way
	[self teardown];
	[self bindAddress:addr];
}

- (void)teardown {
	_gen++;
	_binding = NO;
	_bindingAddress = nil;
	[NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(reconcile) object:nil];
	[_retryTimer invalidate];
	_retryTimer = nil;
	if (_listener) {
		[_listener stop];
		_lastListener = _listener;
		_listener = nil;
		PBLog(@"server: listener closed");
	}
	if (_tlsListener) {
		[_tlsListener stop];
		_lastTLSListener = _tlsListener;
		_tlsListener = nil;
	}
	_tlsBinding = NO;
	OSAtomicCompareAndSwap32Barrier(gPBHttpsPort, 0, &gPBHttpsPort);
	_httpsURLString = nil;
	PBShutdownAllConnections();
	[self unpublishBonjour];
	[self stopStats];
	pthread_mutex_lock(&gPBLock);
	[gPBSeen removeAllObjects];
	pthread_mutex_unlock(&gPBLock);
}

- (void)bindAddress:(NSString *)addr {
	_binding = YES;
	_bindingAddress = [addr copy];
	NSUInteger gen = _gen;
	PBListener *previous = _lastListener;
	_lastListener = nil;
	NSString *host = [PBNetwork bonjourHost];
	[self setState:PBServerStateStarting address:nil port:0 error:nil];
	dispatch_async(_bindQueue, ^{
		@autoreleasepool {
			if (previous && ![previous waitExited:1.0]) PBLogE(@"server: the old listener is slow to stop");
			uint16_t port = 0;
			BOOL viaHelper = NO;
			NSString *why = nil;
			int fd = PBBindListener(addr, &port, &viaHelper, &why);
			dispatch_async(dispatch_get_main_queue(), ^{
				[self bindFinished:fd port:port helper:viaHelper error:why address:addr host:host gen:gen];
			});
		}
	});
}

- (void)bindFinished:(int)fd port:(uint16_t)port helper:(BOOL)viaHelper error:(NSString *)why
             address:(NSString *)addr host:(NSString *)host gen:(NSUInteger)gen {
	if (gen != _gen || !_wantOn) {   // stopped or rebinding meanwhile
		if (fd >= 0) close(fd);
		return;
	}
	_binding = NO;
	_bindingAddress = nil;
	if (fd >= 0 && ![[PBNetwork shared].wifiAddress isEqualToString:addr]) {   // Wi-Fi moved while we bound
		close(fd);
		[self reconcile];
		return;
	}
	PBListener *L = nil;
	if (fd >= 0) {
		L = [[PBListener alloc] initWithFd:fd address:addr port:port bonjourHost:host];   // owns fd now
		if (![L start]) {
			L = nil;
			why = @"PhotoBeam couldn't start sharing. Trying again soon.";
		}
	}
	if (!L) {
		[self setState:PBServerStateFailed address:nil port:0 error:why ?: @"PhotoBeam couldn't start sharing."];
		_retryTimer = [NSTimer timerWithTimeInterval:kPBRetryDelay target:self selector:@selector(retryFired:)
		                                    userInfo:nil repeats:NO];
		[[NSRunLoop mainRunLoop] addTimer:_retryTimer forMode:NSRunLoopCommonModes];
		return;
	}
	_listener = L;
	PBLog(@"server: listening on %@:%u%@, subnet /%d", addr, (unsigned)port, viaHelper ? @" (helper)" : @"",
	      __builtin_popcount(ntohl(L->_mask.s_addr)));
	[self publishBonjour];
	[self startStats];
	[self setState:PBServerStateOn address:addr port:port error:nil];
	[[PBCert shared] prepareForAddress:addr host:host];   // the secure address follows when its certificate is ready
	[self startTLS];
}

#pragma mark the secure address (main, DESIGN 4.7)

- (void)certReady:(NSNotification *)n {
	(void)n;
	[self startTLS];
}

// Binds the secure address next to the plain one once the certificate for this Wi-Fi address exists.
- (void)startTLS {
	PBListener *L = _listener;
	if (!_wantOn || !L || L->_stopped || _tlsListener || _tlsBinding) return;
	NSString *addr = L.address, *host = L.bonjourHost;
	if (![[PBCert shared] sslCertificatesForAddress:addr] && ![[PBCert shared] publicCertificatesForAddress:addr]) return;
	_tlsBinding = YES;
	NSUInteger gen = _gen;
	PBListener *previous = _lastTLSListener;
	_lastTLSListener = nil;
	dispatch_async(_bindQueue, ^{
		@autoreleasepool {
			if (previous && ![previous waitExited:1.0]) PBLogE(@"server: the old secure listener is slow to stop");
			uint16_t port = 0;
			int fd = PBBindTLSListener(addr, &port);
			dispatch_async(dispatch_get_main_queue(), ^{
				[self tlsBound:fd port:port address:addr host:host gen:gen];
			});
		}
	});
}

- (void)tlsBound:(int)fd port:(uint16_t)port address:(NSString *)addr host:(NSString *)host gen:(NSUInteger)gen {
	if (gen != _gen || !_wantOn || !_listener || ![_listener.address isEqualToString:addr]) {
		if (fd >= 0) close(fd);
		return;
	}
	_tlsBinding = NO;
	if (fd < 0) {   // the plain address keeps working; the secure one is tried again shortly
		[NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(startTLS) object:nil];
		[self performSelector:@selector(startTLS) withObject:nil afterDelay:kPBRetryDelay];
		return;
	}
	PBListener *L = [[PBListener alloc] initWithFd:fd address:addr port:port bonjourHost:host];
	L->_tls = YES;
	if (![L start]) return;
	_tlsListener = L;
	OSAtomicCompareAndSwap32Barrier(gPBHttpsPort, (int32_t)port, &gPBHttpsPort);
	_httpsURLString = port == 443 ? [NSString stringWithFormat:@"https://%@", addr]
	                              : [NSString stringWithFormat:@"https://%@:%u", addr, (unsigned)port];
	PBLog(@"server: secure address on %@:%u", addr, (unsigned)port);
	[self.delegate serverStateDidChange:self];
}

- (void)retryFired:(NSTimer *)t {
	(void)t;
	_retryTimer = nil;
	if (_wantOn && !_listener && !_binding) [self reconcile];
}

- (void)listenerDied:(PBListener *)listener {
	if (listener == _tlsListener && listener) {
		PBLogE(@"server: the secure listening socket failed");
		_tlsListener = nil;
		OSAtomicCompareAndSwap32Barrier(gPBHttpsPort, 0, &gPBHttpsPort);
		_httpsURLString = nil;
		[self.delegate serverStateDidChange:self];
		[self performSelector:@selector(startTLS) withObject:nil afterDelay:2.0];
		return;
	}
	if (listener != _listener) return;
	PBLogE(@"server: the listening socket failed, starting again");
	[self teardown];
	[self setState:PBServerStateStarting address:nil port:0 error:nil];
	[self performSelector:@selector(reconcile) withObject:nil afterDelay:2.0];
}

- (void)setState:(PBServerState)st address:(NSString *)addr port:(uint16_t)port error:(NSString *)err {
	NSString *url = nil, *bonjour = nil;
	if (st == PBServerStateOn && addr.length) {
		url = port == 80 ? [NSString stringWithFormat:@"http://%@", addr]
		                 : [NSString stringWithFormat:@"http://%@:%u", addr, (unsigned)port];
		NSString *host = _listener.bonjourHost;
		if (host.length) {
			bonjour = port == 80 ? [NSString stringWithFormat:@"http://%@.local", host]
			                     : [NSString stringWithFormat:@"http://%@.local:%u", host, (unsigned)port];
		}
	} else {
		addr = nil;
		port = 0;
	}
	BOOL changed = st != _state || port != _port || !(addr == _address || [addr isEqualToString:_address]) ||
	               !(err == _lastError || [err isEqualToString:_lastError]) ||
	               !(url == _urlString || [url isEqualToString:_urlString]) ||
	               !(bonjour == _bonjourURLString || [bonjour isEqualToString:_bonjourURLString]);
	if (!changed) return;
	if (st != _state) PBLog(@"server: state %ld%@%@", (long)st, err ? @", " : @"", err ?: @"");
	_state = st;
	_address = [addr copy];
	_port = port;
	_lastError = [err copy];
	_urlString = [url copy];
	_bonjourURLString = [bonjour copy];
	if (st != PBServerStateOn) {
		_bytesPerSecond = 0;
		_busy = NO;
		_connectedComputers = 0;
		_activity = nil;
	}
	[self.delegate serverStateDidChange:self];
}

#pragma mark Bonjour (main)

- (void)publishBonjour {
	[self unpublishBonjour];
	if (!_listener) return;
	_bonjour = [[NSNetService alloc] initWithDomain:@"local." type:@"_http._tcp." name:[PBNetwork deviceName]
	                                           port:(int)_listener->_port];
	NSData *txt = [NSNetService dataFromTXTRecordDictionary:@{ @"path": [@"/" dataUsingEncoding:NSUTF8StringEncoding] }];
	if (txt) [_bonjour setTXTRecordData:txt];
	_bonjour.delegate = self;
	[_bonjour publish];
}

- (void)unpublishBonjour {
	if (!_bonjour) return;
	_bonjour.delegate = nil;
	[_bonjour stop];
	_bonjour = nil;
}

- (void)netService:(NSNetService *)sender didNotPublish:(NSDictionary *)errorDict {
	(void)sender;
	PBLogE(@"server: Bonjour didn't publish (%@)", errorDict[NSNetServicesErrorCode]);
}

#pragma mark stats (main, 10 Hz while On)

- (void)startStats {
	if (_statsTimer) return;
	_lastTick = PBNow();
	_lastAll = PBAtomicRead(&gPBBytesAll);
	_lastMedia = PBAtomicRead(&gPBBytesMedia);
	_lastMediaMove = 0;
	_statsTimer = [NSTimer timerWithTimeInterval:0.1 target:self selector:@selector(statsTick:) userInfo:nil
	                                     repeats:YES];
	[[NSRunLoop mainRunLoop] addTimer:_statsTimer forMode:NSRunLoopCommonModes];
}

- (void)stopStats {
	[_statsTimer invalidate];
	_statsTimer = nil;
	_bytesPerSecond = 0;
	_busy = NO;
	_connectedComputers = 0;
	_activity = nil;
}

- (void)statsTick:(NSTimer *)t {
	(void)t;
	double now = PBNow();
	int64_t all = PBAtomicRead(&gPBBytesAll);
	int64_t media = PBAtomicRead(&gPBBytesMedia);
	double dt = now - _lastTick;
	if (dt > 0.001) {
		double rate = (double)(all - _lastAll) / dt;
		double a = 1.0 - exp(-dt / kPBEmaTau);
		_bytesPerSecond += a * (rate - _bytesPerSecond);
		if (_bytesPerSecond < 1.0) _bytesPerSecond = 0;
		_lastTick = now;
		_lastAll = all;
	}
	if (media != _lastMedia) {
		_lastMedia = media;
		_lastMediaMove = now;
	}
	_busy = _lastMediaMove > 0 && now - _lastMediaMove < kPBBusyWindow;

	NSUInteger seen = 0;
	NSString *act = nil;
	pthread_mutex_lock(&gPBLock);
	NSMutableArray *old = nil;
	for (NSString *k in gPBSeen) {
		if (now - [gPBSeen[k] doubleValue] <= kPBSeenWindow) {
			seen++;
		} else {
			if (!old) old = [NSMutableArray array];
			[old addObject:k];
		}
	}
	if (old) [gPBSeen removeObjectsForKeys:old];
	act = [(PBActivity *)gPBActivities.lastObject text];
	pthread_mutex_unlock(&gPBLock);
	_connectedComputers = seen;
	if (!(act == _activity || [act isEqualToString:_activity])) _activity = [act copy];
}

#pragma mark history (main)

- (NSString *)historyPath {
	return [PBDataDirectory() stringByAppendingPathComponent:@"History.plist"];
}

- (NSMutableArray *)loadHistory {
	NSMutableArray *list = [NSMutableArray array];
	NSData *d = [NSData dataWithContentsOfFile:[self historyPath]];
	if (!d.length || d.length > 4 * 1024 * 1024) return list;
	id root = nil;
	@try {
		root = [NSKeyedUnarchiver unarchiveObjectWithData:d];
	} @catch (NSException *e) {
		PBLogE(@"server: History.plist is damaged, starting a new one");
		root = nil;
	}
	if ([root isKindOfClass:[NSArray class]]) {
		for (id t in (NSArray *)root) {
			if ([t isKindOfClass:[PBTransfer class]] && list.count < kPBHistoryMax) [list addObject:t];
		}
	}
	return list;
}

- (void)saveHistory {
	NSArray *snapshot = [_history copy];
	NSString *path = [self historyPath];
	dispatch_async(_ioQueue, ^{
		@autoreleasepool {
			NSData *d = [NSKeyedArchiver archivedDataWithRootObject:snapshot];
			NSError *error = nil;
			if (!d || ![d writeToFile:path options:NSDataWritingAtomic error:&error]) {
				PBLogE(@"server: can't save History.plist (%ld)", (long)error.code);
				return;
			}
			chmod(path.fileSystemRepresentation, 0600);
		}
	});
}

- (void)addTransfer:(PBTransfer *)t {
	if (!t) return;
	[_history insertObject:t atIndex:0];
	if (_history.count > kPBHistoryMax) {
		[_history removeObjectsInRange:NSMakeRange(kPBHistoryMax, _history.count - kPBHistoryMax)];
	}
	[self saveHistory];
	PBLog(@"transfer: %@ %@ %lld bytes %@ %@", t.incoming ? @"received" : @"sent", t.title, t.bytes,
	      t.incoming ? @"from" : @"to", t.computer);
	[self.delegate server:self didFinishTransfer:t];
}

- (NSArray *)history {
	return [_history copy];
}

- (void)clearHistory {
	[_history removeAllObjects];
	[self saveHistory];
}

@end
