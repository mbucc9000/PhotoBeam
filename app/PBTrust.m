// PBTrust.m: trusted computers (Trusted.plist) and pairing requests. One NSCondition guards everything; the pair
// long-poll waits on it. Trusted.plist format (XML plist, 0600):
//   <dict> <token: 64 lowercase hex> -> <dict> name (string), browser (string), ip (string), firstSeen (date),
//   lastSeen (date) </dict> ... </dict>
// Reading is lenient (a bare string value is taken as the name; dates may also be numbers of seconds since 1970).
// The file is re-read when its stat signature (inode, size, mtime) changes, checked at most once a second, so a tool
// can add or remove a token over SSH. Changes are merged three ways against the last read/written token set, so a
// token added on the phone is never lost to a token added by a tool at the same time.
#import "PBTrust.h"
#import "PBLog.h"
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

NSString *const PBTrustApprovalNeededNotification = @"PBTrustApprovalNeededNotification";
NSString *const PBTrustChangedNotification = @"PBTrustChangedNotification";

static const NSTimeInterval kPBPairLifetime = 120;   // a request expires this long after it was made
static const NSTimeInterval kPBPairRemember = 300;   // answered or expired requests answer polls until then
static const NSTimeInterval kPBDenyHold = 120;       // after "Don't Allow", that address gets the same answer
static const NSTimeInterval kPBTokenWindow = 60;     // after "Allow", polls get the cookie this long
static const NSUInteger kPBMaxPending = 3;           // in all, and at most one per address
static const NSTimeInterval kPBSeenSaveEvery = 30;   // lastSeen/ip changes reach the file at most this often
static const NSTimeInterval kPBFileCheckEvery = 1;   // Trusted.plist signature check at most this often
static const long long kPBMaxFileSize = 1024 * 1024;
static const NSUInteger kPBMaxNameLength = 40;

enum { PBReqPending = 0, PBReqAllowed, PBReqDenied, PBReqExpired };

typedef struct {
	int exists;
	dev_t dev;
	ino_t ino;
	off_t size;
	time_t msec;
	long mnsec;
} PBFileSig;

static double PBTrustNow(void) {
	static mach_timebase_info_data_t tb;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ mach_timebase_info(&tb); });
	return (double)mach_absolute_time() * (double)tb.numer / (double)tb.denom / 1e9;
}

static NSString *PBRandomHex(size_t bytes) {
	uint8_t raw[32];
	char out[65];
	static const char digits[] = "0123456789abcdef";
	if (bytes > sizeof raw) bytes = sizeof raw;
	arc4random_buf(raw, bytes);
	for (size_t i = 0; i < bytes; i++) {
		out[2 * i] = digits[raw[i] >> 4];
		out[2 * i + 1] = digits[raw[i] & 15];
	}
	out[2 * bytes] = 0;
	NSString *s = [NSString stringWithUTF8String:out];
	memset(raw, 0, sizeof raw);
	memset(out, 0, sizeof out);
	return s;
}

static BOOL PBIsHex(NSString *s, NSUInteger len) {
	if (![s isKindOfClass:[NSString class]] || s.length != len) return NO;
	for (NSUInteger i = 0; i < len; i++) {
		unichar c = [s characterAtIndex:i];
		BOOL ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
		if (!ok) return NO;
	}
	return YES;
}

// constant time for equal-length inputs (both n bytes)
static BOOL PBConstEqual(const char *a, const char *b, size_t n) {
	unsigned char d = 0;
	for (size_t i = 0; i < n; i++) d |= (unsigned char)(a[i] ^ b[i]);
	return d == 0;
}

static NSString *PBTrustPath(void) {
	return [PBDataDirectory() stringByAppendingPathComponent:@"Trusted.plist"];
}

static PBFileSig PBStatSig(NSString *path) {
	PBFileSig s;
	memset(&s, 0, sizeof s);
	struct stat st;
	if (stat(path.fileSystemRepresentation, &st) == 0) {
		s.exists = 1;
		s.dev = st.st_dev;
		s.ino = st.st_ino;
		s.size = st.st_size;
		s.msec = st.st_mtimespec.tv_sec;
		s.mnsec = st.st_mtimespec.tv_nsec;
	}
	return s;
}

static BOOL PBSigEqual(PBFileSig a, PBFileSig b) {
	return a.exists == b.exists && a.dev == b.dev && a.ino == b.ino && a.size == b.size && a.msec == b.msec &&
	       a.mnsec == b.mnsec;
}

static void PBPostOnMain(NSString *name, NSDictionary *info) {
	dispatch_async(dispatch_get_main_queue(), ^{
		[[NSNotificationCenter defaultCenter] postNotificationName:name object:nil userInfo:info];
	});
}

// A name fit for an alert: no control or format characters (bidi overrides, zero-width), no double quotes (the
// alert puts the name in quotes), single spaces, at most 40 characters on a character boundary.
static NSString *PBCleanName(NSString *name) {
	if (![name isKindOfClass:[NSString class]]) return @"A device";
	NSMutableCharacterSet *drop = [[NSCharacterSet controlCharacterSet] mutableCopy];
	[drop formUnionWithCharacterSet:[NSCharacterSet illegalCharacterSet]];
	NSMutableString *m = [NSMutableString stringWithCapacity:MIN(name.length, (NSUInteger)256)];
	NSUInteger n = MIN(name.length, (NSUInteger)256);
	BOOL lastSpace = YES;
	for (NSUInteger i = 0; i < n; i++) {
		unichar c = [name characterAtIndex:i];
		if ([drop characterIsMember:c]) continue;
		if (c == '"') c = '\'';
		if ([[NSCharacterSet whitespaceAndNewlineCharacterSet] characterIsMember:c]) {
			if (lastSpace) continue;
			c = ' ';
			lastSpace = YES;
		} else {
			lastSpace = NO;
		}
		[m appendFormat:@"%C", c];
	}
	NSString *s = [m stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
	if (s.length > kPBMaxNameLength) {
		NSRange r = [s rangeOfComposedCharacterSequenceAtIndex:kPBMaxNameLength];
		s = [[s substringToIndex:r.location] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
	}
	// a lone surrogate left behind by a cut is not valid text
	if (![s dataUsingEncoding:NSUTF8StringEncoding]) s = @"";
	return s.length ? s : @"A device";
}

static NSString *PBBrowserPart(NSString *name) {
	NSRange r = [name rangeOfString:@" on "];
	return r.location == NSNotFound ? name : [name substringToIndex:r.location];
}

static NSDate *PBDateValue(id v) {
	if ([v isKindOfClass:[NSDate class]]) return v;
	if ([v isKindOfClass:[NSNumber class]]) {
		double t = [v doubleValue];
		if (t > 1e12) t /= 1000.0;   // milliseconds
		if (t > 0) return [NSDate dateWithTimeIntervalSince1970:t];
	}
	return nil;
}

#pragma mark - PBComputer

@interface PBComputer ()
@property (nonatomic, readwrite, copy) NSString *token;
@property (nonatomic, readwrite, copy) NSString *name;
@property (nonatomic, readwrite, copy) NSString *ip;
@property (nonatomic, readwrite, strong) NSDate *firstSeen;
@property (nonatomic, readwrite, strong) NSDate *lastSeen;
@end

@implementation PBComputer

- (PBComputer *)snapshot {
	PBComputer *c = [[PBComputer alloc] init];
	c.token = self.token;
	c.name = self.name;
	c.ip = self.ip;
	c.firstSeen = self.firstSeen;
	c.lastSeen = self.lastSeen;
	return c;
}

@end

static PBComputer *PBComputerFromEntry(id key, id entry, NSDate *now) {
	if (!PBIsHex(key, 64)) return nil;
	NSString *name = nil, *ip = nil;
	NSDate *first = nil, *last = nil;
	if ([entry isKindOfClass:[NSString class]]) {
		name = entry;
	} else if ([entry isKindOfClass:[NSDictionary class]]) {
		NSDictionary *d = entry;
		id v = d[@"name"];
		if ([v isKindOfClass:[NSString class]]) name = v;
		if (!name.length) {
			v = d[@"browser"];
			if ([v isKindOfClass:[NSString class]]) name = v;
		}
		v = d[@"ip"];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] <= 64) ip = v;
		first = PBDateValue(d[@"firstSeen"]);
		last = PBDateValue(d[@"lastSeen"]);
	} else {
		return nil;
	}
	PBComputer *c = [[PBComputer alloc] init];
	c.token = [(NSString *)key lowercaseString];
	c.name = PBCleanName(name);
	c.ip = ip ?: @"";
	c.firstSeen = first ?: (last ?: now);
	c.lastSeen = last ?: c.firstSeen;
	return c;
}

// token -> PBComputer from a parsed plist (tolerates a {"computers": ...} wrapper and an array of entries with "token")
static NSDictionary *PBParseTrusted(id root) {
	NSMutableDictionary *out = [NSMutableDictionary dictionary];
	NSDate *now = [NSDate date];
	if ([root isKindOfClass:[NSDictionary class]] && [(NSDictionary *)root objectForKey:@"computers"])
		root = [(NSDictionary *)root objectForKey:@"computers"];
	if ([root isKindOfClass:[NSDictionary class]]) {
		[(NSDictionary *)root enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
			(void)stop;
			PBComputer *c = PBComputerFromEntry(key, obj, now);
			if (c) out[c.token] = c;
		}];
	} else if ([root isKindOfClass:[NSArray class]]) {
		for (id e in (NSArray *)root) {
			if (![e isKindOfClass:[NSDictionary class]]) continue;
			PBComputer *c = PBComputerFromEntry([(NSDictionary *)e objectForKey:@"token"], e, now);
			if (c) out[c.token] = c;
		}
	}
	return out;
}

#pragma mark - PBPairRequest

@interface PBPairRequest () {
@public
	int _state;
	double _createdMono;
	double _answeredMono; // when "Allow" or "Don't Allow" was tapped
	NSString *_token;     // set when allowed, for kPBTokenWindow
}
@property (nonatomic, readwrite, copy) NSString *requestId;
@property (nonatomic, readwrite, copy) NSString *code;
@property (nonatomic, readwrite, copy) NSString *name;
@property (nonatomic, readwrite, copy) NSString *ip;
@property (nonatomic, readwrite, strong) NSDate *created;
@end

@implementation PBPairRequest
@end

#pragma mark - PBTrust

@implementation PBTrust {
	NSCondition *_cond;
	NSMutableDictionary *_computers;   // token -> PBComputer (internal, mutable; callers get snapshots)
	NSSet *_fileTokens;                // tokens in Trusted.plist as last read or written
	NSMutableDictionary *_requests;    // requestId -> PBPairRequest
	PBFileSig _sig;                    // Trusted.plist as last read or written
	double _lastCheck;
	double _lastSave;
	BOOL _dirty;                       // lastSeen/ip not yet saved
	BOOL _saveScheduled;
	dispatch_queue_t _queue;           // delayed lastSeen saves
}

+ (instancetype)shared {
	static PBTrust *s;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ s = [[PBTrust alloc] init]; });
	return s;
}

- (instancetype)init {
	if ((self = [super init])) {
		_cond = [[NSCondition alloc] init];
		_computers = [NSMutableDictionary dictionary];
		_requests = [NSMutableDictionary dictionary];
		_fileTokens = [NSSet set];
		_queue = dispatch_queue_create("com.mbucc9000.photobeam.trust", DISPATCH_QUEUE_SERIAL);
		[_cond lock];
		[self reloadIfChangedLocked:YES];
		[_cond unlock];
		PBLog(@"trust: %lu trusted computer(s)", (unsigned long)_computers.count);
	}
	return self;
}

#pragma mark file (lock held)

// The file's entries, @{} when it doesn't exist, nil when it exists but can't be read or parsed.
- (NSDictionary *)readFileLocked {
	NSString *path = PBTrustPath();
	struct stat st;
	if (lstat(path.fileSystemRepresentation, &st) != 0) return errno == ENOENT ? @{} : nil;
	if (!S_ISREG(st.st_mode) || st.st_size > kPBMaxFileSize) return nil;
	NSData *data = [NSData dataWithContentsOfFile:path options:0 error:NULL];
	if (!data) return nil;
	if (!data.length) return @{};
	id root = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL
	                                                      error:NULL];
	if (!root) return nil;
	return PBParseTrusted(root);
}

- (void)reloadIfChangedLocked:(BOOL)force {
	double now = PBTrustNow();
	if (!force && now - _lastCheck < kPBFileCheckEvery) return;
	_lastCheck = now;
	PBFileSig sig = PBStatSig(PBTrustPath());
	if (PBSigEqual(sig, _sig)) return;
	NSDictionary *file = [self readFileLocked];
	_sig = sig;   // also when unreadable: don't retry every second until it changes again
	if (!file) {
		PBLogE(@"trust: Trusted.plist could not be read, keeping the list in memory");
		return;
	}
	NSSet *fileTokens = [NSSet setWithArray:file.allKeys];
	BOOL changed = NO;
	for (NSString *t in fileTokens) {
		if (!_computers[t] && ![_fileTokens containsObject:t]) {   // added by someone else
			_computers[t] = file[t];
			changed = YES;
		}
	}
	for (NSString *t in _fileTokens) {
		if (![fileTokens containsObject:t] && _computers[t]) {     // removed by someone else
			[_computers removeObjectForKey:t];
			changed = YES;
		}
	}
	_fileTokens = fileTokens;
	if (changed) {
		PBLog(@"trust: Trusted.plist changed on disk, %lu trusted computer(s)", (unsigned long)_computers.count);
		PBPostOnMain(PBTrustChangedNotification, nil);
	}
}

static BOOL PBWriteAll(int fd, const void *data, size_t len) {
	const uint8_t *p = data;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return NO;
		}
		if (n == 0) return NO;
		p += n;
		len -= (size_t)n;
	}
	return YES;
}

- (BOOL)saveLocked {
	[self reloadIfChangedLocked:YES];   // merge anything a tool added since the last read
	NSMutableDictionary *root = [NSMutableDictionary dictionaryWithCapacity:_computers.count];
	for (PBComputer *c in _computers.allValues) {
		root[c.token] = @{
			@"name": c.name ?: @"A device",
			@"browser": PBBrowserPart(c.name ?: @""),
			@"ip": c.ip ?: @"",
			@"firstSeen": c.firstSeen ?: [NSDate date],
			@"lastSeen": c.lastSeen ?: [NSDate date],
		};
	}
	NSData *data = [NSPropertyListSerialization dataWithPropertyList:root format:NSPropertyListXMLFormat_v1_0
	                                                         options:0 error:NULL];
	if (!data) return NO;
	NSString *path = PBTrustPath();
	NSString *tmp = [path stringByAppendingString:@".tmp"];
	const char *tmpC = tmp.fileSystemRepresentation;
	int fd = open(tmpC, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
	if (fd < 0) {
		PBLogE(@"trust: can't write Trusted.plist (errno %d)", errno);
		return NO;
	}
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	BOOL ok = fchmod(fd, 0600) == 0 && PBWriteAll(fd, data.bytes, data.length) && fsync(fd) == 0;
	if (close(fd) != 0) ok = NO;
	if (!ok || rename(tmpC, path.fileSystemRepresentation) != 0) {
		PBLogE(@"trust: can't save Trusted.plist (errno %d)", errno);
		unlink(tmpC);
		return NO;
	}
	_sig = PBStatSig(path);
	_fileTokens = [NSSet setWithArray:_computers.allKeys];
	_dirty = NO;
	_lastSave = PBTrustNow();
	return YES;
}

- (void)scheduleSeenSaveLocked {
	if (_saveScheduled) return;
	_saveScheduled = YES;
	double wait = kPBSeenSaveEvery - (PBTrustNow() - _lastSave);
	if (wait < 0) wait = 0;
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait * NSEC_PER_SEC)), _queue, ^{
		@autoreleasepool {
			BOOL saved = NO;
			[self->_cond lock];
			self->_saveScheduled = NO;
			if (self->_dirty) saved = [self saveLocked];
			[self->_cond unlock];
			if (saved) PBPostOnMain(PBTrustChangedNotification, nil);
		}
	});
}

// Marks requests past their lifetime expired and drops the ones nobody needs any more.
- (void)purgeLocked {
	double now = PBTrustNow();
	BOOL woke = NO;
	NSMutableArray *gone = nil;
	for (NSString *rid in _requests) {
		PBPairRequest *r = _requests[rid];
		double age = now - r->_createdMono;
		if (r->_state == PBReqPending && age >= kPBPairLifetime) {
			r->_state = PBReqExpired;
			woke = YES;
		}
		if (r->_token && now - r->_answeredMono >= kPBTokenWindow) r->_token = nil;
		if (age >= kPBPairRemember) {
			if (!gone) gone = [NSMutableArray array];
			[gone addObject:rid];
		}
	}
	if (gone) [_requests removeObjectsForKeys:gone];
	if (woke) [_cond broadcast];
}

#pragma mark computers

- (PBComputer *)computerForToken:(NSString *)token ip:(NSString *)ip {
	if (!PBIsHex(token, 64)) return nil;
	NSString *lower = [token lowercaseString];
	const char *want = lower.UTF8String;
	if (!want || strlen(want) != 64) return nil;
	PBComputer *result = nil;
	[_cond lock];
	[self reloadIfChangedLocked:NO];
	PBComputer *hit = nil;
	for (PBComputer *c in _computers.allValues) {   // no early exit: the same work for every token
		const char *have = c.token.UTF8String;
		if (have && strlen(have) == 64 && PBConstEqual(have, want, 64)) hit = c;
	}
	if (hit) {
		hit.lastSeen = [NSDate date];
		if (ip.length && ![hit.ip isEqualToString:ip]) hit.ip = ip;
		_dirty = YES;
		[self scheduleSeenSaveLocked];
		result = [hit snapshot];
	}
	[_cond unlock];
	return result;
}

- (NSArray *)trustedComputers {
	NSMutableArray *list = [NSMutableArray array];
	[_cond lock];
	[self reloadIfChangedLocked:NO];
	for (PBComputer *c in _computers.allValues) [list addObject:[c snapshot]];
	[_cond unlock];
	[list sortUsingComparator:^NSComparisonResult(PBComputer *a, PBComputer *b) {
		return [b.lastSeen compare:a.lastSeen];
	}];
	return list;
}

- (void)forgetComputer:(NSString *)token {
	if (!PBIsHex(token, 64)) return;
	NSString *t = [token lowercaseString];
	BOOL removed = NO;
	[_cond lock];
	[self reloadIfChangedLocked:YES];
	if (_computers[t]) {
		[_computers removeObjectForKey:t];
		[self saveLocked];
		removed = YES;
	}
	[_cond unlock];
	if (removed) {
		PBLog(@"trust: forgot a computer");
		PBPostOnMain(PBTrustChangedNotification, nil);
	}
}

- (void)forgetAll {
	[_cond lock];
	[self reloadIfChangedLocked:YES];
	NSUInteger n = _computers.count;
	[_computers removeAllObjects];
	[self saveLocked];
	[_cond unlock];
	PBLog(@"trust: forgot all %lu computer(s)", (unsigned long)n);
	PBPostOnMain(PBTrustChangedNotification, nil);
}

#pragma mark pairing

- (PBPairRequest *)requestApprovalWithName:(NSString *)name ip:(NSString *)ip {
	NSString *clean = PBCleanName(name);
	NSString *from = ip ?: @"";
	PBPairRequest *req = nil, *denied = nil;
	BOOL isNew = NO, held = NO;
	[_cond lock];
	[self purgeLocked];
	double now = PBTrustNow();
	NSUInteger pending = 0;
	for (PBPairRequest *r in _requests.allValues) {
		BOOL same = [r.ip isEqualToString:from];
		if (r->_state == PBReqPending) {
			pending++;
			// One request per address, so one computer can't fill every slot or queue up alerts: the same browser
			// asking again (a page reload), or another browser on that computer, gets the request already waiting.
			if (same) req = r;
		} else if (r->_state == PBReqDenied && same && now - r->_answeredMono < kPBDenyHold) {
			if (!denied || r->_answeredMono > denied->_answeredMono) denied = r;
		}
	}
	// "Don't Allow" holds for a while: asking again right away gets that answer again, not a new alert
	if (!req && denied) {
		req = denied;
		held = YES;
	}
	if (!req && pending < kPBMaxPending) {
		NSString *rid;
		do {
			rid = PBRandomHex(8);
		} while (_requests[rid]);
		req = [[PBPairRequest alloc] init];
		req.requestId = rid;
		// shown on both screens so the person can tell which computer is asking (a returned request keeps its own)
		req.code = [NSString stringWithFormat:@"%04u", (unsigned)arc4random_uniform(10000)];
		req.name = clean;
		req.ip = from;
		req.created = [NSDate date];
		req->_createdMono = PBTrustNow();
		req->_state = PBReqPending;
		_requests[rid] = req;
		isNew = YES;
	}
	[_cond unlock];
	if (isNew) {
		PBLog(@"trust: pairing request from %@ (%@)", clean, from);
		PBPostOnMain(PBTrustApprovalNeededNotification, @{ @"request": req });
	} else if (held) {
		PBLog(@"trust: %@ asked again right after Don't Allow", from);
	} else if (!req) {
		PBLog(@"trust: pairing request from %@ refused, %lu already waiting", from, (unsigned long)pending);
	}
	return req;
}

- (NSString *)waitForRequest:(NSString *)requestId timeout:(NSTimeInterval)timeout newToken:(NSString **)newToken {
	if (newToken) *newToken = nil;
	if (!PBIsHex(requestId, 16)) return @"expired";
	NSString *rid = [requestId lowercaseString];
	double deadline = PBTrustNow() + (timeout > 0 ? timeout : 0);
	NSString *result = @"expired";
	[_cond lock];
	for (;;) {
		[self purgeLocked];
		PBPairRequest *r = _requests[rid];
		if (!r || r->_state == PBReqExpired) {
			result = @"expired";
			break;
		}
		if (r->_state == PBReqDenied) {
			result = @"denied";
			break;
		}
		if (r->_state == PBReqAllowed) {
			result = @"allowed";
			// Every poll gets the cookie for a short while (the server lets only the asking address poll), so a
			// poll whose browser is already gone (a Wi-Fi blip, a reload) can't use it up. Not after a Forget.
			if (newToken && r->_token && _computers[r->_token]) *newToken = r->_token;
			break;
		}
		double now = PBTrustNow();
		if (now >= deadline) {
			result = @"pending";
			break;
		}
		double until = MIN(deadline, r->_createdMono + kPBPairLifetime);
		double wait = until - now;
		if (wait < 0.01) wait = 0.01;
		[_cond waitUntilDate:[NSDate dateWithTimeIntervalSinceNow:wait]];   // spurious wakeups: the loop re-checks
	}
	[_cond unlock];
	return result;
}

- (void)resolveRequest:(NSString *)requestId allowed:(BOOL)allowed {
	if (!PBIsHex(requestId, 16)) return;
	NSString *rid = [requestId lowercaseString];
	BOOL added = NO, answered = NO;
	NSString *name = nil;
	[_cond lock];
	[self purgeLocked];
	PBPairRequest *r = _requests[rid];
	if (r && r->_state == PBReqPending) {
		answered = YES;
		name = r.name;
		r->_answeredMono = PBTrustNow();
		if (allowed) {
			NSString *token;
			do {
				token = PBRandomHex(32);
			} while (_computers[token]);
			NSDate *now = [NSDate date];
			PBComputer *c = [[PBComputer alloc] init];
			c.token = token;
			c.name = r.name;
			c.ip = r.ip;
			c.firstSeen = now;
			c.lastSeen = now;
			_computers[token] = c;
			r->_token = token;
			r->_state = PBReqAllowed;
			[self saveLocked];
			added = YES;
		} else {
			r->_state = PBReqDenied;
		}
		[_cond broadcast];
	}
	[_cond unlock];
	if (answered) PBLog(@"trust: %@ %@", name, allowed ? @"allowed" : @"not allowed");
	else PBLog(@"trust: answer for a request that is no longer waiting");
	if (added) PBPostOnMain(PBTrustChangedNotification, nil);
}

- (NSArray *)pendingRequests {
	NSMutableArray *list = [NSMutableArray array];
	[_cond lock];
	[self purgeLocked];
	for (PBPairRequest *r in _requests.allValues)
		if (r->_state == PBReqPending) [list addObject:r];
	[_cond unlock];
	[list sortUsingComparator:^NSComparisonResult(PBPairRequest *a, PBPairRequest *b) {
		if (a->_createdMono < b->_createdMono) return NSOrderedAscending;
		if (a->_createdMono > b->_createdMono) return NSOrderedDescending;
		return NSOrderedSame;
	}];
	return list;
}

@end
