// PBLibrary.m: the photo library as the portal sees it (DESIGN.md sections 2 and 5). See PBLibrary.h.
//
// Threads:
// - Main: the one ALAssetsLibrary (made in -start, right after +disableSharedPhotoStreamsSupport), group and asset
//   enumeration (the index build, 50 assets per run-loop turn), assetForURL: lookups, Camera Roll saves, and the
//   Photos context calls that read original paths (one performBlockAndWait: per chunk, as every ALAsset getter does
//   anyway). Main never waits on assetQueue or on a caller thread.
// - assetQueue (private, serial): every ALAsset image call (aspectRatioThumbnail, thumbnail, fullScreenImage,
//   defaultRepresentation for readers), every rep.size and getBytes, and every _clearFileDescriptorQueue, so the
//   private per-process fd queue is only ever touched from this one queue. It may wait on main (a stale asset looked
//   up again by URL, 10 s at most), never the other way round.
// - Callers (connection threads): read the published snapshot, wait for readiness on _readyCond, dispatch_sync onto
//   assetQueue for images and fallback reads, and read originals with POSIX I/O on their own thread (the fast path:
//   one fd per open reader, O_CLOEXEC, closed by -close or dealloc).
// Locks: _lock guards _snap, _access and _resolved (held for microseconds, never around a call out); _readyCond is
// broadcast on every publish and access change. _jsonLock guards the cached /api/library body (held while one thread
// builds it, so it is built once per version). Item revs live in the items of a snapshot: set on main before it is
// published, never changed after, so readers take them with the index.
#import "PBLibrary.h"
#import "PBLog.h"
#import <UIKit/UIKit.h>
#import <AssetsLibrary/AssetsLibrary.h>
#import <ImageIO/ImageIO.h>
// (no MobileCoreServices: Theos vendor headers shadow the SDK ones; the JPEG UTI is spelled out below)
#import <objc/runtime.h>
#import <objc/message.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

NSString *const PBLibraryChangedNotification = @"PBLibraryChangedNotification";
NSString *const PBLibraryAccessChangedNotification = @"PBLibraryAccessChangedNotification";

static const NSInteger kPBChunk = 50;                       // assets per run-loop turn
static const NSTimeInterval kPBCoalesce = 0.5;              // change notifications within this become one rebuild
static const NSTimeInterval kPBRetryDelay = 5.0;            // a failed group listing (not a denial) is tried again
static const NSUInteger kPBMaxRetries = 3;
static const NSUInteger kPBMaxRestarts = 3;                 // restarts per publish; then the build finishes first
static const NSUInteger kPBMaxHoldBacks = 2;                // torn builds not published in a row; then published
static const NSInteger kPBMaxStreamItems = 1000;            // My Photo Stream keeps at most 1000; more = a shared stream
static const double kPBResolveWait = 10.0;                  // a stale asset looked up again on main
static const double kPBSaveWait = 180.0;                    // a Camera Roll save, plus the time below per byte
static const double kPBSaveBytesPerSecond = 10.0 * 1024 * 1024;   // assetsd copying a big video into DCIM
static const long long kPBMaxImageBytes = 64LL * 1024 * 1024;     // an image save copies the whole file into one message
static const NSTimeInterval kPBIdleEnd = 1.0;               // background: the library's task ends this long after its work
static const size_t kPBReadPiece = 256 * 1024;              // one getBytes
static const size_t kPBThumbSide = 240;
static const size_t kPBPreviewSide = 1136;
static const double kPBThumbQuality = 0.82;
static const double kPBPreviewQuality = 0.85;
static const NSUInteger kPBThumbCacheBytes = 40 * 1024 * 1024;
static const NSUInteger kPBPreviewCacheBytes = 30 * 1024 * 1024;
static const NSUInteger kPBDeleteBatch = 100;               // Camera Roll items per Photos delete transaction
static const NSTimeInterval kPBDeleteTxWait = 30.0;         // a delete transaction that never answers
static const NSTimeInterval kPBDeleteBuildWait = 20.0;      // how long a delete waits for a running index build

#pragma mark - private calls (runtime only, as MyPhotos MPUpCameraRoll.m does)

static id PBCall(id obj, NSString *name) {
	SEL s = NSSelectorFromString(name);
	if (!obj || !s || ![obj respondsToSelector:s]) return nil;
	return ((id (*)(id, SEL))objc_msgSend)(obj, s);
}

static id PBCall1(id obj, NSString *name, id arg) {
	SEL s = NSSelectorFromString(name);
	if (!obj || !s || ![obj respondsToSelector:s]) return nil;
	return ((id (*)(id, SEL, id))objc_msgSend)(obj, s, arg);
}

static NSString *PBCallStr(id obj, NSString *name) {
	id v = PBCall(obj, name);
	return [v isKindOfClass:[NSString class]] ? [(NSString *)v copy] : nil;
}

// An integer-like answer whatever the method returns (BOOL, int, long, long long or an NSNumber); NO when unknown.
static BOOL PBCallInt(id obj, NSString *name, long long *out) {
	SEL s = NSSelectorFromString(name);
	if (!obj || !s || !out || ![obj respondsToSelector:s]) return NO;
	NSMethodSignature *ms = [obj methodSignatureForSelector:s];
	const char *t = ms ? [ms methodReturnType] : NULL;
	while (t && *t && strchr("rnNoORV", *t)) t++;
	if (!t || !*t) return NO;
	switch (*t) {
	case 'c': *out = ((char (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'C': *out = ((unsigned char (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'B': *out = ((bool (*)(id, SEL))objc_msgSend)(obj, s) ? 1 : 0; return YES;
	case 's': *out = ((short (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'S': *out = ((unsigned short (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'i': *out = ((int (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'I': *out = ((unsigned int (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'l': *out = ((long (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'L': *out = (long long)((unsigned long (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'q': *out = ((long long (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case 'Q': *out = (long long)((unsigned long long (*)(id, SEL))objc_msgSend)(obj, s); return YES;
	case '@': {
		id v = ((id (*)(id, SEL))objc_msgSend)(obj, s);
		if (![v isKindOfClass:[NSNumber class]]) return NO;
		*out = [(NSNumber *)v longLongValue];
		return YES;
	}
	default:
		return NO;
	}
}

// Closes the fds ALAssetRepresentation keeps per process (up to 10). assetQueue only (see the top of the file).
static void PBClearFDQueue(void) {
	Class c = NSClassFromString(@"ALAssetRepresentationPrivate");
	SEL s = NSSelectorFromString(@"_clearFileDescriptorQueue");
	@try {
		if (c && [c respondsToSelector:s]) ((void (*)(id, SEL))objc_msgSend)((id)c, s);
	} @catch (NSException *x) {
		(void)x;
	}
}

#pragma mark - small helpers

// /var/mobile/Media resolved once (/private/var/mobile/Media on the phone); NULL when it does not exist.
static const char *PBMediaRootReal(void) {
	static char root[PATH_MAX];
	static BOOL ok;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		ok = realpath("/var/mobile/Media", root) != NULL;
	});
	return ok ? root : NULL;
}

// YES when path resolves (no symlinks left) to something under /var/mobile/Media/; real gets the resolved path.
static BOOL PBResolveMediaPath(const char *path, char real[PATH_MAX]) {
	const char *root = PBMediaRootReal();
	if (!root || !path || !*path) return NO;
	if (!realpath(path, real)) return NO;
	size_t rl = strlen(root);
	return strncmp(real, root, rl) == 0 && real[rl] == '/';
}

static double PBNowMS(void) {
	return CFAbsoluteTimeGetCurrent() * 1000.0;
}

static int PBAtomicRead(volatile int *v) {
	return __sync_fetch_and_add(v, 0);
}

static NSString *PBQueryValue(NSURL *url, NSString *key) {
	NSString *q = [url query];
	if (!q.length) return nil;
	NSString *prefix = [key stringByAppendingString:@"="];
	for (NSString *part in [q componentsSeparatedByString:@"&"]) {
		if ([part hasPrefix:prefix]) return [part substringFromIndex:prefix.length];
	}
	return nil;
}

// The asset URL's id= UUID, uppercase, exactly [A-F0-9-]{36}; nil otherwise.
static NSString *PBItemIdFromURL(NSURL *url) {
	NSString *v = [PBQueryValue(url, @"id") uppercaseString];
	if (v.length != 36) return nil;
	for (NSUInteger i = 0; i < 36; i++) {
		unichar c = [v characterAtIndex:i];
		if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || c == '-')) return nil;
	}
	return v;
}

// Letters, digits and '-' only, at most 64 of them.
static NSString *PBSafeId(NSString *s) {
	NSMutableString *o = [NSMutableString string];
	for (NSUInteger i = 0; i < s.length && o.length < 64; i++) {
		unichar c = [s characterAtIndex:i];
		if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-')
			[o appendFormat:@"%C", c];
	}
	return o;
}

// rep.filename made safe for a file name (no slashes or control characters); never empty.
static NSString *PBCleanFilename(NSString *name, NSString *itemId, NSURL *url, BOOL video) {
	static NSCharacterSet *bad;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		NSMutableCharacterSet *b = [[NSCharacterSet controlCharacterSet] mutableCopy];
		[b addCharactersInString:@"/\\"];
		bad = [b copy];
	});
	NSString *n = [name isKindOfClass:[NSString class]] ? name : nil;
	if (n.length && [n rangeOfCharacterFromSet:bad].location != NSNotFound) {
		NSMutableString *m = [NSMutableString stringWithCapacity:n.length];
		for (NSUInteger i = 0; i < n.length; i++) {
			unichar c = [n characterAtIndex:i];
			[m appendFormat:@"%C", (unichar)([bad characterIsMember:c] ? '_' : c)];
		}
		n = m;
	}
	n = [n stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
	if (n.length && ![n isEqualToString:@"."] && ![n isEqualToString:@".."]) return n;
	NSString *ext = [PBSafeId(PBQueryValue(url, @"ext") ?: @"") uppercaseString];
	if (!ext.length || ext.length > 5) ext = video ? @"MOV" : @"JPG";
	return [NSString stringWithFormat:@"%@_%@.%@", video ? @"VID" : @"IMG", [itemId substringToIndex:8], ext];
}

static BOOL PBOrientationSwaps(NSInteger o) {
	return o == ALAssetOrientationLeft || o == ALAssetOrientationRight || o == ALAssetOrientationLeftMirrored ||
	       o == ALAssetOrientationRightMirrored;
}

// An opaque copy at w x h, white under any transparency; NULL on failure. The caller releases it.
static CGImageRef PBRedraw(CGImageRef src, size_t w, size_t h) {
	if (!src || !w || !h) return NULL;
	CGColorSpaceRef rgb = CGColorSpaceCreateDeviceRGB();
	CGContextRef c = CGBitmapContextCreate(NULL, w, h, 8, 0, rgb,
	                                       (CGBitmapInfo)kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little);
	CGColorSpaceRelease(rgb);
	if (!c) return NULL;
	CGRect r = CGRectMake(0, 0, (CGFloat)w, (CGFloat)h);
	CGContextSetRGBFillColor(c, 1, 1, 1, 1);
	CGContextFillRect(c, r);
	CGContextSetInterpolationQuality(c, kCGInterpolationHigh);
	CGContextDrawImage(c, r, src);
	CGImageRef out = CGBitmapContextCreateImage(c);
	CGContextRelease(c);
	return out;
}

// JPEG through ImageIO. Scaled down to maxSide on the long side when it is more than a quarter bigger than that.
static NSData *PBEncodeJPEG(CGImageRef img, double quality, size_t maxSide) {
	if (!img) return nil;
	size_t w = CGImageGetWidth(img), h = CGImageGetHeight(img);
	if (!w || !h) return nil;
	CGImageAlphaInfo ai = CGImageGetAlphaInfo(img);
	BOOL alpha = !(ai == kCGImageAlphaNone || ai == kCGImageAlphaNoneSkipFirst || ai == kCGImageAlphaNoneSkipLast);
	size_t nw = w, nh = h, longest = w > h ? w : h;
	if (maxSide && longest > maxSide + maxSide / 4) {
		double k = (double)maxSide / (double)longest;
		nw = (size_t)llround((double)w * k);
		nh = (size_t)llround((double)h * k);
		if (nw < 1) nw = 1;
		if (nh < 1) nh = 1;
	}
	CGImageRef drawn = (alpha || nw != w || nh != h) ? PBRedraw(img, nw, nh) : NULL;
	NSDictionary *props = @{ (__bridge NSString *)kCGImageDestinationLossyCompressionQuality: @(quality) };
	NSData *out = nil;
	for (int pass = 0; pass < 2 && !out; pass++) {
		if (pass) {
			if (drawn) break;                   // already a plain 32-bit image: nothing else to try
			drawn = PBRedraw(img, nw, nh);      // an odd pixel format (16-bit thumbnail tables): plain 32-bit, again
			if (!drawn) break;
		}
		NSMutableData *data = [NSMutableData data];
		CGImageDestinationRef d = CGImageDestinationCreateWithData((__bridge CFMutableDataRef)data, CFSTR("public.jpeg"), 1, NULL);
		if (!d) continue;
		CGImageDestinationAddImage(d, drawn ? drawn : img, (__bridge CFDictionaryRef)props);
		if (CGImageDestinationFinalize(d) && data.length) out = [data copy];
		CFRelease(d);
	}
	if (drawn) CGImageRelease(drawn);
	return out;
}

// The ImageIO type of an image file's bytes (public.jpeg, public.png, com.compuserve.gif, ...), or nil.
static NSString *PBImageType(NSData *data) {
	CGImageSourceRef src = data.length ? CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL) : NULL;
	if (!src) return nil;
	NSString *type = nil;
	if (CGImageSourceGetCount(src) > 0) {
		CFStringRef t = CGImageSourceGetType(src);
		if (t) type = [(__bridge NSString *)t copy];
	}
	CFRelease(src);
	return type;
}

static NSString *PBSaveErrorText(NSError *e, BOOL video) {
	if ([e.domain isEqualToString:ALAssetsLibraryErrorDomain]) {
		switch (e.code) {
		case ALAssetsLibraryWriteBusyError:
			return @"Your iPhone is busy saving. Try again in a moment.";
		case ALAssetsLibraryWriteDiskSpaceError:
			return @"Your iPhone is out of space.";
		case ALAssetsLibraryWriteInvalidDataError:
		case ALAssetsLibraryWriteDataEncodingError:
			return video ? @"This video couldn't be read." : @"This photo couldn't be read.";
		case ALAssetsLibraryWriteIncompatibleDataError:
			return video ? @"This video can't be played on iOS 6." : @"This photo can't be opened on iOS 6.";
		case ALAssetsLibraryAccessUserDeniedError:
		case ALAssetsLibraryAccessGloballyDeniedError:
			return @"PhotoBeam isn't allowed to add photos.";
		case ALAssetsLibraryDataUnavailableError:
			return @"Your iPhone couldn't save this right now. Try again.";
		default:
			break;
		}
	}
	return video ? @"Your iPhone couldn't save this video." : @"Your iPhone couldn't save this photo.";
}

#pragma mark - PBItem

@interface PBItem ()
@property (nonatomic, readonly, copy) NSString *originalPath;   // realpath under /var/mobile/Media/, or nil
// The library version at which this item's content last changed (>= 1 once published; 0 before). Set once, on main,
// in the publish step, before the snapshot holding the item is published (every build makes fresh items, so no other
// thread can see one yet); read-only after that.
@property (nonatomic, readonly) NSUInteger rev;
- (instancetype)initWithItemId:(NSString *)itemId filename:(NSString *)filename video:(BOOL)video date:(NSDate *)date
                    pixelSize:(CGSize)pixelSize byteSize:(long long)byteSize duration:(double)duration
                     assetURL:(NSURL *)assetURL path:(NSString *)path;
- (BOOL)pb_sameContentAs:(PBItem *)other;
- (void)pb_publishWithRev:(NSUInteger)rev;
@end

@implementation PBItem {
	NSDictionary *_json;    // made in -pb_publishWithRev: (with "rev"), before the item is shared
}

- (instancetype)initWithItemId:(NSString *)itemId filename:(NSString *)filename video:(BOOL)video date:(NSDate *)date
                    pixelSize:(CGSize)pixelSize byteSize:(long long)byteSize duration:(double)duration
                     assetURL:(NSURL *)assetURL path:(NSString *)path {
	if ((self = [super init])) {
		if (!isfinite(pixelSize.width) || pixelSize.width < 0) pixelSize.width = 0;
		if (!isfinite(pixelSize.height) || pixelSize.height < 0) pixelSize.height = 0;
		_itemId = [itemId copy];
		_filename = [filename copy];
		_isVideo = video;
		_date = date ?: [NSDate date];
		_pixelSize = pixelSize;
		_byteSize = byteSize > 0 ? byteSize : 0;
		_duration = (video && isfinite(duration) && duration > 0) ? duration : 0;
		_assetURL = assetURL;
		_originalPath = [path copy];
	}
	return self;
}

// {"name","type","date"(ms),"w","h","size","dur"?,"rev"} ("rev" only once the item has one)
- (NSDictionary *)pb_makeJSON {
	NSMutableDictionary *j = [NSMutableDictionary dictionaryWithCapacity:8];
	j[@"name"] = _filename ?: @"";
	j[@"type"] = _isVideo ? @"video" : @"photo";
	double ms = [_date timeIntervalSince1970] * 1000.0;
	j[@"date"] = @((long long)llround(isfinite(ms) ? ms : 0));
	j[@"w"] = @((long)lround(_pixelSize.width));
	j[@"h"] = @((long)lround(_pixelSize.height));
	j[@"size"] = @(_byteSize);
	if (_isVideo) j[@"dur"] = @(round(_duration * 1000.0) / 1000.0);
	if (_rev) j[@"rev"] = @((unsigned long long)_rev);
	return [j copy];
}

- (void)pb_publishWithRev:(NSUInteger)rev {
	_rev = rev;
	_json = [self pb_makeJSON];
}

- (NSDictionary *)jsonObject {
	return _json ?: [self pb_makeJSON];     // every published item has _json; an unpublished one is made each time
}

// Same file as far as the index can tell (thumbnail and preview caches keep their entries).
- (BOOL)pb_sameContentAs:(PBItem *)o {
	return o && o.isVideo == _isVideo && o.byteSize == _byteSize && CGSizeEqualToSize(o.pixelSize, _pixelSize) &&
	       [o.filename isEqualToString:_filename] && [o.date isEqualToDate:_date];
}

@end

#pragma mark - PBAlbum

@interface PBAlbum ()
- (instancetype)initWithAlbumId:(NSString *)albumId name:(NSString *)name kind:(NSString *)kind itemIds:(NSArray *)ids;
@end

@implementation PBAlbum {
	NSDictionary *_json;
}

- (instancetype)initWithAlbumId:(NSString *)albumId name:(NSString *)name kind:(NSString *)kind itemIds:(NSArray *)ids {
	if ((self = [super init])) {
		_albumId = [albumId copy];
		_name = [name copy];
		_kind = [kind copy];
		_itemIds = [ids copy] ?: @[];
		// the cover is the newest item, as the Photos app shows it; an empty album has none (JSON null)
		_json = @{ @"id": _albumId ?: @"", @"name": _name ?: @"", @"kind": _kind ?: @"album",
		           @"count": @(_itemIds.count), @"cover": [_itemIds lastObject] ?: [NSNull null], @"items": _itemIds };
	}
	return self;
}

- (NSDictionary *)jsonObject {
	return _json;
}

@end

#pragma mark - build state (main only, except where noted)

// One published index. Immutable once published; read from any thread.
@interface PBSnapshot : NSObject {
@public
	NSUInteger version;
	NSDictionary *items;    // item id -> PBItem
	NSArray *albums;        // PBAlbum, DESIGN.md order
	NSDictionary *assets;   // item id -> ALAsset from the build that made this snapshot
}
@end

@implementation PBSnapshot
@end

@interface PBGroupInfo : NSObject {
@public
	ALAssetsGroup *group;
	NSString *kind;         // camera-roll | library | album | photo-stream
	NSString *name;
	NSString *albumId;
	NSInteger count;        // numberOfAssets (the build ends the album early when it shrinks)
	NSMutableArray *ids;    // Photos order
	NSMutableSet *idSet;
}
@end

@implementation PBGroupInfo
@end

// One asset seen for the first time in this build, until its original path or size is known.
@interface PBPending : NSObject {
@public
	ALAsset *asset;
	NSString *itemId;
	NSURL *url;
	BOOL video;
	NSDate *date;
	double duration;
	NSString *filename;
	CGSize pixelSize;
	NSString *path;         // resolved original path, or nil
	long long size;         // stat size, rep.size, the last index's size, or 0
	NSDate *fileDate;       // the original file's mtime when the path is known (a stable date when the asset has none)
}
@end

@implementation PBPending
@end

@interface PBBuild : NSObject {
@public
	NSUInteger gen;
	NSUInteger changeSerial;        // _changeSerial when the build started
	NSString *why;
	double startedMS;
	BOOL listed;
	NSMutableArray *groups;         // PBGroupInfo, in processing order once listed
	NSUInteger groupIndex;
	NSInteger assetIndex;
	NSMutableDictionary *items;     // id -> PBItem
	NSMutableDictionary *assets;    // id -> ALAsset
	NSMutableSet *seen;             // ids taken (items or pending)
	NSMutableSet *albumIds;
	BOOL haveRoll, haveLibrary, haveStream, anomaly;
	NSUInteger photos, videos, pathHits, pathMisses, sized, reused, skipped, threw, missing, chunks;
}
@end

@implementation PBBuild
@end

#pragma mark - readers

@class PBAssetReader;

@interface PBLibrary ()
- (long)pb_q_reader:(PBAssetReader *)r read:(void *)buf at:(long long)off length:(size_t)len;
- (void)pb_q_readerClosed;
- (BOOL)pb_busyBegin;
- (void)pb_busyEnd;
@end

// Fast path: the verified original file, read with pread on the caller's thread.
@interface PBFileReader : NSObject <PBOriginalReader>
- (instancetype)initWithFD:(int)fd size:(long long)size;
@end

@implementation PBFileReader {
	int _fd;
	long long _size;
}

- (instancetype)initWithFD:(int)fd size:(long long)size {
	if ((self = [super init])) {
		_fd = fd;
		_size = size > 0 ? size : 0;
	}
	return self;
}

- (long long)size {
	return _size;
}

- (long)readAtOffset:(long long)offset into:(void *)buffer length:(size_t)len {
	int fd = __sync_fetch_and_add(&_fd, 0);
	if (fd < 0 || !buffer || offset < 0) return -1;
	if (offset >= _size || !len) return 0;
	if ((long long)len > _size - offset) len = (size_t)(_size - offset);
	if (len > (size_t)(1 << 30)) len = (size_t)(1 << 30);
	ssize_t r;
	do {
		r = pread(fd, buffer, len, (off_t)offset);
	} while (r < 0 && errno == EINTR);
	return r < 0 ? -1 : (long)r;
}

- (void)close {
	int fd = __sync_lock_test_and_set(&_fd, -1);
	if (fd >= 0) close(fd);
}

- (void)dealloc {
	[self close];
}

@end

// Opens a path the index verified, resolving it again first (it must still be a regular file under
// /var/mobile/Media/). nil on any failure; the caller then uses the getBytes reader.
static PBFileReader *PBOpenFast(NSString *path) {
	char want[PATH_MAX], real[PATH_MAX];
	if (!path.length || ![path getFileSystemRepresentation:want maxLength:sizeof want]) return nil;
	if (!PBResolveMediaPath(want, real)) {
		PBLogE(@"library: an original's path no longer resolves (errno %d)", errno);
		return nil;
	}
	int fd = open(real, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		PBLogE(@"library: opening an original failed (errno %d)", errno);
		return nil;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return nil;
	}
	return [[PBFileReader alloc] initWithFD:fd size:(long long)st.st_size];
}

// Fallback: getBytes on assetQueue, 256 KB at a time. The rep and asset are only touched on assetQueue (and by -close
// once reads are over: one reader belongs to one transfer).
@interface PBAssetReader : NSObject <PBOriginalReader> {
@public
	PBLibrary *_lib;
	dispatch_queue_t _queue;
	PBItem *_item;
	ALAsset *_asset;
	ALAssetRepresentation *_rep;
	long long _size;
	BOOL _reresolved;
	int _closed;
}
@end

@implementation PBAssetReader

- (long long)size {
	return _size;
}

- (long)readAtOffset:(long long)offset into:(void *)buffer length:(size_t)len {
	if (__sync_fetch_and_add(&_closed, 0) || !buffer || offset < 0) return -1;
	if (offset >= _size || !len) return 0;
	if (len > kPBReadPiece) len = kPBReadPiece;
	if ((long long)len > _size - offset) len = (size_t)(_size - offset);
	if ([NSThread isMainThread] || !_queue || !_lib) return -1;
	__block long got = -1;
	PBLibrary *lib = _lib;
	if (![lib pb_busyBegin]) return -1;     // background time is over
	dispatch_sync(_queue, ^{
		@autoreleasepool {
			got = [lib pb_q_reader:self read:buffer at:offset length:len];
		}
	});
	[lib pb_busyEnd];
	return got;
}

// Idempotent. The rep is released and the fd queue cleared on assetQueue; the block never captures self (this also
// runs from dealloc).
- (void)close {
	if (!__sync_bool_compare_and_swap(&_closed, 0, 1)) return;
	ALAssetRepresentation *rep = _rep;
	ALAsset *asset = _asset;
	PBLibrary *lib = _lib;
	dispatch_queue_t q = _queue;
	_rep = nil;
	_asset = nil;
	if (!q || !lib) return;
	dispatch_async(q, ^{
		@autoreleasepool {
			(void)rep;
			(void)asset;
			[lib pb_q_readerClosed];
		}
	});
}

- (void)dealloc {
	[self close];
}

@end

// What openOriginalForItem: hands out: the real reader, plus a note in the library while it is open, so a delete
// never removes a file that is being sent.
@interface PBTrackedReader : NSObject <PBOriginalReader> {
@public
	id<PBOriginalReader> _inner;
	PBLibrary *_lib;
	NSString *_itemId;
	int _closed;
}
@end

@interface PBLibrary ()
- (void)pb_readerDone:(NSString *)itemId;
@end

@implementation PBTrackedReader

- (long long)size {
	return _inner.size;
}

- (long)readAtOffset:(long long)offset into:(void *)buffer length:(size_t)len {
	if (__sync_fetch_and_add(&_closed, 0)) return -1;
	return [_inner readAtOffset:offset into:buffer length:len];
}

- (void)close {
	if (!__sync_bool_compare_and_swap(&_closed, 0, 1)) return;
	[_inner close];
	[_lib pb_readerDone:_itemId];
}

- (void)dealloc {
	[self close];
}

@end

#pragma mark - PBLibrary

@implementation PBLibrary {
	// fixed after init
	dispatch_queue_t _assetQueue;
	NSCache *_thumbs;
	NSCache *_previews;
	// _lock
	pthread_mutex_t _lock;
	pthread_cond_t _readyCond;
	PBSnapshot *_snap;
	PBAccess _access;
	NSMutableDictionary *_resolved;     // id -> ALAsset looked up again since the last publish
	// _jsonLock
	pthread_mutex_t _jsonLock;
	NSData *_json;
	NSUInteger _jsonVersion;
	// main only
	ALAssetsLibrary *_library;
	BOOL _started;
	PBBuild *_build;
	NSUInteger _buildGen;
	NSUInteger _versionCounter;
	NSUInteger _scheduleToken;
	NSUInteger _restarts;               // builds restarted since the last publish
	NSUInteger _failures;               // group listings that failed in a row (not a denial)
	BOOL _rebuildAfter;                 // a change came in while the running build was let finish
	NSUInteger _changeSerial;           // change notifications that may have invalidated groups or assets
	NSUInteger _holdBacks;              // torn builds not published since the last publish
	NSMutableSet *_touched;             // item ids named as updated by change notifications since the last publish
	BOOL _touchedAll;                   // a change notification without details came since the last publish
	BOOL _privateChecked, _privateOK, _canPhotoFromURL;
	id _pl, _ctx;                       // PLPhotoLibrary and its managed object context (private, runtime only)
	// background (main only): Photos.sqlite is read in this process, and a read lock held when iOS suspends the app
	// gets it killed (0xdead10cc). So outside the foreground the library holds its own background task while a build
	// runs or a Photos call is in flight, and once that time is over it starts no new Photos work until the foreground.
	UIBackgroundTaskIdentifier _bgTask;
	NSUInteger _idleToken;
	BOOL _owedBuild;                    // a build was dropped or put off in the background: run one on return
	// any thread (__sync)
	volatile int _inBackground;         // between DidEnterBackground and WillEnterForeground
	volatile int _paused;               // background time is over: no new Photos calls
	volatile int _busy;                 // Photos calls off main in flight (images, fallback reads, sizing, saves)
	NSCountedSet *_inUse;               // _lock: item ids with an original open for reading or held by a ZIP
	NSMutableSet *_beingDeleted;        // _lock: ids in the delete transaction now (never opened then)
	volatile int _deletingFlag;         // __sync mirror of _deleting for other threads
	volatile int _deleteSupported;      // __sync: the private delete calls exist (set in pb_preparePrivate)
	// main only: deleting (DESIGN 5.1). While a delete transaction holds the Photos context, no index build starts.
	BOOL _deleting;
	BOOL _buildAfterDelete;
	// assetQueue only
	NSUInteger _openFallbacks;          // getBytes readers not closed yet: the fd queue is cleared only without them
	BOOL _loggedThumb;
}

+ (instancetype)shared {
	static PBLibrary *s;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		s = [[PBLibrary alloc] init];
	});
	return s;
}

- (instancetype)init {
	if ((self = [super init])) {
		pthread_mutex_init(&_lock, NULL);
		pthread_cond_init(&_readyCond, NULL);
		pthread_mutex_init(&_jsonLock, NULL);
		_access = PBAccessUnknown;
		_resolved = [NSMutableDictionary dictionary];
		_touched = [NSMutableSet set];
		_inUse = [NSCountedSet set];
		_beingDeleted = [NSMutableSet set];
		_assetQueue = dispatch_queue_create("com.mbucc9000.photobeam.assets", DISPATCH_QUEUE_SERIAL);
		_thumbs = [[NSCache alloc] init];
		_thumbs.name = @"PhotoBeam thumbnails";
		_thumbs.totalCostLimit = kPBThumbCacheBytes;
		_previews = [[NSCache alloc] init];
		_previews.name = @"PhotoBeam previews";
		_previews.totalCostLimit = kPBPreviewCacheBytes;
		_bgTask = UIBackgroundTaskInvalid;
		// versions differ from the last launch's (the page refetches only when the number moves): seconds since
		// 1970 to start, never 0 (0 means not ready); fits 32 bits until 2106
		time_t now = time(NULL);
		_versionCounter = now > 0 ? (NSUInteger)now : 1;
	}
	return self;
}

#pragma mark state (any thread)

- (PBSnapshot *)pb_snapshot {
	pthread_mutex_lock(&_lock);
	PBSnapshot *s = _snap;
	pthread_mutex_unlock(&_lock);
	return s;
}

- (PBAccess)access {
	pthread_mutex_lock(&_lock);
	PBAccess a = _access;
	pthread_mutex_unlock(&_lock);
	return a;
}

- (NSUInteger)version {
	PBSnapshot *s = [self pb_snapshot];
	return s ? s->version : 0;
}

- (BOOL)waitUntilReady:(NSTimeInterval)timeout {
	BOOL onMain = [NSThread isMainThread];
	pthread_mutex_lock(&_lock);
	if (!onMain && timeout > 0) {
		struct timeval now;
		gettimeofday(&now, NULL);
		double end = (double)now.tv_sec + (double)now.tv_usec / 1e6 + timeout;
		struct timespec ts;
		ts.tv_sec = (time_t)floor(end);
		ts.tv_nsec = (long)((end - floor(end)) * 1e9);
		if (ts.tv_nsec >= 1000000000L) ts.tv_nsec = 999999999L;
		if (ts.tv_nsec < 0) ts.tv_nsec = 0;
		while (!(_snap && _access == PBAccessAllowed) && _access != PBAccessDenied) {
			if (pthread_cond_timedwait(&_readyCond, &_lock, &ts) == ETIMEDOUT) break;
		}
	}
	BOOL ready = _snap != nil && _access == PBAccessAllowed;
	pthread_mutex_unlock(&_lock);
	return ready;
}

- (NSArray *)albums {
	PBSnapshot *s = [self pb_snapshot];
	return s ? s->albums : @[];
}

- (PBItem *)itemWithId:(NSString *)itemId {
	if (![itemId isKindOfClass:[NSString class]] || !itemId.length) return nil;
	PBSnapshot *s = [self pb_snapshot];
	if (!s) return nil;
	PBItem *it = s->items[itemId];
	if (!it) {
		NSString *up = [itemId uppercaseString];
		if (![up isEqualToString:itemId]) it = s->items[up];
	}
	return it;
}

- (NSData *)libraryJSON {
	NSData *out = nil;
	pthread_mutex_lock(&_jsonLock);
	PBSnapshot *s = [self pb_snapshot];
	NSUInteger v = s ? s->version : 0;
	if (_json && _jsonVersion == v) {
		out = _json;
	} else {
		@autoreleasepool {
			double t0 = PBNowMS();
			NSMutableArray *albums = [NSMutableArray arrayWithCapacity:s ? s->albums.count : 0];
			NSMutableDictionary *items = [NSMutableDictionary dictionaryWithCapacity:s ? s->items.count : 0];
			if (s) {
				for (PBAlbum *a in s->albums) [albums addObject:[a jsonObject]];
				[s->items enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
					NSDictionary *j = [(PBItem *)obj jsonObject];
					if (j) items[key] = j;
				}];
			}
			NSDictionary *root = @{ @"version": @(v), @"albums": albums, @"items": items };
			@try {
				if ([NSJSONSerialization isValidJSONObject:root])
					out = [NSJSONSerialization dataWithJSONObject:root options:0 error:NULL];
			} @catch (NSException *x) {
				out = nil;
				PBLogE(@"library: making the library JSON threw (%@)", x.name);
			}
			if (out) {
				_json = out;
				_jsonVersion = v;
				PBLog(@"library: JSON for version %lu is %lu bytes (%.0f ms)", (unsigned long)v,
				      (unsigned long)out.length, PBNowMS() - t0);
			} else {
				PBLogE(@"library: the library JSON could not be made for version %lu", (unsigned long)v);
			}
		}
	}
	pthread_mutex_unlock(&_jsonLock);
	if (!out) out = [[NSString stringWithFormat:@"{\"version\":%lu,\"albums\":[],\"items\":{}}", (unsigned long)v]
	                  dataUsingEncoding:NSUTF8StringEncoding];
	return out;
}

#pragma mark start, access, changes (main)

- (void)start {
	if (![NSThread isMainThread]) {
		dispatch_async(dispatch_get_main_queue(), ^{
			[self start];
		});
		return;
	}
	if (_started) return;
	_started = YES;
	// shared photo streams stay off: the phone has 20,000+ shared stream items that must never be loaded
	[ALAssetsLibrary disableSharedPhotoStreamsSupport];
	_library = [[ALAssetsLibrary alloc] init];
	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	[nc addObserver:self selector:@selector(pb_libraryChanged:) name:ALAssetsLibraryChangedNotification object:nil];
	[nc addObserver:self selector:@selector(pb_becameActive:) name:UIApplicationDidBecomeActiveNotification object:nil];
	[nc addObserver:self selector:@selector(pb_memoryWarning:)
	           name:UIApplicationDidReceiveMemoryWarningNotification object:nil];
	[nc addObserver:self selector:@selector(pb_enteredBackground:)
	           name:UIApplicationDidEnterBackgroundNotification object:nil];
	[nc addObserver:self selector:@selector(pb_willEnterForeground:)
	           name:UIApplicationWillEnterForegroundNotification object:nil];
	ALAuthorizationStatus st = [ALAssetsLibrary authorizationStatus];
	PBLog(@"library: start, photo access status %d", (int)st);
	if (st == ALAuthorizationStatusDenied || st == ALAuthorizationStatusRestricted) {
		[self pb_setAccess:PBAccessDenied];
		return;
	}
	if (st == ALAuthorizationStatusAuthorized) [self pb_setAccess:PBAccessAllowed];
	[self pb_startBuild:@"launch"];     // not determined yet: the first listing asks
}

- (void)pb_setAccess:(PBAccess)a {
	pthread_mutex_lock(&_lock);
	BOOL changed = _access != a;
	_access = a;
	pthread_cond_broadcast(&_readyCond);
	pthread_mutex_unlock(&_lock);
	if (!changed) return;
	PBLog(@"library: photo access %@", a == PBAccessAllowed ? @"allowed" : a == PBAccessDenied ? @"denied" : @"unknown");
	[[NSNotificationCenter defaultCenter] postNotificationName:PBLibraryAccessChangedNotification object:self];
}

// The Privacy switch may have moved while PhotoBeam was away.
- (void)pb_recheckAccess {
	if (!_started) return;
	ALAuthorizationStatus st = [ALAssetsLibrary authorizationStatus];
	PBAccess cur = self.access;
	if ((st == ALAuthorizationStatusDenied || st == ALAuthorizationStatusRestricted) && cur != PBAccessDenied) {
		_buildGen++;                    // a running build stops at its next step
		_build = nil;
		[self pb_setAccess:PBAccessDenied];
	} else if (st == ALAuthorizationStatusAuthorized && cur == PBAccessDenied) {
		[self pb_setAccess:PBAccessAllowed];
		_failures = 0;
		[self pb_startBuild:@"photo access turned on"];
	} else if (st == ALAuthorizationStatusAuthorized && !_build && ![self pb_snapshot]) {
		_failures = 0;                  // the listing gave up earlier (assetsd trouble): try again now
		[self pb_startBuild:@"foreground retry"];
	}
}

- (void)pb_becameActive:(NSNotification *)n {
	if (![NSThread isMainThread]) {
		dispatch_async(dispatch_get_main_queue(), ^{
			[self pb_becameActive:n];
		});
		return;
	}
	[self pb_recheckAccess];
}

- (void)pb_memoryWarning:(NSNotification *)n {
	[_thumbs removeAllObjects];
	[_previews removeAllObjects];
	PBLog(@"library: memory warning, image caches emptied");
}

#pragma mark background (main, except busy counting)

- (void)pb_enteredBackground:(NSNotification *)n {
	__sync_lock_test_and_set(&_inBackground, 1);
	[self pb_updateBackgroundTask];
}

- (void)pb_willEnterForeground:(NSNotification *)n {
	__sync_lock_release(&_inBackground);
	__sync_lock_release(&_paused);
	[self pb_endBackgroundTask];
	if (_owedBuild) {
		_owedBuild = NO;
		[self pb_scheduleBuildAfter:kPBCoalesce];
	}
}

// Holds the library's background task; YES when one is held.
- (BOOL)pb_holdBackgroundTask {
	_idleToken++;                       // a pending end is called off
	if (_bgTask != UIBackgroundTaskInvalid) return YES;
	__weak PBLibrary *ws = self;
	_bgTask = [[UIApplication sharedApplication] beginBackgroundTaskWithExpirationHandler:^{
		[ws pb_backgroundExpired];
	}];
	PBLog(@"library: background task %@", _bgTask != UIBackgroundTaskInvalid ? @"begun for Photos work" : @"refused");
	return _bgTask != UIBackgroundTaskInvalid;
}

- (void)pb_endBackgroundTask {
	_idleToken++;
	if (_bgTask == UIBackgroundTaskInvalid) return;
	UIBackgroundTaskIdentifier t = _bgTask;
	_bgTask = UIBackgroundTaskInvalid;
	PBLog(@"library: background task ended");
	[[UIApplication sharedApplication] endBackgroundTask:t];
}

// In the background the task is held while a build runs or a Photos call is in flight, and ended a second after the
// last one (a transfer's reads come and go). In the foreground there is none.
- (void)pb_updateBackgroundTask {
	if (!PBAtomicRead(&_inBackground) || PBAtomicRead(&_paused)) {
		[self pb_endBackgroundTask];
		return;
	}
	if (_build || _deleting || PBAtomicRead(&_busy) > 0) {
		[self pb_holdBackgroundTask];
		return;
	}
	if (_bgTask == UIBackgroundTaskInvalid) return;
	NSUInteger token = ++_idleToken;
	__weak PBLibrary *ws = self;
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kPBIdleEnd * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		PBLibrary *s = ws;
		if (s && s->_idleToken == token && !s->_build && !s->_deleting && PBAtomicRead(&s->_busy) == 0)
			[s pb_endBackgroundTask];
	});
}

// Background time is over: the running build is dropped, nothing new touches Photos until the foreground (which
// builds again), and the task ends so iOS can suspend the app.
- (void)pb_backgroundExpired {
	__sync_lock_test_and_set(&_paused, 1);
	if (_build) {
		_buildGen++;                    // its next step stops
		_build = nil;
	}
	_scheduleToken++;                   // so does a rebuild waiting to start
	_owedBuild = YES;
	PBLog(@"library: background time is over, Photos work waits until PhotoBeam is open again");
	[self pb_endBackgroundTask];
}

- (void)pb_updateBackgroundTaskSoon {
	if ([NSThread isMainThread]) {
		[self pb_updateBackgroundTask];
		return;
	}
	__weak PBLibrary *ws = self;
	dispatch_async(dispatch_get_main_queue(), ^{
		[ws pb_updateBackgroundTask];
	});
}

// Any thread: one Photos call off main begins. NO (and nothing counted) once background time is over.
- (BOOL)pb_busyBegin {
	if (PBAtomicRead(&_paused)) return NO;
	if (__sync_add_and_fetch(&_busy, 1) == 1 && PBAtomicRead(&_inBackground)) [self pb_updateBackgroundTaskSoon];
	return YES;
}

- (void)pb_busyEnd {
	if (__sync_sub_and_fetch(&_busy, 1) == 0 && PBAtomicRead(&_inBackground)) [self pb_updateBackgroundTaskSoon];
}

- (void)pb_libraryChanged:(NSNotification *)n {
	if (![NSThread isMainThread]) {
		dispatch_async(dispatch_get_main_queue(), ^{
			[self pb_libraryChanged:n];
		});
		return;
	}
	NSDictionary *info = [n userInfo];
	if ([info isKindOfClass:[NSDictionary class]] && ![info count]) return;   // iOS 6: nothing became invalid
	_changeSerial++;                        // a running build's groups and assets may be invalid from here on
	if (![info isKindOfClass:[NSDictionary class]]) _touchedAll = YES;      // nil: everything may have changed
	id updated = [info isKindOfClass:[NSDictionary class]] ? info[ALAssetLibraryUpdatedAssetsKey] : nil;
	if ([updated isKindOfClass:[NSSet class]]) {
		for (id u in (NSSet *)updated) {
			NSString *iid = [u isKindOfClass:[NSURL class]] ? PBItemIdFromURL(u) : nil;
			if (!iid) continue;
			[_touched addObject:iid];       // an edit keeps every indexed field, so the version must still move
			[_thumbs removeObjectForKey:iid];
			[_previews removeObjectForKey:iid];
		}
	}
	if (!_started || self.access == PBAccessDenied) return;
	[self pb_scheduleBuildAfter:kPBCoalesce];
}

// One rebuild after `delay`; a newer request replaces an older one (coalescing).
- (void)pb_scheduleBuildAfter:(NSTimeInterval)delay {
	NSUInteger token = ++_scheduleToken;
	__weak PBLibrary *ws = self;
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * (double)NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		PBLibrary *s = ws;
		if (s && s->_scheduleToken == token) [s pb_coalescedBuild];
	});
}

- (void)pb_coalescedBuild {
	if (!_started || self.access == PBAccessDenied) return;
	if (_build) {
		if (_restarts >= kPBMaxRestarts) {
			// the library keeps changing (a Photo Stream download): this build finishes and publishes first
			_rebuildAfter = YES;
			return;
		}
		_restarts++;
		PBLog(@"library: changed during a build, starting over (%lu)", (unsigned long)_restarts);
	}
	[self pb_startBuild:@"change"];
}

#pragma mark the index build (main)

- (void)pb_startBuild:(NSString *)why {
	if (_deleting) {                    // the delete's transaction holds the Photos context: build once it is over
		_buildAfterDelete = YES;
		PBLog(@"library: build (%@) waits for a delete", why);
		return;
	}
	// outside the foreground a build runs only under the library's background task (see pb_updateBackgroundTask)
	if (PBAtomicRead(&_paused) || (PBAtomicRead(&_inBackground) && ![self pb_holdBackgroundTask])) {
		_owedBuild = YES;
		PBLog(@"library: build (%@) put off until PhotoBeam is open again", why);
		return;
	}
	PBBuild *b = [[PBBuild alloc] init];
	b->gen = ++_buildGen;
	b->changeSerial = _changeSerial;
	b->why = why;
	b->startedMS = PBNowMS();
	b->groups = [NSMutableArray array];
	b->items = [NSMutableDictionary dictionary];
	b->assets = [NSMutableDictionary dictionary];
	b->seen = [NSMutableSet set];
	b->albumIds = [NSMutableSet set];
	_build = b;
	NSUInteger gen = b->gen;
	__weak PBLibrary *ws = self;
	ALAssetsGroupType types = ALAssetsGroupSavedPhotos | ALAssetsGroupLibrary | ALAssetsGroupAlbum |
	                          ALAssetsGroupPhotoStream;     // never Event or Faces
	@try {
		[_library enumerateGroupsWithTypes:types usingBlock:^(ALAssetsGroup *g, BOOL *stop) {
			PBLibrary *s = ws;
			if (!s || s->_buildGen != gen) {
				if (stop) *stop = YES;
				return;
			}
			[s pb_build:b gotGroup:g];
		} failureBlock:^(NSError *e) {
			PBLibrary *s = ws;
			if (s && s->_buildGen == gen) [s pb_build:b failed:e];
		}];
	} @catch (NSException *x) {
		PBLogE(@"library: listing albums threw (%@)", x.name);
		[self pb_build:b failed:nil];
	}
}

- (void)pb_build:(PBBuild *)b failed:(NSError *)e {
	if (b->gen != _buildGen) return;
	_build = nil;
	[self pb_updateBackgroundTask];
	if ([e.domain isEqualToString:ALAssetsLibraryErrorDomain] &&
	    (e.code == ALAssetsLibraryAccessUserDeniedError || e.code == ALAssetsLibraryAccessGloballyDeniedError)) {
		[self pb_setAccess:PBAccessDenied];
		return;
	}
	_failures++;
	PBLogE(@"library: listing albums failed (%@ %ld), attempt %lu", e.domain ?: @"exception", (long)e.code,
	       (unsigned long)_failures);
	if (_failures <= kPBMaxRetries) [self pb_scheduleBuildAfter:kPBRetryDelay];
}

static NSInteger PBKindRank(NSString *kind) {
	if ([kind isEqualToString:@"camera-roll"]) return 0;
	if ([kind isEqualToString:@"library"]) return 1;
	if ([kind isEqualToString:@"album"]) return 2;
	return 3;
}

- (void)pb_build:(PBBuild *)b gotGroup:(ALAssetsGroup *)g {
	if (self.access != PBAccessAllowed) [self pb_setAccess:PBAccessAllowed];   // the listing answered: allowed
	if (!g) {
		if (b->listed) return;
		b->listed = YES;
		[b->groups sortWithOptions:NSSortStable usingComparator:^NSComparisonResult(PBGroupInfo *x, PBGroupInfo *y) {
			NSInteger rx = PBKindRank(x->kind), ry = PBKindRank(y->kind);
			return rx < ry ? NSOrderedAscending : rx > ry ? NSOrderedDescending : NSOrderedSame;
		}];
		[self pb_buildNextChunk:b];
		return;
	}
	PBGroupInfo *gi = [[PBGroupInfo alloc] init];
	@try {
		id tv = [g valueForProperty:ALAssetsGroupPropertyType];
		NSUInteger type = [tv isKindOfClass:[NSNumber class]] ? [(NSNumber *)tv unsignedIntegerValue] : 0;
		if (type == ALAssetsGroupSavedPhotos && !b->haveRoll) {
			gi->kind = @"camera-roll";
			gi->name = @"Camera Roll";
			gi->albumId = @"camera-roll";
		} else if (type == ALAssetsGroupLibrary && !b->haveLibrary) {
			gi->kind = @"library";
			gi->name = @"Photo Library";
			gi->albumId = @"library";
		} else if (type == ALAssetsGroupPhotoStream && !b->haveStream) {
			gi->kind = @"photo-stream";
			gi->name = @"My Photo Stream";
			gi->albumId = @"photo-stream";
		} else if (type == ALAssetsGroupAlbum) {
			gi->kind = @"album";
			id nm = [g valueForProperty:ALAssetsGroupPropertyName];
			gi->name = [nm isKindOfClass:[NSString class]] && [(NSString *)nm length] ? nm : @"Untitled Album";
			id pid = [g valueForProperty:ALAssetsGroupPropertyPersistentID];
			NSString *base = PBSafeId([pid isKindOfClass:[NSString class]] ? pid : @"");
			if (!base.length) {
				id gu = [g valueForProperty:ALAssetsGroupPropertyURL];
				base = PBSafeId([gu isKindOfClass:[NSURL class]] ? (PBQueryValue(gu, @"id") ?: @"") : @"");
			}
			if (!base.length) base = [NSString stringWithFormat:@"album-%lu", (unsigned long)b->groups.count + 1];
			NSString *aid = [@"a-" stringByAppendingString:base];
			for (NSUInteger k = 2; [b->albumIds containsObject:aid]; k++)
				aid = [NSString stringWithFormat:@"a-%@-%lu", base, (unsigned long)k];
			gi->albumId = aid;
		} else {
			PBLog(@"library: skipped an extra album of type %lu", (unsigned long)type);
			return;
		}
		[g setAssetsFilter:[ALAssetsFilter allAssets]];
		gi->count = [g numberOfAssets];
	} @catch (NSException *x) {
		PBLogE(@"library: reading an album threw (%@)", x.name);
		b->anomaly = YES;
		return;
	}
	if ([gi->kind isEqualToString:@"photo-stream"] && gi->count > kPBMaxStreamItems) {
		PBLog(@"library: skipped a photo stream with %ld items (shared streams stay off)", (long)gi->count);
		return;
	}
	if ([gi->kind isEqualToString:@"camera-roll"]) b->haveRoll = YES;
	if ([gi->kind isEqualToString:@"library"]) b->haveLibrary = YES;
	if ([gi->kind isEqualToString:@"photo-stream"]) b->haveStream = YES;
	if (gi->count < 0) gi->count = 0;
	gi->group = g;
	gi->ids = [NSMutableArray arrayWithCapacity:(NSUInteger)gi->count];
	gi->idSet = [NSMutableSet setWithCapacity:(NSUInteger)gi->count];
	[b->albumIds addObject:gi->albumId];
	[b->groups addObject:gi];
}

// One chunk of up to 50 assets, then the next one on a later run-loop turn.
- (void)pb_buildNextChunk:(PBBuild *)b {
	if (b->gen != _buildGen) return;
	while (b->groupIndex < b->groups.count) {
		PBGroupInfo *gi = b->groups[b->groupIndex];
		if (b->assetIndex < gi->count) break;
		b->groupIndex++;
		b->assetIndex = 0;
	}
	if (b->groupIndex >= b->groups.count) {
		[self pb_finishBuild:b];
		return;
	}
	PBGroupInfo *gi = b->groups[b->groupIndex];
	NSMutableArray *fresh = [NSMutableArray array];
	@autoreleasepool {
		NSInteger now = -1;
		@try {
			now = [gi->group numberOfAssets];
		} @catch (NSException *x) {
			now = -1;
		}
		if (now != gi->count) {                 // changed under us: the album ends where it now ends (rebuilt later)
			b->anomaly = YES;
			gi->count = MAX(now, (NSInteger)0);
		}
		NSInteger len = MIN(kPBChunk, gi->count - b->assetIndex);
		NSMutableArray *chunk = [NSMutableArray arrayWithCapacity:(NSUInteger)MAX(len, (NSInteger)0)];
		if (len > 0) {
			NSIndexSet *ix = [NSIndexSet indexSetWithIndexesInRange:NSMakeRange((NSUInteger)b->assetIndex, (NSUInteger)len)];
			@try {
				[gi->group enumerateAssetsAtIndexes:ix options:0 usingBlock:^(ALAsset *a, NSUInteger i, BOOL *stop) {
					if (a) [chunk addObject:a];
				}];
			} @catch (NSException *x) {
				PBLogE(@"library: reading assets threw (%@)", x.name);
				b->anomaly = YES;
				gi->count = b->assetIndex;      // end this album here
			}
			if ((NSInteger)chunk.count < len) b->missing += (NSUInteger)(len - (NSInteger)chunk.count);
			b->assetIndex += len;
		}
		b->chunks++;
		for (ALAsset *a in chunk) {
			@autoreleasepool {
				[self pb_build:b take:a group:gi into:fresh];
			}
		}
		[self pb_build:b findOriginals:fresh];
	}
	PBSnapshot *prev = [self pb_snapshot];
	NSMutableArray *needSize = [NSMutableArray array];
	for (PBPending *p in fresh) {
		PBItem *old = prev ? prev->items[p->itemId] : nil;
		// a missing asset date stays the same from build to build (else every rebuild moves the version)
		if (!p->date) p->date = p->fileDate ?: old.date ?: [NSDate date];
		if (p->path) continue;
		// rep.size is an XPC round trip to assetsd (about 150 ms each on this phone): an item the last index already
		// sized keeps that size while nothing about it changed, so only new or edited items are sized
		if (old && !old.originalPath && old.byteSize > 0 && old.isVideo == p->video && [old.date isEqualToDate:p->date] &&
		    CGSizeEqualToSize(old.pixelSize, p->pixelSize) && !_touchedAll && ![_touched containsObject:p->itemId] &&
		    [old.filename isEqualToString:PBCleanFilename(p->filename, p->itemId, p->url, p->video)]) {
			p->size = old.byteSize;
			b->reused++;
			continue;
		}
		[needSize addObject:p];
	}
	if (!needSize.count || ![self pb_busyBegin]) {
		[self pb_build:b addItems:fresh];
		[self pb_buildContinue:b];
		return;
	}
	// no private path: rep.size on assetQueue (the only queue that touches the fd queue), then the fd queue cleared
	b->sized += needSize.count;
	__weak PBLibrary *ws = self;
	NSUInteger gen = b->gen;
	dispatch_block_t done = ^{
		PBLibrary *s = ws;
		[s pb_q_clearFDsIfIdle];
		[s pb_busyEnd];
		dispatch_async(dispatch_get_main_queue(), ^{
			if (!s || s->_buildGen != gen) return;
			[s pb_build:b addItems:fresh];
			[s pb_buildContinue:b];
		});
	};
	dispatch_async(_assetQueue, ^{
		PBLibrary *s = ws;
		if (s) [s pb_q_size:needSize at:0 gen:gen done:done];
		else done();
	});
}

// assetQueue: rep.size for list[i], then the next item as a new block at the back of the queue, so thumbnail and read
// requests waiting for the queue go in between. Stops early when the build was dropped or background time is over.
- (void)pb_q_size:(NSArray *)list at:(NSUInteger)i gen:(NSUInteger)gen done:(dispatch_block_t)done {
	if (i >= list.count || PBAtomicRead(&_paused) || __sync_fetch_and_add(&_buildGen, 0) != gen) {
		done();
		return;
	}
	PBPending *p = list[i];
	@autoreleasepool {
		@try {
			ALAssetRepresentation *rep = [p->asset defaultRepresentation];
			long long sz = rep ? [rep size] : 0;
			p->size = sz > 0 ? sz : 0;
		} @catch (NSException *x) {
			p->size = 0;
		}
	}
	__weak PBLibrary *ws = self;
	dispatch_async(_assetQueue, ^{
		PBLibrary *s = ws;
		if (s) [s pb_q_size:list at:i + 1 gen:gen done:done];
		else done();
	});
}

- (void)pb_buildContinue:(PBBuild *)b {
	__weak PBLibrary *ws = self;
	dispatch_async(dispatch_get_main_queue(), ^{
		[ws pb_buildNextChunk:b];
	});
}

// Main: one asset of the chunk. Plain ALAsset getters only (no rep.size, no getBytes, no metadata, no decode).
- (void)pb_build:(PBBuild *)b take:(ALAsset *)a group:(PBGroupInfo *)gi into:(NSMutableArray *)fresh {
	NSURL *url = nil;
	@try {
		id u = [a valueForProperty:ALAssetPropertyAssetURL];
		if ([u isKindOfClass:[NSURL class]]) url = u;
	} @catch (NSException *x) {
		url = nil;
	}
	NSString *iid = url ? PBItemIdFromURL(url) : nil;
	if (!iid) {
		b->skipped++;
		return;
	}
	if ([gi->idSet containsObject:iid]) return;
	[gi->idSet addObject:iid];
	[gi->ids addObject:iid];
	if ([b->seen containsObject:iid]) return;  // already taken from another album
	[b->seen addObject:iid];
	b->assets[iid] = a;
	PBPending *p = [[PBPending alloc] init];
	p->asset = a;
	p->itemId = iid;
	p->url = url;
	@try {
		id type = [a valueForProperty:ALAssetPropertyType];
		p->video = [type isKindOfClass:[NSString class]] && [(NSString *)type isEqualToString:ALAssetTypeVideo];
		id date = [a valueForProperty:ALAssetPropertyDate];
		p->date = [date isKindOfClass:[NSDate class]] ? date : nil;
		if (p->video) {
			id d = [a valueForProperty:ALAssetPropertyDuration];
			p->duration = [d isKindOfClass:[NSNumber class]] ? [(NSNumber *)d doubleValue] : 0;
		}
		id o = [a valueForProperty:ALAssetPropertyOrientation];
		ALAssetRepresentation *rep = [a defaultRepresentation];
		NSInteger orient = [o isKindOfClass:[NSNumber class]] ? [(NSNumber *)o integerValue]
		                                                       : (rep ? (NSInteger)[rep orientation] : 0);
		p->filename = rep ? [rep filename] : nil;
		CGSize px = rep ? [rep dimensions] : CGSizeZero;     // stored pixels: swapped for 90 / 270 below
		if (PBOrientationSwaps(orient)) px = CGSizeMake(px.height, px.width);
		p->pixelSize = px;
	} @catch (NSException *x) {
		b->threw++;
	}
	[fresh addObject:p];
}

// Main, once: the private route to original paths (MyPhotos' verified calls). NO leaves the public fallback only.
- (void)pb_preparePrivate {
	if (_privateChecked) return;
	_privateChecked = YES;
	NSArray *checks = @[
		@[ @"ALAsset", @"internal" ], @[ @"ALAssetPrivate", @"photo" ], @[ @"PLManagedAsset", @"pathForOriginalFile" ],
		@[ @"ALAssetsLibrary", @"internal" ], @[ @"ALAssetsLibraryPrivate", @"photoLibrary" ],
		@[ @"PLPhotoLibrary", @"managedObjectContext" ],
	];
	for (NSArray *c in checks) {
		Class k = NSClassFromString(c[0]);
		if (!k || ![k instancesRespondToSelector:NSSelectorFromString(c[1])]) {
			PBLog(@"library: no direct original paths (%@ lacks %@); originals go through the Photos library", c[0], c[1]);
			return;
		}
	}
	id pl = nil, ctx = nil;
	@try {
		pl = PBCall(PBCall(_library, @"internal"), @"photoLibrary");
		Class plc = NSClassFromString(@"PLPhotoLibrary");
		if (pl && ![pl isKindOfClass:plc]) pl = nil;
		ctx = PBCall(pl, @"managedObjectContext");
	} @catch (NSException *x) {
		pl = nil;
		ctx = nil;
	}
	long long ct = -1;
	if (!pl || !ctx || ![ctx respondsToSelector:NSSelectorFromString(@"performBlockAndWait:")] ||
	    (PBCallInt(ctx, @"concurrencyType", &ct) && ct == 0)) {
		PBLog(@"library: no usable Photos context; originals go through the Photos library");
		return;
	}
	_pl = pl;
	_ctx = ctx;
	_canPhotoFromURL = [pl respondsToSelector:NSSelectorFromString(@"photoFromAssetURL:")];
	_privateOK = YES;
	Class ma = NSClassFromString(@"PLManagedAsset");
	BOOL del = _canPhotoFromURL && [pl respondsToSelector:NSSelectorFromString(@"performTransaction:completionHandler:")] &&
	           ma && [ma instancesRespondToSelector:NSSelectorFromString(@"delete")];
	__sync_lock_test_and_set(&_deleteSupported, del ? 1 : 0);
	PBLog(@"library: direct original paths available (context type %lld)", ct);
}

// Runs work inside the Photos context's performBlockAndWait: and an @try; NO when it could not run or threw.
- (BOOL)pb_context:(id)ctx run:(void (^)(void))work {
	SEL s = NSSelectorFromString(@"performBlockAndWait:");
	if (!ctx || !work || ![ctx respondsToSelector:s]) return NO;
	__block BOOL threw = NO;
	void (^wrapped)(void) = [^{
		@autoreleasepool {
			@try {
				work();
			} @catch (NSException *x) {
				threw = YES;
			}
		}
	} copy];
	@try {
		((void (*)(id, SEL, id))objc_msgSend)(ctx, s, wrapped);
	} @catch (NSException *x) {
		threw = YES;
	}
	return !threw;
}

// Main: the original paths of a chunk's new assets in one Photos context call, then realpath + stat each.
- (void)pb_build:(PBBuild *)b findOriginals:(NSArray *)fresh {
	NSUInteger n = fresh.count;
	if (!n) return;
	[self pb_preparePrivate];
	if (!_privateOK) {
		b->pathMisses += n;
		return;
	}
	NSMutableArray *found = [NSMutableArray arrayWithCapacity:n];
	for (NSUInteger i = 0; i < n; i++) [found addObject:[NSNull null]];
	id pl = _pl;
	BOOL byURL = _canPhotoFromURL;
	BOOL ran = [self pb_context:_ctx run:^{
		for (NSUInteger i = 0; i < n; i++) {
			PBPending *p = fresh[i];
			@try {
				id photo = PBCall(PBCall(p->asset, @"internal"), @"photo");
				NSString *path = PBCallStr(photo, @"pathForOriginalFile");
				if (!path.length && byURL) path = PBCallStr(PBCall1(pl, @"photoFromAssetURL:", p->url), @"pathForOriginalFile");
				if (path.length) found[i] = path;
			} @catch (NSException *x) {
				(void)x;
			}
		}
	}];
	if (!ran) PBLogE(@"library: the Photos context refused a path lookup");
	for (NSUInteger i = 0; i < n; i++) {
		PBPending *p = fresh[i];
		id path = found[i];
		char want[PATH_MAX], real[PATH_MAX];
		struct stat st;
		if ([path isKindOfClass:[NSString class]] && [(NSString *)path getFileSystemRepresentation:want maxLength:sizeof want] &&
		    PBResolveMediaPath(want, real) && stat(real, &st) == 0 && S_ISREG(st.st_mode)) {
			p->path = [[NSFileManager defaultManager] stringWithFileSystemRepresentation:real length:strlen(real)];
			p->size = (long long)st.st_size;
			p->fileDate = [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)st.st_mtime];
		}
		if (p->path.length) {
			b->pathHits++;
		} else {
			p->path = nil;
			b->pathMisses++;
		}
	}
}

- (void)pb_build:(PBBuild *)b addItems:(NSArray *)fresh {
	for (PBPending *p in fresh) {
		NSString *name = PBCleanFilename(p->filename, p->itemId, p->url, p->video);
		PBItem *it = [[PBItem alloc] initWithItemId:p->itemId filename:name video:p->video date:p->date
		                                 pixelSize:p->pixelSize byteSize:p->size duration:p->duration
		                                  assetURL:p->url path:p->path];
		b->items[p->itemId] = it;
		if (p->video) b->videos++;
		else b->photos++;
	}
}

static BOOL PBSameAlbums(NSArray *a, NSArray *b) {
	if (a.count != b.count) return NO;
	for (NSUInteger i = 0; i < a.count; i++) {
		PBAlbum *x = a[i], *y = b[i];
		if (![x.albumId isEqualToString:y.albumId] || ![x.name isEqualToString:y.name] || ![x.kind isEqualToString:y.kind] ||
		    ![x.itemIds isEqualToArray:y.itemIds])
			return NO;
	}
	return YES;
}

static BOOL PBSameItems(NSDictionary *a, NSDictionary *b) {
	if (a.count != b.count) return NO;
	__block BOOL same = YES;
	[b enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
		if (![(PBItem *)obj pb_sameContentAs:a[key]]) {
			same = NO;
			*stop = YES;
		}
	}];
	return same;
}

- (void)pb_finishBuild:(PBBuild *)b {
	if (b->gen != _buildGen) return;
	_build = nil;
	// Read while the library changed: an album shrank under the build or threw, or assets went missing after a change
	// notification made its groups invalid. Such an index can be cut short (albums ended early, items gone), so it is
	// not published; a fresh build runs instead. After kPBMaxHoldBacks in a row it is published as it is.
	BOOL torn = b->anomaly || (b->missing && b->changeSerial != _changeSerial);
	if (torn && _holdBacks < kPBMaxHoldBacks) {
		_holdBacks++;
		_rebuildAfter = NO;
		PBLog(@"library: build (%@) read the library while it changed (%lu missing); not published, building again",
		      b->why, (unsigned long)b->missing);
		[self pb_scheduleBuildAfter:kPBCoalesce];
		[self pb_updateBackgroundTask];
		return;
	}
	_holdBacks = 0;
	NSMutableArray *roll = [NSMutableArray array], *lib = [NSMutableArray array];
	NSMutableArray *user = [NSMutableArray array], *stream = [NSMutableArray array];
	for (PBGroupInfo *gi in b->groups) {
		PBAlbum *al = [[PBAlbum alloc] initWithAlbumId:gi->albumId name:gi->name kind:gi->kind itemIds:gi->ids];
		if ([gi->kind isEqualToString:@"camera-roll"]) [roll addObject:al];
		else if ([gi->kind isEqualToString:@"library"]) [lib addObject:al];
		else if ([gi->kind isEqualToString:@"album"]) [user addObject:al];
		else [stream addObject:al];
	}
	[user sortUsingComparator:^NSComparisonResult(PBAlbum *x, PBAlbum *y) {
		NSComparisonResult r = [x.name localizedCaseInsensitiveCompare:y.name];
		return r != NSOrderedSame ? r : [x.albumId compare:y.albumId];
	}];
	NSMutableArray *albums = [NSMutableArray arrayWithArray:roll];
	[albums addObjectsFromArray:lib];
	[albums addObjectsFromArray:user];
	[albums addObjectsFromArray:stream];

	PBSnapshot *snap = [[PBSnapshot alloc] init];
	snap->items = [b->items copy];
	snap->albums = [albums copy];
	snap->assets = [b->assets copy];
	PBSnapshot *prev = [self pb_snapshot];          // only main publishes, so this is still current below
	BOOL touched = _touchedAll;
	for (NSString *iid in _touched) {
		if (touched) break;
		touched = snap->items[iid] != nil;
	}
	// iOS 6 posts update notifications that change nothing indexed (Photo Stream, thumbnail work): then the fresh
	// asset objects are swapped in under the same version, and the page has nothing to fetch again
	BOOL changed = !prev || touched || !PBSameAlbums(prev->albums, snap->albums) || !PBSameItems(prev->items, snap->items);
	if (changed) {
		// never below the clock, so a later launch (seeded from the clock) does not repeat a number a page still has
		time_t t = time(NULL);
		NSUInteger next = _versionCounter + 1;
		if (t > 0 && (NSUInteger)t > next) next = (NSUInteger)t;
		_versionCounter = next ? next : 1;
	}
	snap->version = changed ? _versionCounter : prev->version;
	// Item revs (the page's thumbnail and preview URLs carry them): an item first seen, one whose indexed content
	// differs from the last index, and one named in an update notification take this version; every other item keeps
	// its rev. So a rev is >= 1 and never goes back within a launch, and the first index of a launch starts from the
	// launch-unique version. A notification without details (_touchedAll) moves the version but no rev: it names no
	// item, and the image caches keep their entries for it too. Same version, same revs, so the cached JSON holds.
	NSUInteger ver = snap->version, bumped = 0;
	NSMutableArray *edited = [NSMutableArray array];    // same indexed content but named as updated
	for (NSString *iid in snap->items) {
		PBItem *it = snap->items[iid];
		PBItem *was = prev ? prev->items[iid] : nil;
		NSUInteger rev = was.rev;
		if (changed) {
			BOOL same = [it pb_sameContentAs:was];
			BOOL named = [_touched containsObject:iid];
			if (!rev || !same || named) {
				rev = ver;
				bumped++;
				if (was && same && named) [edited addObject:iid];
			}
		}
		[it pb_publishWithRev:rev ? rev : ver];
	}
	[_touched removeAllObjects];
	_touchedAll = NO;
	pthread_mutex_lock(&_lock);
	PBSnapshot *old = _snap;
	_snap = snap;
	[_resolved removeAllObjects];
	if (_access == PBAccessUnknown) _access = PBAccessAllowed;
	pthread_cond_broadcast(&_readyCond);
	pthread_mutex_unlock(&_lock);

	// images of items that changed or left are made again; the rest stay cached across versions
	if (old) {
		NSCache *thumbs = _thumbs, *previews = _previews;
		NSDictionary *now = snap->items;
		[old->items enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
			if (![(PBItem *)obj pb_sameContentAs:now[key]]) {
				[thumbs removeObjectForKey:key];
				[previews removeObjectForKey:key];
			}
		}];
	}
	// edited items were dropped from the caches when the notification came, but an image asked for before this publish
	// may have been made from the old asset: dropped again, so the first request with the new rev makes a fresh one
	for (NSString *iid in edited) {
		[_thumbs removeObjectForKey:iid];
		[_previews removeObjectForKey:iid];
	}

	PBLog(@"library: %@ %lu (%@): %lu items (%lu photos, %lu videos, %lu new or changed) in %lu albums, "
	      @"%lu chunks, %.0f ms; original paths %lu found, %lu not (%lu sized by the Photos library, %lu sizes kept); "
	      @"%lu skipped, %lu missing, %lu threw%@",
	      changed ? @"version" : @"unchanged, kept version", (unsigned long)snap->version, b->why,
	      (unsigned long)snap->items.count, (unsigned long)b->photos, (unsigned long)b->videos, (unsigned long)bumped,
	      (unsigned long)albums.count, (unsigned long)b->chunks, PBNowMS() - b->startedMS,
	      (unsigned long)b->pathHits, (unsigned long)b->pathMisses, (unsigned long)b->sized, (unsigned long)b->reused,
	      (unsigned long)b->skipped, (unsigned long)b->missing, (unsigned long)b->threw,
	      torn ? @", changed while reading" : @"");
	_restarts = 0;
	_failures = 0;
	if (changed) [[NSNotificationCenter defaultCenter] postNotificationName:PBLibraryChangedNotification object:self];

	BOOL again = _rebuildAfter;
	_rebuildAfter = NO;
	if (again) [self pb_scheduleBuildAfter:kPBCoalesce];
	[self pb_updateBackgroundTask];
}

#pragma mark assets on assetQueue

// The current ALAsset for an item: kept from the last build (or an earlier lookup), else looked up by URL. fresh skips
// the kept objects. *lookedUp says whether this call asked main. nil = the asset is gone (or the lookup timed out).
- (ALAsset *)pb_q_assetFor:(PBItem *)item fresh:(BOOL)fresh lookedUp:(BOOL *)lookedUp {
	NSString *iid = item.itemId;
	if (!iid) return nil;
	if (!fresh) {
		pthread_mutex_lock(&_lock);
		ALAsset *a = _resolved[iid];
		PBSnapshot *s = _snap;
		if (!a && s) a = s->assets[iid];
		pthread_mutex_unlock(&_lock);
		if (a) return a;
	}
	if (lookedUp) *lookedUp = YES;
	ALAsset *a = [self pb_lookupURL:item.assetURL];
	pthread_mutex_lock(&_lock);
	if (a) _resolved[iid] = a;
	else [_resolved removeObjectForKey:iid];
	pthread_mutex_unlock(&_lock);
	return a;
}

// Any thread but main: assetForURL: on main, waited for here (10 s).
- (ALAsset *)pb_lookupURL:(NSURL *)url {
	if (![url isKindOfClass:[NSURL class]] || [NSThread isMainThread]) return nil;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	__block ALAsset *found = nil;
	__weak PBLibrary *ws = self;
	dispatch_async(dispatch_get_main_queue(), ^{
		PBLibrary *s = ws;
		ALAssetsLibrary *lib = s ? s->_library : nil;
		if (!lib || PBAtomicRead(&s->_paused) || s->_deleting) {   // Photos calls on main wait for a delete's transaction
			dispatch_semaphore_signal(sem);
			return;
		}
		@try {
			[lib assetForURL:url resultBlock:^(ALAsset *a) {
				found = a;
				dispatch_semaphore_signal(sem);
			} failureBlock:^(NSError *e) {
				dispatch_semaphore_signal(sem);
			}];
		} @catch (NSException *x) {
			dispatch_semaphore_signal(sem);
		}
	});
	if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kPBResolveWait * NSEC_PER_SEC))) != 0) {
		PBLogE(@"library: looking a photo up again took over %.0f s", kPBResolveWait);
		return nil;
	}
	return found;
}

// assetQueue: the fd queue is cleared only while no getBytes reader is open (it may hold one of those fds).
- (void)pb_q_clearFDsIfIdle {
	if (!_openFallbacks) PBClearFDQueue();
}

- (void)pb_q_readerClosed {
	if (_openFallbacks) _openFallbacks--;
	[self pb_q_clearFDsIfIdle];
}

- (NSData *)pb_q_thumbFor:(PBItem *)item {
	BOOL looked = NO;
	for (int attempt = 0; attempt < 2; attempt++) {
		if (attempt && looked) break;           // already a fresh lookup: looked up once only
		ALAsset *a __attribute__((objc_precise_lifetime)) = [self pb_q_assetFor:item fresh:attempt > 0 lookedUp:&looked];
		if (!a) return nil;
		CGImageRef img = NULL;
		@try {
			img = [a aspectRatioThumbnail];
			if (!img) img = [a thumbnail];
			if (img) CGImageRetain(img);
		} @catch (NSException *x) {
			img = NULL;
		}
		if (img) {
			if (!_loggedThumb) {
				_loggedThumb = YES;
				PBLog(@"library: thumbnails come in at %lu x %lu", (unsigned long)CGImageGetWidth(img),
				      (unsigned long)CGImageGetHeight(img));
			}
			NSData *d = PBEncodeJPEG(img, kPBThumbQuality, kPBThumbSide);
			CGImageRelease(img);
			return d;
		}
	}
	return nil;
}

- (NSData *)pb_q_previewFor:(PBItem *)item {
	BOOL looked = NO;
	NSData *out = nil;
	for (int attempt = 0; attempt < 2 && !out; attempt++) {
		if (attempt && looked) break;
		ALAsset *a __attribute__((objc_precise_lifetime)) = [self pb_q_assetFor:item fresh:attempt > 0 lookedUp:&looked];
		if (!a) break;
		CGImageRef img = NULL;
		@try {
			ALAssetRepresentation *rep __attribute__((objc_precise_lifetime)) = [a defaultRepresentation];
			img = rep ? [rep fullScreenImage] : NULL;
			if (img) CGImageRetain(img);
		} @catch (NSException *x) {
			img = NULL;
		}
		if (img) {
			out = PBEncodeJPEG(img, kPBPreviewQuality, kPBPreviewSide);
			CGImageRelease(img);
			if (!out) break;                    // an encoding failure is not a stale asset
		}
	}
	[self pb_q_clearFDsIfIdle];
	return out;
}

// Any thread but main: cached, else made on assetQueue (and cached there, so a second request waits and reuses it).
- (NSData *)pb_imageForItem:(PBItem *)item preview:(BOOL)preview {
	NSString *iid = item.itemId;
	if (!iid.length) return nil;
	NSCache *cache = preview ? _previews : _thumbs;
	NSData *hit = [cache objectForKey:iid];
	if (hit) return hit;
	if ([NSThread isMainThread] || self.access == PBAccessDenied) return nil;
	if (![self pb_busyBegin]) return nil;   // background time is over
	__block NSData *out = nil;
	dispatch_sync(_assetQueue, ^{
		@autoreleasepool {
			out = [cache objectForKey:iid];
			if (!out) {
				out = preview ? [self pb_q_previewFor:item] : [self pb_q_thumbFor:item];
				if (out) [cache setObject:out forKey:iid cost:out.length];
			}
		}
	});
	[self pb_busyEnd];
	return out;
}

- (NSData *)thumbnailJPEGForItem:(PBItem *)item {
	return [self pb_imageForItem:item preview:NO];
}

- (NSData *)previewJPEGForItem:(PBItem *)item {
	return [self pb_imageForItem:item preview:YES];
}

#pragma mark originals

- (id<PBOriginalReader>)openOriginalForItem:(PBItem *)item error:(NSString **)error {
	NSString *iid = [item.itemId copy];
	if (![self holdItemIds:iid ? @[ iid ] : @[]]) {
		if (error) *error = @"This photo or video is being deleted.";
		return nil;
	}
	id<PBOriginalReader> inner = [self pb_openOriginalForItem:item error:error];
	if (!inner) {
		[self pb_readerDone:iid];
		return nil;
	}
	PBTrackedReader *t = [[PBTrackedReader alloc] init];
	t->_inner = inner;
	t->_lib = self;
	t->_itemId = iid;
	return t;
}

// Any thread: marks items in use (a delete leaves them alone) until releaseItemIds:. NO (nothing held) when one of
// them is in a delete transaction right now.
- (BOOL)holdItemIds:(NSArray *)ids {
	pthread_mutex_lock(&_lock);
	BOOL ok = YES;
	for (NSString *i in ids) {
		if ([_beingDeleted containsObject:i]) ok = NO;
	}
	if (ok) {
		for (NSString *i in ids) [_inUse addObject:i];
	}
	pthread_mutex_unlock(&_lock);
	return ok;
}

- (void)releaseItemIds:(NSArray *)ids {
	pthread_mutex_lock(&_lock);
	for (NSString *i in ids) [_inUse removeObject:i];
	pthread_mutex_unlock(&_lock);
}

- (BOOL)isDeleting {
	return PBAtomicRead(&_deletingFlag) != 0;
}

- (BOOL)deleteSupported {
	return PBAtomicRead(&_deleteSupported) != 0;
}

// Any thread: a reader from openOriginalForItem: closed.
- (void)pb_readerDone:(NSString *)itemId {
	if (!itemId) return;
	pthread_mutex_lock(&_lock);
	[_inUse removeObject:itemId];
	pthread_mutex_unlock(&_lock);
}

- (id<PBOriginalReader>)pb_openOriginalForItem:(PBItem *)item error:(NSString **)error {
	if (error) *error = nil;
	if (!item.itemId.length) {
		if (error) *error = @"This photo or video is no longer on your iPhone.";
		return nil;
	}
	if (self.access == PBAccessDenied) {
		if (error) *error = @"PhotoBeam isn't allowed to see your photos.";
		return nil;
	}
	PBItem *cur = [self itemWithId:item.itemId] ?: item;
	PBFileReader *fast = PBOpenFast(cur.originalPath.length ? cur.originalPath : item.originalPath);
	if (fast) return fast;
	// the getBytes reader waits on assetQueue: never from main; nor once background time is over
	if ([NSThread isMainThread] || ![self pb_busyBegin]) {
		if (error) *error = @"This file couldn't be read right now. Try again.";
		return nil;
	}
	__block PBAssetReader *reader = nil;
	__block NSString *why = nil;
	dispatch_sync(_assetQueue, ^{
		@autoreleasepool {
			BOOL looked = NO;
			for (int attempt = 0; attempt < 2 && !reader; attempt++) {
				if (attempt && looked) break;
				ALAsset *a = [self pb_q_assetFor:cur fresh:attempt > 0 lookedUp:&looked];
				if (!a) {
					why = @"This photo or video is no longer on your iPhone.";
					break;
				}
				ALAssetRepresentation *rep = nil;
				long long sz = -1;
				@try {
					rep = [a defaultRepresentation];
					sz = rep ? [rep size] : -1;
				} @catch (NSException *x) {
					rep = nil;
				}
				if (rep && sz > 0) {
					PBAssetReader *r = [[PBAssetReader alloc] init];
					r->_lib = self;
					r->_queue = self->_assetQueue;
					r->_item = cur;
					r->_asset = a;
					r->_rep = rep;
					r->_size = sz;
					self->_openFallbacks++;
					reader = r;
				}
			}
			if (!reader) {
				if (!why) why = @"This file couldn't be read.";
				[self pb_q_clearFDsIfIdle];
			}
		}
	});
	[self pb_busyEnd];
	if (reader) {
		PBLog(@"library: an original is read through the Photos library (%lld bytes)", reader->_size);
	} else {
		PBLogE(@"library: an original could not be opened");
		if (error) *error = why;
	}
	return reader;
}

// assetQueue: one getBytes for a reader; a zero read before the end looks the asset up again once.
- (long)pb_q_reader:(PBAssetReader *)r read:(void *)buf at:(long long)off length:(size_t)len {
	for (int attempt = 0; attempt < 2; attempt++) {
		ALAssetRepresentation *rep = r->_rep;
		if (!rep) return -1;
		NSError *e = nil;
		NSUInteger got = 0;
		BOOL threw = NO;
		@try {
			got = [rep getBytes:(uint8_t *)buf fromOffset:off length:len error:&e];
		} @catch (NSException *x) {
			threw = YES;
			got = 0;
		}
		if (got > 0) {
			r->_reresolved = NO;                // each later library change gets its own look-up
			return (long)(got > len ? len : got);
		}
		if (r->_reresolved) return (e || threw) ? -1 : 0;
		r->_reresolved = YES;
		BOOL looked = NO;
		ALAsset *a = [self pb_q_assetFor:r->_item fresh:YES lookedUp:&looked];
		ALAssetRepresentation *fresh = nil;
		long long sz = -1;
		@try {
			fresh = [a defaultRepresentation];
			sz = fresh ? [fresh size] : -1;
		} @catch (NSException *x) {
			fresh = nil;
		}
		if (!fresh || sz != r->_size) {
			PBLogE(@"library: an original changed or left while it was being sent");
			return -1;
		}
		r->_asset = a;
		r->_rep = fresh;
		PBLog(@"library: an original's reader was looked up again after a short read");
	}
	return -1;
}

#pragma mark uploads

- (BOOL)saveFileToCameraRoll:(NSString *)path filename:(NSString *)filename error:(NSString **)error {
	if (error) *error = nil;
	if ([NSThread isMainThread]) return [self pb_saveFile:path filename:filename error:error];   // refused there
	if (![self pb_busyBegin]) {             // background time is over
		if (error) *error = @"Your iPhone couldn't save this right now. Try again.";
		PBLogE(@"library: an upload was not saved (background time is over)");
		return NO;
	}
	BOOL ok = [self pb_saveFile:path filename:filename error:error];
	[self pb_busyEnd];
	return ok;
}

- (BOOL)pb_saveFile:(NSString *)path filename:(NSString *)filename error:(NSString **)error {
	if (error) *error = nil;
	NSString *ext = [[filename pathExtension] lowercaseString];
	if (!ext.length) ext = [[path pathExtension] lowercaseString];
	BOOL video = [@[ @"mov", @"mp4", @"m4v" ] containsObject:ext ?: @""];
	BOOL image = [@[ @"jpg", @"jpeg", @"png", @"gif" ] containsObject:ext ?: @""];
	NSString *fail = nil;
	if ([NSThread isMainThread]) {
		fail = @"Your iPhone couldn't save this file.";      // never waits on main
	} else if (self.access == PBAccessDenied) {
		fail = @"PhotoBeam isn't allowed to add photos.";
	} else if ([ext isEqualToString:@"heic"] || [ext isEqualToString:@"heif"]) {
		fail = @"HEIC photos can't be opened on iOS 6. Export them as JPEG first.";
	} else if (!video && !image) {
		fail = @"Only photos (JPEG, PNG, GIF) and videos (MOV, MP4, M4V) can be added.";
	}
	struct stat st;
	if (!fail && (!path.length || stat([path fileSystemRepresentation], &st) != 0 || !S_ISREG(st.st_mode) ||
	              st.st_size <= 0))
		fail = @"The file didn't arrive. Try again.";
	// an image is handed to assetsd as one in-memory copy of the whole file (and decoded there): big ones get killed
	if (!fail && image && (long long)st.st_size > kPBMaxImageBytes) fail = @"Photos over 64 MB can't be added.";
	if (fail) {
		if (error) *error = fail;
		PBLogE(@"library: an upload was not saved (%@)", ext.length ? ext : @"no extension");
		return NO;
	}
	double t0 = PBNowMS();
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	__block BOOL answered = NO;
	__block NSURL *savedURL = nil;
	__block NSError *saveErr = nil;
	__block int gaveUp = 0;                     // the caller stopped waiting: a late answer is only logged
	__weak PBLibrary *ws = self;
	void (^done)(NSURL *, NSError *) = ^(NSURL *u, NSError *e) {
		savedURL = u;
		saveErr = e;
		answered = YES;
		if (u && !e) {
			// the new item is indexed even if no usable change notification comes for our own save
			dispatch_async(dispatch_get_main_queue(), ^{
				[ws pb_scheduleBuildAfter:kPBCoalesce];
			});
		}
		if (__sync_fetch_and_add(&gaveUp, 0))
			PBLog(@"library: a save PhotoBeam stopped waiting for finished %@", u && !e ? @"fine" : @"with an error");
		dispatch_semaphore_signal(sem);
	};
	NSString *early = nil;                      // written to *error only outside the pool below
	@autoreleasepool {
		if (video && !UIVideoAtPathIsCompatibleWithSavedPhotosAlbum(path)) {
			early = @"This video can't be played on iOS 6. On a newer iPhone, set Settings > Camera > Formats to Most Compatible for videos you want to send.";
			PBLogE(@"library: an uploaded video is not playable on iOS 6");
		} else if (video) {
			NSURL *fileURL = [NSURL fileURLWithPath:path];
			dispatch_async(dispatch_get_main_queue(), ^{
				PBLibrary *s = ws;
				ALAssetsLibrary *lib = s ? s->_library : nil;
				if (!lib) {
					dispatch_semaphore_signal(sem);
					return;
				}
				@try {
					[lib writeVideoAtPathToSavedPhotosAlbum:fileURL completionBlock:done];
				} @catch (NSException *x) {
					dispatch_semaphore_signal(sem);
				}
			});
		} else {
			NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:NULL];
			NSString *type = PBImageType(data);
			if (!data.length || !type) {
				early = @"This photo can't be opened on iOS 6.";
				PBLogE(@"library: an uploaded photo could not be read (%@)", ext);
			} else if (![@[ @"public.jpeg", @"public.png", @"com.compuserve.gif" ] containsObject:type]) {
				early = @"Only JPEG, PNG and GIF photos can be added.";
				PBLogE(@"library: an uploaded photo is %@", type);
			} else {
				dispatch_async(dispatch_get_main_queue(), ^{
					PBLibrary *s = ws;
					ALAssetsLibrary *lib = s ? s->_library : nil;
					if (!lib) {
						dispatch_semaphore_signal(sem);
						return;
					}
					@try {
						[lib writeImageDataToSavedPhotosAlbum:data metadata:nil completionBlock:done];
					} @catch (NSException *x) {
						dispatch_semaphore_signal(sem);
					}
				});
			}
		}
	}
	if (early) {
		if (error) *error = early;
		return NO;
	}
	// assetsd copies a video into DCIM before it answers: a big one gets more time (4 GB: about 10 minutes)
	double wait = kPBSaveWait + (double)st.st_size / kPBSaveBytesPerSecond;
	if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait * NSEC_PER_SEC))) != 0) {
		__sync_lock_test_and_set(&gaveUp, 1);
		// it may still finish: no "try again" (that would add it twice)
		if (error) *error = @"Saving is taking too long. It may still show up in the Camera Roll, so check there first.";
		PBLogE(@"library: a Camera Roll save took over %.0f s", wait);
		return NO;
	}
	if (!answered || saveErr || !savedURL) {
		if (error) *error = answered ? PBSaveErrorText(saveErr, video) : @"Your iPhone couldn't save this file.";
		PBLogE(@"library: a Camera Roll save failed (%@ %ld)", saveErr.domain ?: @"none", (long)saveErr.code);
		if ([saveErr.domain isEqualToString:ALAssetsLibraryErrorDomain] &&
		    (saveErr.code == ALAssetsLibraryAccessUserDeniedError || saveErr.code == ALAssetsLibraryAccessGloballyDeniedError))
			dispatch_async(dispatch_get_main_queue(), ^{
				[ws pb_recheckAccess];
			});
		return NO;
	}
	PBLog(@"library: saved an uploaded %@ to the Camera Roll (%lld bytes, %.0f ms)", video ? @"video" : @"photo",
	      (long long)st.st_size, PBNowMS() - t0);
	return YES;
}

#pragma mark deleting (DESIGN 5.1)

// Any thread: the ids among `ids` that are in the Camera Roll now (order kept, duplicates dropped).
- (NSArray *)cameraRollIdsAmong:(NSArray *)ids {
	NSSet *roll = nil;
	for (PBAlbum *a in [self albums]) {
		if ([a.kind isEqualToString:@"camera-roll"]) {
			roll = [NSSet setWithArray:a.itemIds];
			break;
		}
	}
	NSMutableArray *out = [NSMutableArray array];
	NSMutableSet *seen = [NSMutableSet set];
	for (id i in ids) {
		if (![i isKindOfClass:[NSString class]] || [seen containsObject:i] || ![roll containsObject:i]) continue;
		[seen addObject:i];
		[out addObject:i];
	}
	return out;
}

// Main: can this iPhone delete through the Photos library's own call?
- (BOOL)canDelete {
	if (![NSThread isMainThread] || !_library || self.access != PBAccessAllowed) return NO;
	[self pb_preparePrivate];
	Class m = NSClassFromString(@"PLManagedAsset");
	return _privateOK && _pl &&
	       [_pl respondsToSelector:NSSelectorFromString(@"performTransaction:completionHandler:")] &&
	       [_pl respondsToSelector:NSSelectorFromString(@"photoFromAssetURL:")] &&
	       m && [m instancesRespondToSelector:NSSelectorFromString(@"delete")];
}

// Main. The Photos app's own path on iOS 6.1 (MyPhotos research/upload/02 section 3): inside -[PLPhotoLibrary
// performTransaction:completionHandler:] each item's PLManagedAsset gets -delete, and assetsd removes the DCIM file,
// its thumbnails and sidecars when the change is saved. Only Camera Roll items: savedAssetType 3, directory under
// DCIM/, uuid equal to the item id. Never -userDeleteAssets: (it has Photo Stream server branches). Items with an
// original open for a transfer are kept. Batches of kPBDeleteBatch, one after the other.
- (void)deleteItemIds:(NSArray *)ids
             progress:(void (^)(NSUInteger done, NSUInteger total))progress
           completion:(void (^)(NSArray *deleted, NSUInteger failed, NSString *error))completion {
	NSParameterAssert([NSThread isMainThread]);
	void (^finish)(NSArray *, NSUInteger, NSString *) = [^(NSArray *d, NSUInteger f, NSString *e) {
		if (completion) completion(d ?: @[], f, e);
	} copy];
	if (_deleting) {
		finish(nil, ids.count, @"The iPhone is already deleting.");
		return;
	}
	if (![self canDelete]) {
		PBLogE(@"library: deleting isn't possible (private Photos calls missing or no access)");
		finish(nil, ids.count, @"This iPhone can't delete photos from PhotoBeam.");
		return;
	}
	NSArray *roll = [self cameraRollIdsAmong:ids];
	NSMutableArray *work = [NSMutableArray array];          // of @[id, NSURL]
	NSUInteger inUse = 0;
	for (NSString *iid in roll) {
		PBItem *it = [self itemWithId:iid];
		if (!it.assetURL) continue;
		pthread_mutex_lock(&_lock);
		BOOL busy = [_inUse countForObject:iid] > 0;
		pthread_mutex_unlock(&_lock);
		if (busy)
			inUse++;
		else
			[work addObject:@[ iid, it.assetURL ]];
	}
	NSUInteger skipped = ids.count - work.count;
	PBLog(@"library: delete asked for %lu, %lu in the Camera Roll, %lu in use", (unsigned long)ids.count,
	      (unsigned long)roll.count, (unsigned long)inUse);
	if (!work.count) {
		finish(nil, skipped, inUse ? @"Those items are being downloaded right now. Try again when it's done." : nil);
		return;
	}
	_deleting = YES;
	__sync_lock_test_and_set(&_deletingFlag, 1);
	[self pb_updateBackgroundTask];
	NSMutableArray *deleted = [NSMutableArray array];
	__weak PBLibrary *ws = self;
	__block BOOL reported = NO;
	void (^done)(NSString *) = [^(NSString *err) {
		PBLibrary *s = ws;
		if (reported) return;
		reported = YES;
		for (NSString *iid in deleted) {
			[s->_thumbs removeObjectForKey:iid];
			[s->_previews removeObjectForKey:iid];
		}
		PBLog(@"library: deleted %lu of %lu%@", (unsigned long)deleted.count, (unsigned long)work.count,
		      err ? [@", " stringByAppendingString:err] : @"");
		finish([deleted copy], ids.count - deleted.count, err);
	} copy];
	// ALAssetsLibrary keeps up to 10 fds open on originals per process: close them first (assetQueue, see the top)
	dispatch_async(_assetQueue, ^{
		PBLibrary *s = ws;
		if (s) [s pb_q_clearFDsIfIdle];
		dispatch_async(dispatch_get_main_queue(), ^{
			PBLibrary *s2 = ws;
			if (s2) [s2 pb_deleteWork:work from:0 deleted:deleted progress:progress done:done waited:0];
		});
	});
}

// Main: one batch starting at `from`, after any running index build has finished.
- (void)pb_deleteWork:(NSArray *)work from:(NSUInteger)from deleted:(NSMutableArray *)deleted
             progress:(void (^)(NSUInteger, NSUInteger))progress done:(void (^)(NSString *))done waited:(double)waited {
	__weak PBLibrary *ws = self;
	if (_build) {
		if (waited >= kPBDeleteBuildWait) {
			[self pb_deleteEnded];
			done(@"The iPhone's photo library is busy. Try again in a moment.");
			return;
		}
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
			[ws pb_deleteWork:work from:from deleted:deleted progress:progress done:done waited:waited + 0.25];
		});
		return;
	}
	if (from >= work.count) {
		[self pb_deleteEnded];
		done(deleted.count < work.count ? @"Some items couldn't be deleted." : nil);
		return;
	}
	if (PBAtomicRead(&_paused) || PBAtomicRead(&_inBackground)) {
		// no Photos write may be open when iOS suspends the app (0xdead10cc): stop between batches
		[self pb_deleteEnded];
		done(@"PhotoBeam stopped deleting because it left the screen.");
		return;
	}
	NSArray *slice = [work subarrayWithRange:NSMakeRange(from, MIN(kPBDeleteBatch, work.count - from))];
	NSMutableArray *batchList = [NSMutableArray arrayWithCapacity:slice.count];
	NSMutableArray *batchIds = [NSMutableArray arrayWithCapacity:slice.count];
	pthread_mutex_lock(&_lock);
	for (NSArray *w in slice) {
		if ([_inUse countForObject:w[0]]) continue;     // opened for a transfer since the delete began: kept
		[_beingDeleted addObject:w[0]];
		[batchList addObject:w];
		[batchIds addObject:w[0]];
	}
	pthread_mutex_unlock(&_lock);
	NSArray *batch = batchList;
	id pl = _pl;
	NSMutableArray *gone = [NSMutableArray array];          // written on the Photos queue, read after the completion
	void (^transaction)(void) = [^{
		@autoreleasepool {
			for (NSArray *w in batch) {
				@autoreleasepool {
					@try {
						id m = PBCall1(pl, @"photoFromAssetURL:", w[1]);
						if (!m) continue;
						long long del = 1, type = -1;
						if (!PBCallInt(m, @"isDeleted", &del) || del) continue;
						if (!PBCallInt(m, @"savedAssetTypeValue", &type) || type != 3) continue;
						id dir = [m valueForKey:@"directory"], uuid = [m valueForKey:@"uuid"];
						if (![dir isKindOfClass:[NSString class]] || ![(NSString *)dir hasPrefix:@"DCIM/"]) continue;
						if (![uuid isKindOfClass:[NSString class]] ||
						    [(NSString *)uuid caseInsensitiveCompare:w[0]] != NSOrderedSame) continue;
						((void (*)(id, SEL))objc_msgSend)(m, NSSelectorFromString(@"delete"));
						[gone addObject:w[0]];
					} @catch (NSException *x) {
						PBLogE(@"library: a delete check threw (%@)", x.name);
					}
				}
			}
		}
	} copy];
	__block BOOL answered = NO, txEnded = NO;
	void (^next)(BOOL) = [^(BOOL ok) {
		PBLibrary *s = ws;
		if (answered || !s) return;
		answered = YES;
		if (!ok) {
			// unknown outcome: stop here. _deleting stays set until the transaction really ends (its completion):
			// a build before then would wait on the Photos queue on main
			done(@"The iPhone's photo library didn't answer.");
			return;
		}
		[deleted addObjectsFromArray:gone];
		NSUInteger n = from + slice.count;
		if (progress) progress(n, work.count);
		[s pb_deleteWork:work from:n deleted:deleted progress:progress done:done waited:0];
	} copy];
	void (^completionHandler)(void) = [^{
		dispatch_async(dispatch_get_main_queue(), ^{
			txEnded = YES;
			[ws releaseDeletingIds:batchIds];
			if (answered) {
				[ws pb_deleteEnded];        // a late answer after the timeout: Photos is free again
				return;
			}
			next(YES);
		});
	} copy];
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kPBDeleteTxWait * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		if (!txEnded && !answered) {
			PBLogE(@"library: a delete transaction did not answer in %.0f s", kPBDeleteTxWait);
			next(NO);
		}
	});
	if (!batch.count) {
		answered = YES;
		[self pb_deleteWork:work from:from + slice.count deleted:deleted progress:progress done:done waited:0];
		return;
	}
	@try {
		((void (*)(id, SEL, id, id))objc_msgSend)(pl, NSSelectorFromString(@"performTransaction:completionHandler:"),
		                                          transaction, completionHandler);
	} @catch (NSException *x) {
		PBLogE(@"library: the delete transaction threw (%@)", x.name);
		[self releaseDeletingIds:batchIds];
		answered = YES;
		[self pb_deleteEnded];
		done(@"The iPhone's photo library refused the delete.");
	}
}

- (void)releaseDeletingIds:(NSArray *)ids {
	pthread_mutex_lock(&_lock);
	for (NSString *i in ids) [_beingDeleted removeObject:i];
	pthread_mutex_unlock(&_lock);
}

// Main: no delete transaction is open any more; the index catches up.
- (void)pb_deleteEnded {
	if (!_deleting) return;
	_deleting = NO;
	__sync_lock_test_and_set(&_deletingFlag, 0);
	BOOL owed = _buildAfterDelete;
	_buildAfterDelete = NO;
	PBLog(@"library: delete over%@", owed ? @", building the index" : @"");
	[self pb_scheduleBuildAfter:owed ? 0.1 : kPBCoalesce];
	[self pb_updateBackgroundTask];
}

@end
