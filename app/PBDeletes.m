// PBDeletes.m: see PBDeletes.h. Requests live in memory only (a relaunch forgets them; the page then hears
// "expired"). _lock guards everything below it and is never held around a call out; _cond is broadcast on every
// change so long polls wake up.
#import "PBDeletes.h"
#import "PBLibrary.h"
#import "PBSettings.h"
#import "PBLog.h"
#include <pthread.h>
#include <stdlib.h>
#include <sys/time.h>

NSString *const PBDeleteApprovalNeededNotification = @"PBDeleteApprovalNeededNotification";

static const NSTimeInterval kPBDeleteAskLifetime = 120;   // unanswered requests expire (the alert goes too)
static const NSTimeInterval kPBDeleteKeep = 600;          // answers stay readable this long
static const NSUInteger kPBDeleteMaxIds = 5000;

typedef NS_ENUM(NSInteger, PBDeleteState) {
	PBDeleteStatePending = 0,
	PBDeleteStateDeleting,
	PBDeleteStateDone,
	PBDeleteStateDenied,
	PBDeleteStateExpired
};

static double PBDelNow(void) {
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

@interface PBDeleteRequest () {
@public
	PBDeleteState _state;
	double _createdAt, _endedAt;
	NSUInteger _done, _total, _failed;
	NSArray *_deleted;
	NSString *_error;
	unsigned _serial;               // bumped on every change (long polls return when it moves)
}
- (instancetype)initWithIds:(NSArray *)ids computer:(NSString *)computer ip:(NSString *)ip
                     photos:(NSUInteger)photos videos:(NSUInteger)videos;
@end

@implementation PBDeleteRequest

- (instancetype)initWithIds:(NSArray *)ids computer:(NSString *)computer ip:(NSString *)ip
                     photos:(NSUInteger)photos videos:(NSUInteger)videos {
	if ((self = [super init])) {
		uint8_t r[8];
		arc4random_buf(r, sizeof r);
		NSMutableString *h = [NSMutableString stringWithCapacity:16];
		for (int i = 0; i < 8; i++) [h appendFormat:@"%02x", r[i]];
		_requestId = [h copy];
		_computer = computer.length > 40 ? [computer substringToIndex:40] : [computer copy];
		_ip = [ip copy];
		_itemIds = [ids copy];
		_photos = photos;
		_videos = videos;
		_createdAt = PBDelNow();
		_created = [NSDate dateWithTimeIntervalSince1970:_createdAt];
		_total = ids.count;
	}
	return self;
}

@end

@implementation PBDeletes {
	pthread_mutex_t _lock;
	pthread_cond_t _cond;
	NSMutableDictionary *_requests;   // id -> PBDeleteRequest
}

+ (instancetype)shared {
	static PBDeletes *s;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		s = [[PBDeletes alloc] init];
	});
	return s;
}

- (instancetype)init {
	if ((self = [super init])) {
		pthread_mutex_init(&_lock, NULL);
		pthread_cond_init(&_cond, NULL);
		_requests = [NSMutableDictionary dictionary];
	}
	return self;
}

// _lock held: expire unanswered requests, forget old answers.
- (void)pb_sweep:(double)now {
	BOOL changed = NO;
	for (NSString *rid in [_requests allKeys]) {
		PBDeleteRequest *r = _requests[rid];
		if (r->_state == PBDeleteStatePending && now - r->_createdAt >= kPBDeleteAskLifetime) {
			r->_state = PBDeleteStateExpired;
			r->_endedAt = now;
			r->_serial++;
			changed = YES;
		}
		BOOL over = r->_state != PBDeleteStatePending && r->_state != PBDeleteStateDeleting;
		if (over && now - r->_endedAt >= kPBDeleteKeep) [_requests removeObjectForKey:rid];
	}
	if (changed) pthread_cond_broadcast(&_cond);
}

- (PBDeleteRequest *)requestDeleteOf:(NSArray *)ids computer:(NSString *)computer ip:(NSString *)ip
                             skipped:(NSUInteger *)skipped status:(int *)status error:(NSString **)error {
	if (skipped) *skipped = 0;
	if (![PBSettings allowDeleting]) {
		if (status) *status = 403;
		if (error) *error = @"Deleting is turned off on the iPhone.";
		return nil;
	}
	if (ids.count > kPBDeleteMaxIds) {
		if (status) *status = 400;
		if (error) *error = @"That's too many items at once. Delete up to 5,000 at a time.";
		return nil;
	}
	PBLibrary *lib = [PBLibrary shared];
	if (![lib waitUntilReady:5] || ![lib deleteSupported]) {
		if (status) *status = 503;
		if (error) *error = [lib waitUntilReady:0] ? @"This iPhone can't delete photos from PhotoBeam."
		                                         : @"The iPhone's photo library isn't ready yet. Try again in a moment.";
		return nil;
	}
	if ([lib isDeleting]) {
		if (status) *status = 409;
		if (error) *error = @"The iPhone is already handling a delete. Try again in a moment.";
		return nil;
	}
	NSArray *roll = [lib cameraRollIdsAmong:ids];
	if (skipped) *skipped = ids.count - roll.count;
	if (!roll.count) {
		if (status) *status = 400;
		if (error) *error = @"Only Camera Roll items can be deleted.";
		return nil;
	}
	NSUInteger photos = 0, videos = 0;
	for (NSString *iid in roll) {
		if ([lib itemWithId:iid].isVideo)
			videos++;
		else
			photos++;
	}
	PBDeleteRequest *r = nil;
	pthread_mutex_lock(&_lock);
	[self pb_sweep:PBDelNow()];
	BOOL busy = NO;
	for (PBDeleteRequest *o in [_requests allValues]) {
		if (o->_state == PBDeleteStatePending || o->_state == PBDeleteStateDeleting) busy = YES;
	}
	if (!busy) {
		r = [[PBDeleteRequest alloc] initWithIds:roll computer:computer ?: @"A device" ip:ip photos:photos videos:videos];
		_requests[r.requestId] = r;
	}
	pthread_mutex_unlock(&_lock);
	if (!r) {
		if (status) *status = 409;
		if (error) *error = @"The iPhone is already handling a delete. Try again in a moment.";
		return nil;
	}
	PBLog(@"deletes: %@ asks to delete %lu photos and %lu videos", ip, (unsigned long)photos, (unsigned long)videos);
	dispatch_async(dispatch_get_main_queue(), ^{
		[[NSNotificationCenter defaultCenter] postNotificationName:PBDeleteApprovalNeededNotification object:self
		                                                  userInfo:@{ @"request": r }];
	});
	return r;
}

// _lock held.
static NSDictionary *PBDeleteAnswer(PBDeleteRequest *r) {
	switch (r ? r->_state : PBDeleteStateExpired) {
	case PBDeleteStatePending: return @{ @"state": @"pending" };
	case PBDeleteStateDeleting: return @{ @"state": @"deleting", @"done": @(r->_done), @"total": @(r->_total) };
	case PBDeleteStateDone: {
		NSMutableDictionary *o = [NSMutableDictionary dictionaryWithDictionary:@{
			@"state": @"done", @"deleted": r->_deleted ?: @[], @"failed": @(r->_failed) }];
		if (r->_error.length) o[@"error"] = r->_error;
		return o;
	}
	case PBDeleteStateDenied: return @{ @"state": @"denied" };
	default: return @{ @"state": @"expired" };
	}
}

- (NSDictionary *)waitForRequest:(NSString *)requestId ip:(NSString *)ip timeout:(NSTimeInterval)timeout {
	pthread_mutex_lock(&_lock);
	double now = PBDelNow(), deadline = now + (timeout > 0 ? timeout : 0);
	[self pb_sweep:now];
	PBDeleteRequest *r = requestId ? _requests[requestId] : nil;
	if (r && (!ip || ![r.ip isEqualToString:ip])) r = nil;    // only the asker hears the answer
	if (r) {
		unsigned serial = r->_serial;
		while (r->_serial == serial && (r->_state == PBDeleteStatePending || r->_state == PBDeleteStateDeleting)) {
			now = PBDelNow();
			if (now >= deadline) break;
			double until = deadline;
			if (r->_state == PBDeleteStatePending && r->_createdAt + kPBDeleteAskLifetime < until)
				until = r->_createdAt + kPBDeleteAskLifetime + 0.01;
			struct timespec ts;
			ts.tv_sec = (time_t)until;
			ts.tv_nsec = (long)((until - (double)ts.tv_sec) * 1e9);
			pthread_cond_timedwait(&_cond, &_lock, &ts);
			[self pb_sweep:PBDelNow()];
		}
	}
	NSDictionary *answer = PBDeleteAnswer(r);
	pthread_mutex_unlock(&_lock);
	return answer;
}

- (void)pb_update:(PBDeleteRequest *)r with:(void (^)(void))change {
	pthread_mutex_lock(&_lock);
	change();
	r->_serial++;
	pthread_cond_broadcast(&_cond);
	pthread_mutex_unlock(&_lock);
}

- (void)resolveRequest:(NSString *)requestId allowed:(BOOL)allowed {
	NSParameterAssert([NSThread isMainThread]);
	BOOL go = allowed && [PBSettings allowDeleting];     // the switch may have gone off while the alert was up
	// check and change in one hold, so a sweep can't expire it in between (the page would stop listening)
	pthread_mutex_lock(&_lock);
	[self pb_sweep:PBDelNow()];
	PBDeleteRequest *r = requestId ? _requests[requestId] : nil;
	BOOL ok = r && r->_state == PBDeleteStatePending;
	if (ok) {
		r->_state = go ? PBDeleteStateDeleting : PBDeleteStateDenied;
		r->_done = 0;
		if (!go) r->_endedAt = PBDelNow();
		r->_serial++;
		pthread_cond_broadcast(&_cond);
	}
	pthread_mutex_unlock(&_lock);
	if (!ok) return;    // expired meanwhile
	if (!go) {
		PBLog(@"deletes: refused on the iPhone%@", allowed ? @" (deleting was turned off)" : @"");
		return;
	}
	PBLog(@"deletes: allowed on the iPhone, deleting %lu", (unsigned long)r.itemIds.count);
	[[PBLibrary shared] deleteItemIds:r.itemIds progress:^(NSUInteger done, NSUInteger total) {
		[self pb_update:r with:^{
			r->_done = done;
			r->_total = total;
		}];
	} completion:^(NSArray *deleted, NSUInteger failed, NSString *error) {
		[self pb_update:r with:^{
			r->_state = PBDeleteStateDone;
			r->_deleted = [deleted copy];
			r->_failed = failed;
			r->_error = [error copy];
			r->_done = r->_total;
			r->_endedAt = PBDelNow();
		}];
	}];
}

- (NSArray *)pendingRequests {
	pthread_mutex_lock(&_lock);
	[self pb_sweep:PBDelNow()];
	NSMutableArray *out = [NSMutableArray array];
	for (PBDeleteRequest *r in [_requests allValues]) {
		if (r->_state == PBDeleteStatePending) [out addObject:r];
	}
	pthread_mutex_unlock(&_lock);
	[out sortUsingComparator:^NSComparisonResult(PBDeleteRequest *a, PBDeleteRequest *b) {
		return [a.created compare:b.created];
	}];
	return out;
}

@end
