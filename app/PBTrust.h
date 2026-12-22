// PBTrust.h: which computers may use the portal, and pairing requests. Trusted computers are stored in
// /var/mobile/Library/PhotoBeam/Trusted.plist (written atomically, 0600). The file is re-read when its
// modification time changes (checked at most once per second), so a test tool can add a token.
#import <Foundation/Foundation.h>

extern NSString *const PBTrustApprovalNeededNotification;   // main; userInfo @{@"request": PBPairRequest}
extern NSString *const PBTrustChangedNotification;          // main; the trusted list or a lastSeen changed

@interface PBComputer : NSObject
@property (nonatomic, readonly, copy) NSString *token;      // 64 lowercase hex
@property (nonatomic, readonly, copy) NSString *name;       // "Chrome on Windows"
@property (nonatomic, readonly, copy) NSString *ip;         // last address it came from
@property (nonatomic, readonly, strong) NSDate *firstSeen;
@property (nonatomic, readonly, strong) NSDate *lastSeen;
@end

@interface PBPairRequest : NSObject
@property (nonatomic, readonly, copy) NSString *requestId;  // 16 lowercase hex
@property (nonatomic, readonly, copy) NSString *code;       // 4 decimal digits ("0412"): the page and the alert show it
@property (nonatomic, readonly, copy) NSString *name;       // what the alert shows
@property (nonatomic, readonly, copy) NSString *ip;
@property (nonatomic, readonly, strong) NSDate *created;
@end

@interface PBTrust : NSObject
+ (instancetype)shared;

// Any thread. The trusted computer for a cookie token (constant-time compare), or nil. Updates lastSeen/ip
// (persisted lazily, at most every 30 s).
- (PBComputer *)computerForToken:(NSString *)token ip:(NSString *)ip;

// Any thread. Creates a pending request (max 3 pending; returns nil when full) and posts
// PBTrustApprovalNeededNotification on main. Requests expire 120 s after creation. One per address: while `ip`
// has a request waiting, that one is returned (no new alert), and for 120 s after "Don't Allow" the denied one is.
// A new request gets a random 4-digit code; a returned one keeps its code.
- (PBPairRequest *)requestApprovalWithName:(NSString *)name ip:(NSString *)ip;

// Any thread. Blocks up to `timeout` seconds while the request is pending. Returns @"pending", @"allowed",
// @"denied" or @"expired" (also for unknown ids). When it returns @"allowed" within 60 s of the answer (and the
// computer is still trusted), *newToken is set to the new computer's token (the caller sets the cookie; only the
// asking address may poll); otherwise *newToken is nil.
- (NSString *)waitForRequest:(NSString *)requestId timeout:(NSTimeInterval)timeout newToken:(NSString **)newToken;

// Main thread: the person answered the alert.
- (void)resolveRequest:(NSString *)requestId allowed:(BOOL)allowed;

// Main thread: pending requests not yet shown or answered (for showing alerts after returning to foreground).
- (NSArray *)pendingRequests;   // of PBPairRequest, oldest first

// Main thread: the trusted list for Settings, newest lastSeen first.
- (NSArray *)trustedComputers;  // of PBComputer
- (void)forgetComputer:(NSString *)token;
- (void)forgetAll;
@end
