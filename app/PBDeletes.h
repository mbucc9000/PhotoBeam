// PBDeletes.h: "Delete from iPhone" requests from the portal (DESIGN.md sections 3 and 4.6). A computer asks, the
// iPhone shows an alert, and only a tap on Delete there runs the delete (PBLibrary). One request at a time.
#import <Foundation/Foundation.h>

extern NSString *const PBDeleteApprovalNeededNotification;   // main; userInfo @{@"request": PBDeleteRequest}

@interface PBDeleteRequest : NSObject
@property (nonatomic, readonly, copy) NSString *requestId;  // 16 lowercase hex
@property (nonatomic, readonly, copy) NSString *computer;   // "Chrome on Windows"
@property (nonatomic, readonly, copy) NSString *ip;
@property (nonatomic, readonly, copy) NSArray *itemIds;     // Camera Roll items only
@property (nonatomic, readonly) NSUInteger photos;
@property (nonatomic, readonly) NSUInteger videos;
@property (nonatomic, readonly, strong) NSDate *created;
@end

@interface PBDeletes : NSObject
+ (instancetype)shared;

// Any thread. A new request for the Camera Roll items among `ids` (the rest are counted in *skipped), and
// PBDeleteApprovalNeededNotification on main. nil with *status (HTTP) and *error (a sentence for people) when it
// can't be made: deleting off (403), no Camera Roll items (400), another request waiting or running (409).
- (PBDeleteRequest *)requestDeleteOf:(NSArray *)ids computer:(NSString *)computer ip:(NSString *)ip
                             skipped:(NSUInteger *)skipped status:(int *)status error:(NSString **)error;

// Any thread. Blocks up to `timeout` while the request's answer stays the same as when called, then returns it:
// @{@"state": @"pending"} / @{@"state": @"deleting", @"done": n, @"total": n} / @{@"state": @"done",
// @"deleted": [ids], @"failed": n, @"error"?: s} / @{@"state": @"denied"} / @{@"state": @"expired"} (also for
// unknown ids and any address but the one that asked). Pending requests expire 120 s after they were made.
- (NSDictionary *)waitForRequest:(NSString *)requestId ip:(NSString *)ip timeout:(NSTimeInterval)timeout;

// Main: the person answered the alert. Allowed starts the delete.
- (void)resolveRequest:(NSString *)requestId allowed:(BOOL)allowed;

// Main: requests still waiting for an answer (for alerts after returning to the foreground), oldest first.
- (NSArray *)pendingRequests;
@end
