#import "PBAppDelegate.h"
#import "PBMainViewController.h"
#import "PBLibrary.h"
#import "PBNetwork.h"
#import "PBServer.h"
#import "PBSettings.h"
#import "PBTrust.h"
#import "PBDeletes.h"
#import "PBLog.h"
#import "PBCert.h"

// iOS 6 gives a backgrounded app about 10 minutes. Sharing stops a little before the end, and the task ends a
// moment after that, so no connection thread is inside the Photos store (Photos.sqlite, outside any container)
// when iOS suspends the app: a lock held at suspension gets the app killed (0xdead10cc). The expiration handler is only the last resort.
#define PB_BG_STOP_REMAINING_S 30.0
#define PB_BG_GRACE_S 3.0
#define PB_BG_CHECK_S 5.0

@implementation PBAppDelegate {
	PBMainViewController *_main;
	UIBackgroundTaskIdentifier _bgTask;
	NSTimer *_bgTimer;
	BOOL _stoppedForBackground;
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
	_bgTask = UIBackgroundTaskInvalid;
	NSString *version = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
	PBLog(@"launch, version %@", version ?: @"?");

	[PBCert claimForThisDevice];   // before anything reads the secure address's files or the paired phones
	self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
	self.window.backgroundColor = [UIColor blackColor];
	_main = [[PBMainViewController alloc] init];   // becomes the server delegate before the server starts
	self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:_main];
	[self.window makeKeyAndVisible];

	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	[nc addObserver:self selector:@selector(updateIdleTimer) name:PBSettingsChangedNotification object:nil];
	[nc addObserver:self selector:@selector(updateIdleTimer) name:PBMainServerStateNotification object:nil];
	[nc addObserver:self selector:@selector(approvalNeeded:) name:PBTrustApprovalNeededNotification object:nil];
	[nc addObserver:self selector:@selector(deleteNeeded:) name:PBDeleteApprovalNeededNotification object:nil];

	[[PBLibrary shared] start];
	[[PBNetwork shared] start];
	if ([PBSettings sharingOn]) [[PBServer shared] start];

	[self clearNotifications];
	[self updateIdleTimer];
	return YES;
}

#pragma mark - Idle timer

- (void)updateIdleTimer {
	PBServerState st = [PBServer shared].state;
	BOOL keep = [PBSettings keepScreenOn] && (st == PBServerStateOn || st == PBServerStateStarting);
	UIApplication *app = [UIApplication sharedApplication];
	if (app.idleTimerDisabled != keep) app.idleTimerDisabled = keep;
}

#pragma mark - Notifications

- (void)postNotification:(NSString *)body userInfo:(NSDictionary *)info {
	UILocalNotification *n = [[UILocalNotification alloc] init];
	n.alertBody = body;
	n.soundName = UILocalNotificationDefaultSoundName;
	n.userInfo = info;
	[[UIApplication sharedApplication] presentLocalNotificationNow:n];
}

// Removes PhotoBeam's banners from Notification Center once the app is open again (they are stale by then).
- (void)clearNotifications {
	UIApplication *app = [UIApplication sharedApplication];
	[app cancelAllLocalNotifications];
	app.applicationIconBadgeNumber = 1;   // iOS 6 clears the app's Notification Center rows on a change to 0
	app.applicationIconBadgeNumber = 0;
}

// In the background the alert can't be seen, so a banner says who is asking. The main screen shows the alert
// itself when the app is active again (if the request hasn't expired by then).
- (void)approvalNeeded:(NSNotification *)note {
	if ([UIApplication sharedApplication].applicationState != UIApplicationStateBackground) return;
	PBPairRequest *r = note.userInfo[@"request"];
	if (![r isKindOfClass:[PBPairRequest class]]) return;
	NSString *name = r.name.length ? r.name : @"A device";
	PBLog(@"pairing request while in the background, notification posted");
	NSString *body = r.code.length
		? [NSString stringWithFormat:@"%@ wants to see your photos (code %@). Open PhotoBeam to allow it.", name, r.code]
		: [NSString stringWithFormat:@"%@ wants to see your photos. Open PhotoBeam to allow it.", name];
	[self postNotification:body
		userInfo:r.requestId.length ? @{ @"request": r.requestId } : nil];
}

- (void)deleteNeeded:(NSNotification *)note {
	if ([UIApplication sharedApplication].applicationState != UIApplicationStateBackground) return;
	PBDeleteRequest *r = note.userInfo[@"request"];
	if (![r isKindOfClass:[PBDeleteRequest class]]) return;
	NSString *name = r.computer.length ? r.computer : @"A device";
	NSUInteger n = r.itemIds.count;
	PBLog(@"delete request while in the background, notification posted");
	[self postNotification:[NSString stringWithFormat:@"%@ wants to delete %lu %@. Open PhotoBeam to answer.", name,
	                        (unsigned long)n, n == 1 ? @"item" : @"items"]
	              userInfo:r.requestId.length ? @{ @"delete": r.requestId } : nil];
}

- (void)application:(UIApplication *)application didReceiveLocalNotification:(UILocalNotification *)notification {
	// Nothing to do: becoming active shows any pending pairing alert, and sharing restarts in willEnterForeground.
}

#pragma mark - Background (DESIGN 4.3)

- (void)beginBackgroundTask {
	if (_bgTask != UIBackgroundTaskInvalid) return;
	__weak PBAppDelegate *ws = self;
	_bgTask = [[UIApplication sharedApplication] beginBackgroundTaskWithExpirationHandler:^{
		[ws backgroundExpired];
	}];
	PBLog(@"background task %@", _bgTask != UIBackgroundTaskInvalid ? @"begun, still sharing" : @"refused");
}

- (void)endBackgroundTask {
	[NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(endBackgroundTask) object:nil];
	if (_bgTask == UIBackgroundTaskInvalid) return;
	UIBackgroundTaskIdentifier t = _bgTask;
	_bgTask = UIBackgroundTaskInvalid;
	PBLog(@"background task ended");
	PBLogFlush();
	[[UIApplication sharedApplication] endBackgroundTask:t];
}

- (void)stopBackgroundTimer {
	[_bgTimer invalidate];
	_bgTimer = nil;
}

- (void)backgroundTimerFired {
	if (_stoppedForBackground) return;
	NSTimeInterval left = [UIApplication sharedApplication].backgroundTimeRemaining;
	if (left < PB_BG_STOP_REMAINING_S) [self stopSharingForBackground];
}

// Background time is almost over: stop serving (the switch stays on, so sharing resumes on return), tell the
// person, and end the task after a short grace period.
- (void)stopSharingForBackground {
	if (_stoppedForBackground) return;
	_stoppedForBackground = YES;
	[self stopBackgroundTimer];
	PBLog(@"background time almost over, sharing stopped");
	[[PBServer shared] stop];
	[self postNotification:@"PhotoBeam stopped sharing. Open it again to keep going." userInfo:nil];
	[self performSelector:@selector(endBackgroundTask) withObject:nil afterDelay:PB_BG_GRACE_S];
}

- (void)backgroundExpired {
	[self stopSharingForBackground];
	[self endBackgroundTask];
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
	PBLogFlush();
	_stoppedForBackground = NO;
	if ([PBServer shared].state == PBServerStateOff) return;   // nothing to keep alive
	[self beginBackgroundTask];
	if (_bgTask == UIBackgroundTaskInvalid) {
		[[PBServer shared] stop];
		return;
	}
	[self stopBackgroundTimer];
	_bgTimer = [NSTimer scheduledTimerWithTimeInterval:PB_BG_CHECK_S target:self
		selector:@selector(backgroundTimerFired) userInfo:nil repeats:YES];
}

- (void)applicationWillEnterForeground:(UIApplication *)application {
	[self stopBackgroundTimer];
	[self endBackgroundTask];
	_stoppedForBackground = NO;
	[self clearNotifications];
	if ([PBSettings sharingOn]) [[PBServer shared] start];   // idempotent
	[self updateIdleTimer];
}

- (void)applicationDidBecomeActive:(UIApplication *)application {
	[self updateIdleTimer];
}

- (void)applicationWillTerminate:(UIApplication *)application {
	[[PBServer shared] stop];
	PBLog(@"terminate");
	PBLogFlush();
}

@end
