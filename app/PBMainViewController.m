#import "PBMainViewController.h"
#import "PBSettingsViewController.h"
#import "PBServer.h"
#import "PBLibrary.h"
#import "PBNetwork.h"
#import "PBSettings.h"
#import "PBTrust.h"
#import "PBDeletes.h"
#import "PBLog.h"
#import "PBSound.h"
#import <QuartzCore/QuartzCore.h>

NSString *const PBMainServerStateNotification = @"PBMainServerStateNotification";

static const NSTimeInterval kPBAskLifetime = 120.0;    // PBTrust and PBDeletes expire requests after this
static const NSTimeInterval kPBActivityHold = 1.5;     // "Sending ..." stays this long after bytes stop
static const NSUInteger kPBRecentRows = 50;

enum { kSecSharing, kSecRecent, kSecCount };

#pragma mark - Formatting

static BOOL PBSame(NSString *a, NSString *b) {
	return a == b || [a isEqualToString:b];
}

// "512 B", "2.3 MB", "141 MB": one decimal under 10, binary units like the Finder and Explorer of the day.
static NSString *PBSizeString(long long bytes) {
	if (bytes < 1024) return [NSString stringWithFormat:@"%lld B", bytes < 0 ? 0LL : bytes];
	static const char *units[] = { "KB", "MB", "GB", "TB" };
	double v = (double)bytes / 1024.0;
	int u = 0;
	while (v >= 1023.95 && u < 3) {
		v /= 1024.0;
		u++;
	}
	if (v < 9.95) return [NSString stringWithFormat:@"%.1f %s", v, units[u]];
	return [NSString stringWithFormat:@"%.0f %s", v, units[u]];
}

static NSDateFormatter *PBFormatter(NSString *template) {
	NSDateFormatter *f = [[NSDateFormatter alloc] init];
	if ([template isEqualToString:@"time"]) {
		f.dateStyle = NSDateFormatterNoStyle;
		f.timeStyle = NSDateFormatterShortStyle;
	} else {
		f.dateFormat = [NSDateFormatter dateFormatFromTemplate:template options:0 locale:[NSLocale currentLocale]];
	}
	return f;
}

// "3:42 PM" today, "Dec 3, 3:42 PM" earlier this year, "Dec 3, 2025, 3:42 PM" before that. Main thread only.
static NSString *PBWhenString(NSDate *date) {
	static NSDateFormatter *timeF, *dayF, *yearF;
	if (!timeF) {
		timeF = PBFormatter(@"time");
		dayF = PBFormatter(@"MMMd");
		yearF = PBFormatter(@"MMMdy");
	}
	if (!date) return @"";
	NSCalendar *cal = [NSCalendar currentCalendar];
	NSUInteger flags = NSYearCalendarUnit | NSMonthCalendarUnit | NSDayCalendarUnit;
	NSDateComponents *a = [cal components:flags fromDate:date];
	NSDateComponents *b = [cal components:flags fromDate:[NSDate date]];
	NSString *time = [timeF stringFromDate:date];
	if (a.year == b.year && a.month == b.month && a.day == b.day) return time;
	NSDateFormatter *f = a.year == b.year ? dayF : yearF;
	return [NSString stringWithFormat:@"%@, %@", [f stringFromDate:date], time];
}

static NSString *PBCountString(NSUInteger n, NSString *one, NSString *many) {
	return [NSString stringWithFormat:@"%lu %@", (unsigned long)n, n == 1 ? one : many];
}

// iOS 6 grouped-table text colors (section headers and footers).
static UIColor *PBGroupTextColor(void) {
	return [UIColor colorWithRed:0.30 green:0.34 blue:0.42 alpha:1];
}

// A small round badge with an arrow: up (sent to a computer, blue) or down (added from one, green).
static UIImage *PBArrowBadge(BOOL incoming) {
	static UIImage *cache[2];
	if (cache[incoming ? 1 : 0]) return cache[incoming ? 1 : 0];
	CGSize s = CGSizeMake(29, 29);
	UIGraphicsBeginImageContextWithOptions(s, NO, 0);
	CGContextRef c = UIGraphicsGetCurrentContext();
	UIColor *fill = incoming ? [UIColor colorWithRed:0.30 green:0.64 blue:0.35 alpha:1]
	                         : [UIColor colorWithRed:0.25 green:0.48 blue:0.83 alpha:1];
	CGRect r = CGRectMake(2.5, 2.5, 24, 24);
	CGContextSetFillColorWithColor(c, fill.CGColor);
	CGContextFillEllipseInRect(c, r);
	CGContextSetStrokeColorWithColor(c, [UIColor colorWithWhite:0 alpha:0.15].CGColor);
	CGContextSetLineWidth(c, 1);
	CGContextStrokeEllipseInRect(c, r);
	CGContextSetStrokeColorWithColor(c, [UIColor whiteColor].CGColor);
	CGContextSetLineWidth(c, 2.2);
	CGContextSetLineCap(c, kCGLineCapRound);
	CGContextSetLineJoin(c, kCGLineJoinRound);
	CGFloat cx = 14.5, top = 8.5, bottom = 20.5;
	CGFloat tip = incoming ? bottom : top, tail = incoming ? top : bottom, wing = incoming ? -5 : 5;
	CGContextMoveToPoint(c, cx, tail);
	CGContextAddLineToPoint(c, cx, tip);
	CGContextMoveToPoint(c, cx - 5, tip + wing);
	CGContextAddLineToPoint(c, cx, tip);
	CGContextAddLineToPoint(c, cx + 5, tip + wing);
	CGContextStrokePath(c);
	UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
	UIGraphicsEndImageContext();
	cache[incoming ? 1 : 0] = img;
	return img;
}

#pragma mark - The address card

// The card at the top: a status dot and a caption, the address in big type, one line under it. Tap copies.
@interface PBAddressCard : UIView
@property (nonatomic, readonly) UILabel *caption, *address, *detail;
@property (nonatomic, readonly) UIView *dot;
@end

@implementation PBAddressCard

- (instancetype)initWithFrame:(CGRect)frame {
	if ((self = [super initWithFrame:frame])) {
		self.backgroundColor = [UIColor whiteColor];
		self.layer.cornerRadius = 10;
		self.layer.borderWidth = 1;
		self.layer.borderColor = [UIColor colorWithWhite:0 alpha:0.18].CGColor;
		self.layer.shadowColor = [UIColor whiteColor].CGColor;     // the iOS 6 grouped cell's light lower edge
		self.layer.shadowOffset = CGSizeMake(0, 1);
		self.layer.shadowOpacity = 1;
		self.layer.shadowRadius = 0;

		_dot = [[UIView alloc] initWithFrame:CGRectMake(16, 19, 9, 9)];
		_dot.layer.cornerRadius = 4.5;
		[self addSubview:_dot];

		_caption = [[UILabel alloc] init];
		_caption.font = [UIFont boldSystemFontOfSize:13];
		_caption.textColor = PBGroupTextColor();
		_caption.backgroundColor = [UIColor clearColor];
		[self addSubview:_caption];

		_address = [[UILabel alloc] init];
		_address.font = [UIFont boldSystemFontOfSize:25];
		_address.textColor = [UIColor colorWithRed:0.13 green:0.16 blue:0.24 alpha:1];
		_address.backgroundColor = [UIColor clearColor];
		_address.adjustsFontSizeToFitWidth = YES;
		_address.minimumScaleFactor = 0.6;
		[self addSubview:_address];

		_detail = [[UILabel alloc] init];
		_detail.font = [UIFont systemFontOfSize:14];
		_detail.textColor = [UIColor grayColor];
		_detail.backgroundColor = [UIColor clearColor];
		_detail.adjustsFontSizeToFitWidth = YES;
		_detail.minimumScaleFactor = 0.75;
		[self addSubview:_detail];

		self.isAccessibilityElement = YES;
		self.accessibilityHint = @"Double tap to copy the address.";
	}
	return self;
}

- (void)layoutSubviews {
	[super layoutSubviews];
	CGFloat w = self.bounds.size.width;
	_caption.frame = CGRectMake(32, 14, w - 32 - 14, 18);
	_address.frame = CGRectMake(15, 38, w - 30, 34);
	_detail.frame = CGRectMake(15, 76, w - 30, 20);
}

- (NSString *)accessibilityLabel {
	return _caption.text;
}

- (NSString *)accessibilityValue {
	NSMutableArray *parts = [NSMutableArray array];
	if (_address.text.length) [parts addObject:_address.text];
	if (_detail.text.length) [parts addObject:_detail.text];
	return [parts componentsJoinedByString:@", "];
}

@end

#pragma mark -

@interface PBMainViewController () <PBServerDelegate, UIAlertViewDelegate>
@end

@implementation PBMainViewController {
	PBAddressCard *_card;
	UISwitch *_switch;
	UIView *_statusFooter;
	UILabel *_statusLabel;
	NSArray *_history;          // of PBTransfer as the table shows them (newest first)

	NSTimer *_timer;            // 2 Hz while the screen is on view and the app is in the foreground
	BOOL _visible;
	BOOL _historyDirty;         // history changed while the table couldn't animate: reload on the way back
	NSString *_activity;        // last "Sending ..." shown, held for kPBActivityHold after bytes stop
	NSDate *_activityUntil;
	BOOL _copied;               // the caption says "Copied" for a moment

	NSMutableArray *_alertQueue;   // of PBPairRequest / PBDeleteRequest not shown yet, oldest first
	NSMutableSet *_seenRequests;   // request ids queued or shown already
	UIAlertView *_alert;
	id _alertRequest;              // nil once answered (or expired) while the alert is still fading out
	NSTimer *_alertTimer;          // dismisses the alert when its request expires
}

- (instancetype)init {
	if ((self = [super initWithStyle:UITableViewStyleGrouped])) {
		self.title = @"PhotoBeam";
		_alertQueue = [NSMutableArray array];
		_seenRequests = [NSMutableSet set];
		_history = [[PBServer shared].history copy] ?: @[];
		[PBServer shared].delegate = self;
		NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
		[nc addObserver:self selector:@selector(approvalNeeded:) name:PBTrustApprovalNeededNotification object:nil];
		[nc addObserver:self selector:@selector(approvalNeeded:) name:PBDeleteApprovalNeededNotification object:nil];
		[nc addObserver:self selector:@selector(settingsChanged) name:PBSettingsChangedNotification object:nil];
		[nc addObserver:self selector:@selector(accessChanged) name:PBLibraryAccessChangedNotification object:nil];
		[nc addObserver:self selector:@selector(appDidBecomeActive)
			name:UIApplicationDidBecomeActiveNotification object:nil];
		[nc addObserver:self selector:@selector(appDidEnterBackground)
			name:UIApplicationDidEnterBackgroundNotification object:nil];
		[nc addObserver:self selector:@selector(appWillEnterForeground)
			name:UIApplicationWillEnterForegroundNotification object:nil];
		[nc addObserver:self selector:@selector(dayChanged)
			name:UIApplicationSignificantTimeChangeNotification object:nil];
	}
	return self;
}

- (void)dealloc {
	[[NSNotificationCenter defaultCenter] removeObserver:self];
	[_timer invalidate];
	[_alertTimer invalidate];
	if ([PBServer shared].delegate == self) [PBServer shared].delegate = nil;
}

#pragma mark - View

- (void)viewDidLoad {
	[super viewDidLoad];
	self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"Settings"
		style:UIBarButtonItemStyleBordered target:self action:@selector(showSettings)];
	self.navigationItem.backBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"PhotoBeam"
		style:UIBarButtonItemStyleBordered target:nil action:NULL];

	UIView *header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, self.view.bounds.size.width, 128)];
	header.backgroundColor = [UIColor clearColor];
	header.autoresizingMask = UIViewAutoresizingFlexibleWidth;
	_card = [[PBAddressCard alloc] initWithFrame:CGRectMake(10, 18, header.bounds.size.width - 20, 106)];
	_card.autoresizingMask = UIViewAutoresizingFlexibleWidth;
	[_card addGestureRecognizer:[[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(cardTapped:)]];
	[header addSubview:_card];
	self.tableView.tableHeaderView = header;

	_switch = [[UISwitch alloc] init];
	_switch.on = [PBSettings sharingOn];
	[_switch addTarget:self action:@selector(toggled:) forControlEvents:UIControlEventValueChanged];

	_statusFooter = [[UIView alloc] initWithFrame:CGRectMake(0, 0, self.view.bounds.size.width, 36)];
	_statusFooter.backgroundColor = [UIColor clearColor];
	_statusLabel = [[UILabel alloc] initWithFrame:CGRectInset(_statusFooter.bounds, 20, 4)];
	_statusLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
	_statusLabel.font = [UIFont systemFontOfSize:15];
	_statusLabel.textColor = PBGroupTextColor();
	_statusLabel.shadowColor = [UIColor whiteColor];
	_statusLabel.shadowOffset = CGSizeMake(0, 1);
	_statusLabel.backgroundColor = [UIColor clearColor];
	_statusLabel.textAlignment = NSTextAlignmentCenter;
	[_statusFooter addSubview:_statusLabel];

	[self refresh];
}

- (void)viewWillAppear:(BOOL)animated {
	[super viewWillAppear:animated];
	_visible = YES;
	if (_historyDirty) [self reloadHistory];
	[self refresh];
	[self startTimer];
}

- (void)viewDidDisappear:(BOOL)animated {
	[super viewDidDisappear:animated];
	_visible = NO;
	[self stopTimer];
}

- (NSUInteger)supportedInterfaceOrientations {
	return UIInterfaceOrientationMaskPortrait;
}

- (BOOL)shouldAutorotate {
	return YES;
}

#pragma mark - Timer and app state

- (void)startTimer {
	if (_timer || !_visible) return;
	if ([UIApplication sharedApplication].applicationState == UIApplicationStateBackground) return;
	_timer = [NSTimer timerWithTimeInterval:0.5 target:self selector:@selector(refresh) userInfo:nil repeats:YES];
	[[NSRunLoop mainRunLoop] addTimer:_timer forMode:NSRunLoopCommonModes];   // keeps running while the list scrolls
}

- (void)stopTimer {
	[_timer invalidate];
	_timer = nil;
}

- (void)appDidEnterBackground {
	[self stopTimer];
}

- (void)appWillEnterForeground {
	if (_visible && _historyDirty) [self reloadHistory];
	[self refresh];
	[self startTimer];
}

- (void)appDidBecomeActive {
	for (PBPairRequest *r in [[PBTrust shared] pendingRequests]) [self enqueueRequest:r];
	for (PBDeleteRequest *r in [[PBDeletes shared] pendingRequests]) [self enqueueRequest:r];
	[self showNextAlert];
	// Inactive -> active (Notification Center, an alert) skips appWillEnterForeground, and while that notification
	// is posted the app still reports UIApplicationStateBackground, so startTimer does nothing there.
	if (_visible && _historyDirty) [self reloadHistory];
	[self refresh];
	[self startTimer];
}

- (void)dayChanged {
	// "3:42 PM" in the list becomes "Dec 3, 3:42 PM" after midnight
	if (_visible && [UIApplication sharedApplication].applicationState != UIApplicationStateBackground)
		[self reloadHistory];
	else
		_historyDirty = YES;
}

- (void)settingsChanged {
	BOOL on = [PBSettings sharingOn];
	if (_switch.isOn != on) [_switch setOn:on animated:_visible];
}

- (void)accessChanged {
	[self refresh];
}

#pragma mark - Showing the server state

- (void)refresh {
	if (!self.isViewLoaded) return;
	PBServer *s = [PBServer shared];
	PBServerState st = s.state;
	NSString *caption = nil, *address = nil, *detail = nil;
	UIColor *dot = nil;
	UIColor *green = [UIColor colorWithRed:0.30 green:0.72 blue:0.33 alpha:1];
	UIColor *orange = [UIColor colorWithRed:0.95 green:0.60 blue:0.16 alpha:1];
	UIColor *gray = [UIColor colorWithWhite:0.72 alpha:1];

	switch (st) {
		case PBServerStateOff:
			caption = @"Sharing is off";
			address = @"Off";
			detail = @"Turn on Sharing to start.";
			dot = gray;
			break;
		case PBServerStateStarting:
			caption = @"Starting";
			address = @"...";
			detail = nil;
			dot = gray;
			break;
		case PBServerStateNoWifi:
			caption = @"No Wi-Fi";
			address = @"No Wi-Fi";
			detail = @"Join the same Wi-Fi as your other phone.";
			dot = orange;
			break;
		case PBServerStateFailed:
			caption = @"Not sharing";
			address = @"Can't start";
			detail = s.lastError.length ? s.lastError : @"Sharing couldn't start. Trying again.";
			dot = orange;
			break;
		case PBServerStateOn: {
			caption = @"On your other phone, open";
			address = s.urlString.length ? s.urlString : @"...";
			dot = green;
			NSDate *now = [NSDate date];
			NSString *act = s.busy ? s.activity : nil;
			if (act.length) {
				_activity = [act copy];
				_activityUntil = [now dateByAddingTimeInterval:kPBActivityHold];
			}
			if (_activity && [_activityUntil timeIntervalSinceDate:now] > 0) {
				detail = _activity;
			} else {
				_activity = nil;
				// keep "http://": Chrome and Edge search for a bare "name.local" instead of opening it
				NSString *bonjour = s.bonjourURLString;
				detail = bonjour.length ? [@"or " stringByAppendingString:bonjour] : @"in Safari on the same Wi-Fi";
			}
			break;
		}
	}
	if ((st == PBServerStateOn || st == PBServerStateStarting) && [PBLibrary shared].access == PBAccessDenied) {
		caption = @"No access to photos";
		address = @"No access";
		detail = @"Settings > Privacy > Photos";
		dot = orange;
	}
	if (_copied) caption = @"Copied";
	if (!PBSame(_card.caption.text, caption)) _card.caption.text = caption;
	if (!PBSame(_card.address.text, address)) _card.address.text = address;
	if (!PBSame(_card.detail.text, detail)) _card.detail.text = detail;
	if (![_card.dot.backgroundColor isEqual:dot]) _card.dot.backgroundColor = dot;

	NSString *status;
	BOOL on = st == PBServerStateOn;
	NSUInteger n = on ? s.connectedComputers : 0;
	if (on && s.busy && s.bytesPerSecond > 0) {
		status = [NSString stringWithFormat:@"%@/s", PBSizeString((long long)s.bytesPerSecond)];
		if (n) status = [NSString stringWithFormat:@"%@, %@", PBCountString(n, @"device", @"devices"), status];
	} else {
		status = n == 0 ? (on ? @"No devices connected" : @"") : [PBCountString(n, @"device", @"devices")
			stringByAppendingString:@" connected"];
	}
	if (!PBSame(_statusLabel.text, status)) _statusLabel.text = status;
}

- (void)cardTapped:(UITapGestureRecognizer *)g {
	if (g.state != UIGestureRecognizerStateEnded) return;
	PBServer *s = [PBServer shared];
	NSString *url = s.state == PBServerStateOn ? s.urlString : nil;
	if (!url.length) return;
	[UIPasteboard generalPasteboard].string = url;
	[NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(uncopy) object:nil];
	_copied = YES;
	[self refresh];
	[self performSelector:@selector(uncopy) withObject:nil afterDelay:1.5];
}

- (void)uncopy {
	_copied = NO;
	[self refresh];
}

#pragma mark - Switch and Settings

- (void)toggled:(UISwitch *)sender {
	BOOL on = sender.isOn;
	PBLog(@"sharing switch %@", on ? @"on" : @"off");
	[PBSettings setSharingOn:on];
	if (on)
		[[PBServer shared] start];
	else
		[[PBServer shared] stop];
	[self refresh];
}

- (void)showSettings {
	if (self.navigationController.topViewController != self) return;
	[self.navigationController pushViewController:[[PBSettingsViewController alloc] init] animated:YES];
}

#pragma mark - Table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv {
	return kSecCount;
}

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)section {
	if (section == kSecSharing) return 1;
	return _history.count ? (NSInteger)MIN(_history.count, kPBRecentRows) : 1;
}

- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)section {
	return section == kSecRecent ? @"Recent" : nil;
}

- (UIView *)tableView:(UITableView *)tv viewForFooterInSection:(NSInteger)section {
	return section == kSecSharing ? _statusFooter : nil;
}

- (CGFloat)tableView:(UITableView *)tv heightForFooterInSection:(NSInteger)section {
	return section == kSecSharing ? 36 : UITableViewAutomaticDimension;
}

- (CGFloat)tableView:(UITableView *)tv heightForRowAtIndexPath:(NSIndexPath *)ip {
	return (ip.section == kSecRecent && _history.count) ? 54 : 44;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
	if (ip.section == kSecSharing) {
		UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
		c.textLabel.text = @"Sharing";
		c.selectionStyle = UITableViewCellSelectionStyleNone;
		c.accessoryView = _switch;
		return c;
	}
	if (!_history.count) {
		UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
		c.textLabel.text = @"No transfers yet";
		c.textLabel.textColor = [UIColor grayColor];
		c.textLabel.font = [UIFont systemFontOfSize:16];
		c.selectionStyle = UITableViewCellSelectionStyleNone;
		return c;
	}
	UITableViewCell *c = [tv dequeueReusableCellWithIdentifier:@"transfer"];
	if (!c) {
		c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"transfer"];
		c.selectionStyle = UITableViewCellSelectionStyleNone;
		c.textLabel.font = [UIFont boldSystemFontOfSize:16];
		c.detailTextLabel.font = [UIFont systemFontOfSize:13];
		UILabel *size = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, 70, 20)];
		size.font = [UIFont systemFontOfSize:14];
		size.textColor = [UIColor colorWithRed:0.22 green:0.33 blue:0.53 alpha:1];   // the iOS 6 value-cell blue
		size.textAlignment = NSTextAlignmentRight;
		size.backgroundColor = [UIColor clearColor];
		c.accessoryView = size;
	}
	PBTransfer *t = _history[ip.row];
	c.imageView.image = PBArrowBadge(t.incoming);
	c.textLabel.text = t.title.length ? t.title : @"Untitled";
	NSString *who = t.computer.length ? t.computer : @"a device";
	c.detailTextLabel.text = [NSString stringWithFormat:@"%@ %@, %@", t.incoming ? @"From" : @"To", who,
		PBWhenString(t.date)];
	((UILabel *)c.accessoryView).text = PBSizeString(t.bytes);
	return c;
}

- (void)reloadHistory {
	_history = [[PBServer shared].history copy] ?: @[];
	_historyDirty = NO;
	if (self.isViewLoaded) [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:kSecRecent]
	                                     withRowAnimation:UITableViewRowAnimationNone];
}

#pragma mark - PBServerDelegate

- (void)serverStateDidChange:(PBServer *)server {
	PBLog(@"server state %ld", (long)server.state);
	[self refresh];
	[[NSNotificationCenter defaultCenter] postNotificationName:PBMainServerStateNotification object:self];
}

- (void)server:(PBServer *)server didFinishTransfer:(PBTransfer *)transfer {
	BOOL active = [UIApplication sharedApplication].applicationState == UIApplicationStateActive;
	if (!self.isViewLoaded || !_visible || !active || _historyDirty) {
		if (self.isViewLoaded && _visible && active)
			[self reloadHistory];
		else
			_historyDirty = YES;
		return;
	}
	NSArray *now = [server.history copy] ?: @[];
	NSUInteger before = _history.count, after = now.count;
	NSUInteger shownBefore = before ? MIN(before, kPBRecentRows) : 1, shownAfter = after ? MIN(after, kPBRecentRows) : 1;
	UITableView *tv = self.tableView;
	NSIndexPath *top = [NSIndexPath indexPathForRow:0 inSection:kSecRecent];
	if ((now.count ? now[0] : nil) != transfer) {
		[self reloadHistory];
	} else if (before == 0) {
		_history = now;
		[tv reloadSections:[NSIndexSet indexSetWithIndex:kSecRecent] withRowAnimation:UITableViewRowAnimationFade];
	} else if (shownAfter == shownBefore + 1) {
		_history = now;
		[tv insertRowsAtIndexPaths:@[ top ] withRowAnimation:UITableViewRowAnimationTop];
	} else if (shownAfter == shownBefore) {
		_history = now;
		[tv beginUpdates];
		[tv insertRowsAtIndexPaths:@[ top ] withRowAnimation:UITableViewRowAnimationTop];
		[tv deleteRowsAtIndexPaths:@[ [NSIndexPath indexPathForRow:(NSInteger)shownBefore - 1 inSection:kSecRecent] ]
		          withRowAnimation:UITableViewRowAnimationNone];
		[tv endUpdates];
	} else {
		[self reloadHistory];
	}
	PBSoundTick();
}

#pragma mark - Alerts: pairing (DESIGN 4.4) and deleting (4.6)

- (void)approvalNeeded:(NSNotification *)note {
	id r = note.userInfo[@"request"];
	if (![r isKindOfClass:[PBPairRequest class]] && ![r isKindOfClass:[PBDeleteRequest class]]) return;
	[self enqueueRequest:r];
	[self showNextAlert];
}

- (void)enqueueRequest:(id)r {
	NSString *rid = [r requestId];
	if (!rid.length || [_seenRequests containsObject:rid]) return;
	[_seenRequests addObject:rid];
	[_alertQueue addObject:r];
}

- (NSTimeInterval)secondsLeftForRequest:(id)r {
	NSDate *created = [r created];
	if (!created) return 0;
	return kPBAskLifetime + [created timeIntervalSinceNow];
}

- (UIAlertView *)alertForRequest:(id)r {
	if ([r isKindOfClass:[PBDeleteRequest class]]) {
		PBDeleteRequest *d = r;
		NSUInteger n = d.itemIds.count;
		NSString *what = d.videos == 0 ? PBCountString(d.photos, @"photo", @"photos")
			: d.photos == 0 ? PBCountString(d.videos, @"video", @"videos")
			: [NSString stringWithFormat:@"%@ and %@", PBCountString(d.photos, @"photo", @"photos"),
				PBCountString(d.videos, @"video", @"videos")];
		NSString *title = n == 1 ? (d.videos ? @"Delete 1 Video?" : @"Delete 1 Photo?")
			: [NSString stringWithFormat:@"Delete %lu Items?", (unsigned long)n];
		NSString *name = d.computer.length ? d.computer : @"A device";
		NSString *from = d.ip.length ? [NSString stringWithFormat:@" (%@)", d.ip] : @"";
		NSString *msg = [NSString stringWithFormat:@"\"%@\"%@ wants to delete %@ from this %@. "
			@"They can't be recovered.", name, from, what, [UIDevice currentDevice].model];
		return [[UIAlertView alloc] initWithTitle:title message:msg delegate:self
			cancelButtonTitle:@"Cancel" otherButtonTitles:@"Delete", nil];
	}
	PBPairRequest *p = r;
	NSString *name = p.name.length ? p.name : @"this device";
	NSString *title = [NSString stringWithFormat:@"Allow \"%@\"?", name];
	NSString *msg = p.ip.length
		? [NSString stringWithFormat:@"This device (%@) wants to see and download your photos and videos.", p.ip]
		: @"This device wants to see and download your photos and videos.";
	if (p.code.length) msg = [msg stringByAppendingFormat:@" Its screen shows code %@.", p.code];
	return [[UIAlertView alloc] initWithTitle:title message:msg delegate:self
		cancelButtonTitle:@"Don't Allow" otherButtonTitles:@"Allow", nil];
}

- (void)showNextAlert {
	if (_alert) return;
	if ([UIApplication sharedApplication].applicationState != UIApplicationStateActive) return;
	while (_alertQueue.count) {
		id r = _alertQueue[0];
		[_alertQueue removeObjectAtIndex:0];
		NSTimeInterval left = [self secondsLeftForRequest:r];
		if (left < 1) continue;   // expired meanwhile; the computer's page offers Try Again
		_alertRequest = r;
		_alert = [self alertForRequest:r];
		[_alert show];
		_alertTimer = [NSTimer scheduledTimerWithTimeInterval:left target:self selector:@selector(alertExpired)
			userInfo:nil repeats:NO];
		return;
	}
}

- (void)alertExpired {
	_alertTimer = nil;
	UIAlertView *a = _alert;
	if (!a) return;
	_alertRequest = nil;   // too late to answer; the alert just goes away
	[a dismissWithClickedButtonIndex:a.cancelButtonIndex animated:YES];
}

- (void)alertView:(UIAlertView *)alertView clickedButtonAtIndex:(NSInteger)buttonIndex {
	if (alertView != _alert || !_alertRequest) return;
	BOOL yes = buttonIndex != alertView.cancelButtonIndex;
	id r = _alertRequest;
	_alertRequest = nil;
	if ([r isKindOfClass:[PBDeleteRequest class]]) {
		PBLog(@"delete request %@", yes ? @"allowed" : @"refused");
		[[PBDeletes shared] resolveRequest:[r requestId] allowed:yes];
		return;
	}
	PBLog(@"pairing request %@", yes ? @"allowed" : @"refused");
	[[PBTrust shared] resolveRequest:[r requestId] allowed:yes];
	if (yes) PBSoundChime();
}

- (void)alertView:(UIAlertView *)alertView didDismissWithButtonIndex:(NSInteger)buttonIndex {
	if (alertView != _alert) return;
	[_alertTimer invalidate];
	_alertTimer = nil;
	_alert = nil;
	_alertRequest = nil;
	[self showNextAlert];
}

@end
