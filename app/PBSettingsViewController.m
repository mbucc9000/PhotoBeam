#import "PBSettingsViewController.h"
#import "PBMainViewController.h"
#import "PBServer.h"
#import "PBSettings.h"
#import "PBTrust.h"
#import "PBCert.h"
#import "PBLog.h"

// Each switch with its own footer gets its own group, like the iOS Settings app does.
enum {
	kSecAsk,         // header "Sharing": Ask Before Connecting
	kSecUploads,     // Allow Uploads
	kSecDeletes,     // Allow Deleting
	kSecScreen,      // Keep Screen On
	kSecComputers,   // header "Computers": one row per trusted computer, or "No computers yet"
	kSecForget,      // Forget All Computers (no rows when there are no computers)
	kSecSounds,      // Sounds
	kSecSecure,      // header "Secure Address": the https URL, Reset Secure Address
	kSecAbout,       // header "About": Version, Address
	kSecCount
};
enum { kAboutVersion, kAboutAddress, kAboutCount };

// "Today, 3:42 PM", "Dec 3", "Dec 3, 2025". Main thread only.
static NSString *PBLastSeenString(NSDate *date) {
	static NSDateFormatter *timeF, *dayF, *yearF;
	if (!timeF) {
		NSLocale *loc = [NSLocale currentLocale];
		timeF = [[NSDateFormatter alloc] init];
		timeF.dateStyle = NSDateFormatterNoStyle;
		timeF.timeStyle = NSDateFormatterShortStyle;
		dayF = [[NSDateFormatter alloc] init];
		dayF.dateFormat = [NSDateFormatter dateFormatFromTemplate:@"MMMd" options:0 locale:loc];
		yearF = [[NSDateFormatter alloc] init];
		yearF.dateFormat = [NSDateFormatter dateFormatFromTemplate:@"MMMdy" options:0 locale:loc];
	}
	if (!date) return nil;
	NSCalendar *cal = [NSCalendar currentCalendar];
	NSUInteger flags = NSYearCalendarUnit | NSMonthCalendarUnit | NSDayCalendarUnit;
	NSDateComponents *a = [cal components:flags fromDate:date];
	NSDateComponents *b = [cal components:flags fromDate:[NSDate date]];
	if (a.year == b.year && a.month == b.month && a.day == b.day)
		return [NSString stringWithFormat:@"Today, %@", [timeF stringFromDate:date]];
	return [(a.year == b.year ? dayF : yearF) stringFromDate:date];
}

@interface PBSettingsViewController () <UIActionSheetDelegate>
@end

@implementation PBSettingsViewController {
	UISwitch *_askSwitch, *_uploadsSwitch, *_deletesSwitch, *_screenSwitch, *_clicksSwitch;
	NSArray *_computers;        // of PBComputer, as the table shows them
	BOOL _swiping;              // a row shows its Forget button: reloading now would close it
	BOOL _reloadPending;        // the trusted list changed while swiping, or a reload is already scheduled
	BOOL _reloadScheduled;
	BOOL _ignoreTrustChange;    // our own forget: the table is updated by hand with an animation
	BOOL _addressCopied;        // the Address row shows a checkmark for a moment
	NSUInteger _copyCount;
}

- (instancetype)init {
	if ((self = [super initWithStyle:UITableViewStyleGrouped])) {
		self.title = @"Settings";
		_computers = [[PBTrust shared] trustedComputers] ?: @[];
	}
	return self;
}

- (void)dealloc {
	[[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (UISwitch *)switchWithAction:(SEL)action {
	UISwitch *s = [[UISwitch alloc] init];
	[s addTarget:self action:action forControlEvents:UIControlEventValueChanged];
	return s;
}

- (void)viewDidLoad {
	[super viewDidLoad];
	if (self.navigationController.viewControllers.count <= 1) {   // presented on its own: needs a way back
		self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
			initWithBarButtonSystemItem:UIBarButtonSystemItemDone target:self action:@selector(done)];
	}
	_askSwitch = [self switchWithAction:@selector(askChanged)];
	_uploadsSwitch = [self switchWithAction:@selector(uploadsChanged)];
	_deletesSwitch = [self switchWithAction:@selector(deletesChanged)];
	_screenSwitch = [self switchWithAction:@selector(screenChanged)];
	_clicksSwitch = [self switchWithAction:@selector(clicksChanged)];
	[self syncSwitchesAnimated:NO];

	NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
	[nc addObserver:self selector:@selector(settingsChanged) name:PBSettingsChangedNotification object:nil];
	[nc addObserver:self selector:@selector(trustChanged) name:PBTrustChangedNotification object:nil];
	[nc addObserver:self selector:@selector(addressChanged) name:PBMainServerStateNotification object:nil];
}

- (void)viewWillAppear:(BOOL)animated {
	[super viewWillAppear:animated];
	_computers = [[PBTrust shared] trustedComputers] ?: @[];
	[self syncSwitchesAnimated:NO];
	[self.tableView reloadData];
}

- (NSUInteger)supportedInterfaceOrientations {
	return UIInterfaceOrientationMaskPortrait;
}

- (void)done {
	[self dismissViewControllerAnimated:YES completion:nil];
}

#pragma mark - Settings

static void PBSyncSwitch(UISwitch *s, BOOL on, BOOL animated) {
	if (s && s.on != on) [s setOn:on animated:animated];
}

- (void)syncSwitchesAnimated:(BOOL)animated {
	PBSyncSwitch(_askSwitch, [PBSettings askBeforeConnecting], animated);
	PBSyncSwitch(_uploadsSwitch, [PBSettings allowUploads], animated);
	PBSyncSwitch(_deletesSwitch, [PBSettings allowDeleting], animated);
	PBSyncSwitch(_screenSwitch, [PBSettings keepScreenOn], animated);
	PBSyncSwitch(_clicksSwitch, [PBSettings clicks], animated);
}

- (void)settingsChanged {
	[self syncSwitchesAnimated:YES];
}

- (void)askChanged {
	PBLog(@"ask before connecting %@", _askSwitch.on ? @"on" : @"off");
	[PBSettings setAskBeforeConnecting:_askSwitch.on];
	[self.tableView reloadSections:[NSIndexSet indexSetWithIndex:kSecAsk] withRowAnimation:UITableViewRowAnimationNone];   // footer
}

- (void)uploadsChanged {
	PBLog(@"allow uploads %@", _uploadsSwitch.on ? @"on" : @"off");
	[PBSettings setAllowUploads:_uploadsSwitch.on];
}

- (void)deletesChanged {
	PBLog(@"allow deleting %@", _deletesSwitch.on ? @"on" : @"off");
	[PBSettings setAllowDeleting:_deletesSwitch.on];
}

- (void)screenChanged {
	[PBSettings setKeepScreenOn:_screenSwitch.on];
}

- (void)clicksChanged {
	[PBSettings setClicks:_clicksSwitch.on];
}

#pragma mark - Computers

- (void)trustChanged {
	if (_ignoreTrustChange) return;
	if (_swiping) {
		_reloadPending = YES;
		return;
	}
	// lastSeen changes arrive often while a computer browses: coalesce them
	if (_reloadScheduled) return;
	_reloadScheduled = YES;
	__weak PBSettingsViewController *ws = self;
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		[ws reloadComputers];
	});
}

// Reloads only the two computer groups, so a switch someone is touching in another group is left alone.
- (void)reloadComputers {
	_reloadScheduled = NO;
	_reloadPending = NO;
	if (_swiping) {
		_reloadPending = YES;
		return;
	}
	_computers = [[PBTrust shared] trustedComputers] ?: @[];
	if (!self.isViewLoaded) return;
	[self.tableView reloadSections:[NSIndexSet indexSetWithIndexesInRange:NSMakeRange(kSecComputers, 2)]
		withRowAnimation:UITableViewRowAnimationNone];
}

- (void)forgetComputerAtIndexPath:(NSIndexPath *)ip {
	if (ip.row >= (NSInteger)_computers.count) return;
	PBComputer *c = _computers[ip.row];
	PBLog(@"forget one computer");
	_ignoreTrustChange = YES;
	[[PBTrust shared] forgetComputer:c.token];
	_ignoreTrustChange = NO;
	NSArray *now = [[PBTrust shared] trustedComputers] ?: @[];
	BOOL oneGone = now.count + 1 == _computers.count;
	_computers = now;
	UITableView *tv = self.tableView;
	if (oneGone && now.count > 0) {
		[tv deleteRowsAtIndexPaths:@[ip] withRowAnimation:UITableViewRowAnimationFade];
	} else {
		[tv reloadSections:[NSIndexSet indexSetWithIndexesInRange:NSMakeRange(kSecComputers, 2)]
			withRowAnimation:UITableViewRowAnimationFade];
	}
}

- (void)confirmResetSecure {
	UIActionSheet *sheet = [[UIActionSheet alloc] initWithTitle:@"Your other phone will need the new profile from the "
		@"page, and full trust turned on again." delegate:self cancelButtonTitle:@"Cancel"
		destructiveButtonTitle:@"Reset Secure Address" otherButtonTitles:nil];
	sheet.tag = 2;
	[sheet showInView:self.navigationController.view ?: self.view];
}

- (void)confirmForgetAll {
	NSString *title = [PBSettings askBeforeConnecting]
		? @"Every device will need your OK again before it can see your photos." : nil;
	UIActionSheet *sheet = [[UIActionSheet alloc] initWithTitle:title delegate:self cancelButtonTitle:@"Cancel"
		destructiveButtonTitle:@"Forget All Devices" otherButtonTitles:nil];
	[sheet showInView:self.navigationController.view ?: self.view];
}

- (void)actionSheet:(UIActionSheet *)sheet clickedButtonAtIndex:(NSInteger)buttonIndex {
	if (buttonIndex != sheet.destructiveButtonIndex) return;
	if (sheet.tag == 2) {
		PBLog(@"reset secure address");
		[[PBCert shared] reset];
		PBServer *srv = [PBServer shared];   // a fresh start makes the new certificate and binds again
		if (srv.state != PBServerStateOff) {
			[srv stop];
			[srv start];
		}
		[self.tableView reloadSections:[NSIndexSet indexSetWithIndex:kSecSecure] withRowAnimation:UITableViewRowAnimationNone];
		return;
	}
	PBLog(@"forget all computers");
	_ignoreTrustChange = YES;
	[[PBTrust shared] forgetAll];
	_ignoreTrustChange = NO;
	_computers = [[PBTrust shared] trustedComputers] ?: @[];
	[self.tableView reloadSections:[NSIndexSet indexSetWithIndexesInRange:NSMakeRange(kSecComputers, 2)]
		withRowAnimation:UITableViewRowAnimationFade];
}

#pragma mark - Address

- (NSString *)currentURL {
	PBServer *s = [PBServer shared];
	return s.state == PBServerStateOn && s.urlString.length ? s.urlString : nil;
}

- (NSIndexPath *)addressPath {
	return [NSIndexPath indexPathForRow:kAboutAddress inSection:kSecAbout];
}

- (void)addressChanged {
	if (!self.isViewLoaded) return;
	[self.tableView reloadRowsAtIndexPaths:@[[self addressPath], [NSIndexPath indexPathForRow:0 inSection:kSecSecure]]
	                      withRowAnimation:UITableViewRowAnimationNone];
}

- (void)copyAddress {
	NSString *url = [self currentURL];
	if (!url) return;
	[UIPasteboard generalPasteboard].string = url;
	_addressCopied = YES;
	NSUInteger mine = ++_copyCount;
	[self addressChanged];
	__weak PBSettingsViewController *ws = self;
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
		[ws copyFlashEnded:mine];
	});
}

- (void)copyFlashEnded:(NSUInteger)which {
	if (which != _copyCount) return;   // tapped again since: that tap's timer clears it
	_addressCopied = NO;
	[self addressChanged];
}

#pragma mark - Table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv {
	return kSecCount;
}

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)section {
	switch (section) {
		case kSecComputers: return _computers.count ? (NSInteger)_computers.count : 1;
		case kSecForget: return _computers.count ? 1 : 0;
		case kSecAbout: return kAboutCount;
		case kSecSecure: return 2;
		default: return 1;
	}
}

- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)section {
	switch (section) {
		case kSecAsk: return @"Sharing";
		case kSecComputers: return @"Devices";
		case kSecAbout: return @"About";
		case kSecSecure: return @"Secure Address";
		default: return nil;
	}
}

- (NSString *)tableView:(UITableView *)tv titleForFooterInSection:(NSInteger)section {
	switch (section) {
		case kSecAsk: return [PBSettings askBeforeConnecting]
			? [NSString stringWithFormat:@"New devices need your OK on this %@.", [UIDevice currentDevice].model]
			: @"Any device on this Wi-Fi can see and download your photos while Sharing is on. Turn this on to approve each new device first.";
		case kSecUploads: return @"Devices can add photos and videos to your Camera Roll.";
		case kSecSecure: {
			NSString *base = @"Lets your other phone save straight to Photos. It needs PhotoBeam's profile once: open the "
				@"page there and follow Set Up Save to Photos.";
			NSString *fp = [[PBCert shared] caFingerprint];
			return fp ? [base stringByAppendingFormat:@" The profile's SHA-256 fingerprint should read %@.", fp] : base;
		}
		case kSecDeletes: return [NSString stringWithFormat:@"Devices can ask to delete photos and videos from your Camera Roll. "
			@"You confirm each time on this %@.", [UIDevice currentDevice].model];
		default: return nil;
	}
}

// An empty group still gets the grouped header and footer gaps on iOS 6, which would double the space under
// "No computers yet". 1 pt each (0 would mean the default); everything else keeps the default.
- (CGFloat)tableView:(UITableView *)tv heightForHeaderInSection:(NSInteger)section {
	return (section == kSecForget && !_computers.count) ? 1 : UITableViewAutomaticDimension;
}

- (CGFloat)tableView:(UITableView *)tv heightForFooterInSection:(NSInteger)section {
	return (section == kSecForget && !_computers.count) ? 1 : UITableViewAutomaticDimension;
}

- (UITableViewCell *)switchCell:(NSString *)title control:(UISwitch *)control {
	UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
	c.textLabel.text = title;
	c.selectionStyle = UITableViewCellSelectionStyleNone;
	c.accessoryView = control;
	return c;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
	switch (ip.section) {
		case kSecAsk: return [self switchCell:@"Ask Before Connecting" control:_askSwitch];
		case kSecUploads: return [self switchCell:@"Allow Uploads" control:_uploadsSwitch];
		case kSecDeletes: return [self switchCell:@"Allow Deleting" control:_deletesSwitch];
		case kSecScreen: return [self switchCell:@"Keep Screen On" control:_screenSwitch];
		case kSecSounds: return [self switchCell:@"Sounds" control:_clicksSwitch];
		case kSecComputers: {
			if (!_computers.count) {
				UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault
					reuseIdentifier:nil];
				c.textLabel.text = @"No devices yet";
				c.textLabel.textColor = [UIColor grayColor];
				c.selectionStyle = UITableViewCellSelectionStyleNone;
				return c;
			}
			UITableViewCell *c = [tv dequeueReusableCellWithIdentifier:@"computer"];
			if (!c) {
				c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"computer"];
				c.selectionStyle = UITableViewCellSelectionStyleNone;
			}
			PBComputer *pc = _computers[ip.row];
			c.textLabel.text = pc.name.length ? pc.name : @"A device";
			NSString *seen = PBLastSeenString(pc.lastSeen ?: pc.firstSeen);
			c.detailTextLabel.text = seen ? [@"Last seen " stringByAppendingString:seen] : nil;
			return c;
		}
		case kSecForget: {
			UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
			c.textLabel.text = @"Forget All Devices";
			c.textLabel.textAlignment = NSTextAlignmentCenter;
			c.textLabel.textColor = [UIColor colorWithRed:0.75 green:0.12 blue:0.12 alpha:1];
			return c;
		}
		case kSecSecure: {
			UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
			if (ip.row == 0) {
				PBServer *srv = [PBServer shared];
				c.textLabel.text = @"Address";
				c.detailTextLabel.text = srv.httpsURLString ?: (srv.state == PBServerStateOn ? @"Starting" : @"Not sharing");
				c.detailTextLabel.adjustsFontSizeToFitWidth = YES;
				c.detailTextLabel.minimumScaleFactor = 0.7;
				c.selectionStyle = UITableViewCellSelectionStyleNone;
			} else {
				c.textLabel.text = @"Reset Secure Address";
				c.textLabel.textAlignment = NSTextAlignmentCenter;
				c.textLabel.textColor = [UIColor colorWithRed:0.75 green:0.12 blue:0.12 alpha:1];
			}
			return c;
		}
		default: {
			UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
			if (ip.row == kAboutVersion) {
				c.textLabel.text = @"Version";
				NSString *v = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
				c.detailTextLabel.text = v.length ? v : @"1.0.0";
				c.selectionStyle = UITableViewCellSelectionStyleNone;
			} else {
				c.textLabel.text = @"Address";
				NSString *url = [self currentURL];
				c.detailTextLabel.text = url ?: @"Not sharing";
				c.detailTextLabel.adjustsFontSizeToFitWidth = YES;
				c.detailTextLabel.minimumScaleFactor = 0.7;
				c.selectionStyle = url ? UITableViewCellSelectionStyleBlue : UITableViewCellSelectionStyleNone;
				c.accessoryType = (url && _addressCopied) ? UITableViewCellAccessoryCheckmark
					: UITableViewCellAccessoryNone;
			}
			return c;
		}
	}
}

- (NSIndexPath *)tableView:(UITableView *)tv willSelectRowAtIndexPath:(NSIndexPath *)ip {
	if (ip.section == kSecForget) return ip;
	if (ip.section == kSecSecure && ip.row == 1) return ip;
	if (ip.section == kSecAbout && ip.row == kAboutAddress && [self currentURL]) return ip;
	return nil;
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
	[tv deselectRowAtIndexPath:ip animated:YES];
	if (ip.section == kSecForget)
		[self confirmForgetAll];
	else if (ip.section == kSecSecure && ip.row == 1)
		[self confirmResetSecure];
	else if (ip.section == kSecAbout && ip.row == kAboutAddress)
		[self copyAddress];
}

#pragma mark - Swipe to forget

- (BOOL)tableView:(UITableView *)tv canEditRowAtIndexPath:(NSIndexPath *)ip {
	return ip.section == kSecComputers && _computers.count > 0;
}

- (UITableViewCellEditingStyle)tableView:(UITableView *)tv editingStyleForRowAtIndexPath:(NSIndexPath *)ip {
	return [self tableView:tv canEditRowAtIndexPath:ip] ? UITableViewCellEditingStyleDelete
		: UITableViewCellEditingStyleNone;
}

- (NSString *)tableView:(UITableView *)tv titleForDeleteConfirmationButtonForRowAtIndexPath:(NSIndexPath *)ip {
	return @"Forget";
}

- (void)tableView:(UITableView *)tv willBeginEditingRowAtIndexPath:(NSIndexPath *)ip {
	_swiping = YES;
}

- (void)tableView:(UITableView *)tv didEndEditingRowAtIndexPath:(NSIndexPath *)ip {
	_swiping = NO;
	if (_reloadPending) [self reloadComputers];
}

- (void)tableView:(UITableView *)tv commitEditingStyle:(UITableViewCellEditingStyle)style
	forRowAtIndexPath:(NSIndexPath *)ip {
	if (style != UITableViewCellEditingStyleDelete || ip.section != kSecComputers) return;
	[self forgetComputerAtIndexPath:ip];
}

@end
