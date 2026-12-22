// PBNetwork.m: the Wi-Fi address (en0 IPv4) and the names the portal shows. A 2 s poll (getifaddrs is cheap) plus
// SCNetworkReachability callbacks, both on main; PBNetworkChangedNotification whenever the address changes.
#import "PBNetwork.h"
#import "PBLog.h"
#import <UIKit/UIKit.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

NSString *const PBNetworkChangedNotification = @"PBNetworkChangedNotification";

static NSString *gPBDeviceName;   // guarded by @synchronized([PBNetwork class])

@interface PBNetwork () {
	NSTimer *_timer;
	SCNetworkReachabilityRef _reach;
	BOOL _started;
}
@property (nonatomic, readwrite, copy) NSString *wifiAddress;
- (void)poll;
@end

static void PBNetworkReachCallback(SCNetworkReachabilityRef target, SCNetworkReachabilityFlags flags, void *info) {
	(void)target;
	(void)flags;
	@autoreleasepool {
		PBNetwork *net = (__bridge PBNetwork *)info;
		[net poll];
		// DHCP can lag behind the link coming up: look again shortly
		[NSObject cancelPreviousPerformRequestsWithTarget:net selector:@selector(poll) object:nil];
		[net performSelector:@selector(poll) withObject:nil afterDelay:1.5];
	}
}

@implementation PBNetwork

+ (instancetype)shared {
	static PBNetwork *s;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ s = [[PBNetwork alloc] init]; });
	return s;
}

- (void)start {
	if (_started) return;
	_started = YES;
	[self refreshDeviceName];
	[self poll];
	_timer = [NSTimer timerWithTimeInterval:2.0 target:self selector:@selector(timerFired:) userInfo:nil repeats:YES];
	[[NSRunLoop mainRunLoop] addTimer:_timer forMode:NSRunLoopCommonModes];

	struct sockaddr_in zero;
	memset(&zero, 0, sizeof zero);
	zero.sin_len = sizeof zero;
	zero.sin_family = AF_INET;
	_reach = SCNetworkReachabilityCreateWithAddress(NULL, (const struct sockaddr *)&zero);
	if (_reach) {
		SCNetworkReachabilityContext ctx = { 0, (__bridge void *)self, NULL, NULL, NULL };
		if (!SCNetworkReachabilitySetCallback(_reach, PBNetworkReachCallback, &ctx) ||
		    !SCNetworkReachabilityScheduleWithRunLoop(_reach, CFRunLoopGetMain(), kCFRunLoopCommonModes)) {
			SCNetworkReachabilitySetCallback(_reach, NULL, NULL);
			CFRelease(_reach);
			_reach = NULL;
			PBLogE(@"network: reachability callbacks unavailable, polling only");
		}
	}
}

- (void)timerFired:(NSTimer *)t {
	(void)t;
	[self poll];
}

- (void)refreshDeviceName {
	NSString *name = [UIDevice currentDevice].name;
	if (!name.length) return;
	@synchronized([PBNetwork class]) {
		if (![gPBDeviceName isEqualToString:name]) gPBDeviceName = [name copy];
	}
}

- (void)poll {
	NSString *addr = [PBNetwork currentWifiAddress];
	NSString *old = self.wifiAddress;
	if (addr == old || [addr isEqualToString:old]) return;
	self.wifiAddress = addr;
	[self refreshDeviceName];
	PBLog(@"network: Wi-Fi address %@ -> %@", old ?: @"none", addr ?: @"none");
	[[NSNotificationCenter defaultCenter] postNotificationName:PBNetworkChangedNotification object:self];
}

+ (NSString *)currentWifiAddress {
	struct ifaddrs *list = NULL;
	if (getifaddrs(&list) != 0 || !list) return nil;
	NSString *found = nil;
	for (struct ifaddrs *a = list; a; a = a->ifa_next) {
		if (!a->ifa_name || strcmp(a->ifa_name, "en0") != 0) continue;
		if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
		if (!(a->ifa_flags & IFF_UP) || !(a->ifa_flags & IFF_RUNNING)) continue;
		struct sockaddr_in sin;
		memcpy(&sin, a->ifa_addr, sizeof sin);
		uint32_t ip = ntohl(sin.sin_addr.s_addr);
		if (ip == 0 || (ip >> 16) == 0xA9FE || (ip >> 24) == 127) continue;   // none, 169.254.x.x, loopback
		char buf[INET_ADDRSTRLEN];
		if (!inet_ntop(AF_INET, &sin.sin_addr, buf, sizeof buf)) continue;
		found = [NSString stringWithUTF8String:buf];
		break;
	}
	freeifaddrs(list);
	return found;
}

+ (NSString *)bonjourHost {
	char buf[256];
	memset(buf, 0, sizeof buf);
	if (gethostname(buf, sizeof buf - 1) != 0) return nil;
	size_t len = strlen(buf);
	if (len >= 1 && buf[len - 1] == '.') buf[--len] = 0;
	if (len >= 6 && strcasecmp(buf + len - 6, ".local") == 0) buf[len -= 6] = 0;
	if (len == 0 || len > 63 || strcasecmp(buf, "localhost") == 0) return nil;
	// one DNS label: letters, digits and dashes, no dash at either end
	if (buf[0] == '-' || buf[len - 1] == '-') return nil;
	for (size_t i = 0; i < len; i++) {
		char c = buf[i];
		BOOL ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
		if (!ok) return nil;
	}
	return [NSString stringWithUTF8String:buf];
}

+ (NSString *)deviceName {
	NSString *name = nil;
	@synchronized([PBNetwork class]) {
		name = gPBDeviceName;
	}
	if (!name.length && [NSThread isMainThread]) {
		name = [UIDevice currentDevice].name;
		@synchronized([PBNetwork class]) {
			gPBDeviceName = [name copy];
		}
	}
	return name.length ? name : @"iPhone";
}

static NSString *PBMachine(void) {
	char buf[64];
	size_t len = sizeof buf - 1;
	memset(buf, 0, sizeof buf);
	if (sysctlbyname("hw.machine", buf, &len, NULL, 0) != 0) return @"";
	buf[sizeof buf - 1] = 0;
	return [NSString stringWithUTF8String:buf] ?: @"";
}

+ (NSString *)modelName {
	NSString *m = PBMachine();
	if (!m.length) return @"iPhone";
	static NSDictionary *names;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		names = @{
			@"iPhone2,1": @"iPhone 3GS",
			@"iPhone3,1": @"iPhone 4", @"iPhone3,2": @"iPhone 4", @"iPhone3,3": @"iPhone 4",
			@"iPhone4,1": @"iPhone 4S",
			@"iPhone5,1": @"iPhone 5", @"iPhone5,2": @"iPhone 5",
			@"iPhone5,3": @"iPhone 5c", @"iPhone5,4": @"iPhone 5c",
			@"iPod4,1": @"iPod touch", @"iPod5,1": @"iPod touch",
		};
	});
	NSString *name = names[m];
	if (name) return name;
	if ([m hasPrefix:@"iPad"]) return @"iPad";
	if ([m hasPrefix:@"iPod"]) return @"iPod touch";
	if ([m hasPrefix:@"iPhone"]) return @"iPhone";
	return m;
}

+ (NSString *)systemVersion {
	static NSString *version;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
		id v = plist[@"ProductVersion"];
		if ([v isKindOfClass:[NSString class]] && [(NSString *)v length]) {
			version = [v copy];
			return;
		}
		// "Version 6.1.2 (Build 10B146)"
		NSString *s = [[NSProcessInfo processInfo] operatingSystemVersionString];
		NSScanner *scan = [NSScanner scannerWithString:s ?: @""];
		NSCharacterSet *digits = [NSCharacterSet characterSetWithCharactersInString:@"0123456789."];
		[scan scanUpToCharactersFromSet:digits intoString:NULL];
		NSString *num = nil;
		if ([scan scanCharactersFromSet:digits intoString:&num] && num.length) version = [num copy];
		else version = @"6.1";
	});
	return version;
}

@end
