// PBSettings.m: the user's settings in NSUserDefaults (the app's own domain, com.mbucc9000.photobeam).
// NSUserDefaults is thread-safe, so the getters work from connection threads; the setters run on main and tell
// everyone with PBSettingsChangedNotification.
#import "PBSettings.h"
#include <stdlib.h>

NSString *const PBSettingsChangedNotification = @"PBSettingsChangedNotification";

static NSString *const kPBAskKey = @"askBeforeConnecting";
static NSString *const kPBUploadsKey = @"allowUploads";
static NSString *const kPBDeletesKey = @"allowDeleting";
static NSString *const kPBScreenKey = @"keepScreenOn";
static NSString *const kPBClicksKey = @"clicks";
static NSString *const kPBSharingKey = @"sharingOn";
static NSString *const kPBDeviceIdKey = @"deviceId";

static NSUserDefaults *PBDefaults(void) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		[[NSUserDefaults standardUserDefaults] registerDefaults:@{
			kPBAskKey: @NO,     // no Allow prompt unless the user turns this on
			kPBUploadsKey: @YES,
			kPBDeletesKey: @YES,
			kPBScreenKey: @YES,
			kPBClicksKey: @YES,
			kPBSharingKey: @YES,
		}];
	});
	return [NSUserDefaults standardUserDefaults];
}

static BOOL PBIsDeviceId(id v) {
	if (![v isKindOfClass:[NSString class]] || [(NSString *)v length] != 16) return NO;
	NSCharacterSet *bad = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet];
	return [(NSString *)v rangeOfCharacterFromSet:bad].location == NSNotFound;
}

@implementation PBSettings

+ (void)storeBool:(BOOL)on forKey:(NSString *)key {
	NSUserDefaults *d = PBDefaults();
	[d setBool:on forKey:key];
	[d synchronize];
	[[NSNotificationCenter defaultCenter] postNotificationName:PBSettingsChangedNotification object:nil];
}

+ (BOOL)askBeforeConnecting {
	return [PBDefaults() boolForKey:kPBAskKey];
}

+ (void)setAskBeforeConnecting:(BOOL)on {
	[self storeBool:on forKey:kPBAskKey];
}

+ (BOOL)allowDeleting {
	return [PBDefaults() boolForKey:kPBDeletesKey];
}

+ (void)setAllowDeleting:(BOOL)on {
	[self storeBool:on forKey:kPBDeletesKey];
}

+ (BOOL)allowUploads {
	return [PBDefaults() boolForKey:kPBUploadsKey];
}

+ (void)setAllowUploads:(BOOL)on {
	[self storeBool:on forKey:kPBUploadsKey];
}

+ (BOOL)keepScreenOn {
	return [PBDefaults() boolForKey:kPBScreenKey];
}

+ (void)setKeepScreenOn:(BOOL)on {
	[self storeBool:on forKey:kPBScreenKey];
}

+ (BOOL)clicks {
	return [PBDefaults() boolForKey:kPBClicksKey];
}

+ (void)setClicks:(BOOL)on {
	[self storeBool:on forKey:kPBClicksKey];
}

+ (BOOL)sharingOn {
	return [PBDefaults() boolForKey:kPBSharingKey];
}

+ (void)setSharingOn:(BOOL)on {
	[self storeBool:on forKey:kPBSharingKey];
}

+ (NSString *)deviceId {
	NSUserDefaults *d = PBDefaults();
	@synchronized(self) {
		NSString *v = [d stringForKey:kPBDeviceIdKey];
		if (PBIsDeviceId(v)) return v;
		uint8_t raw[8];
		arc4random_buf(raw, sizeof raw);
		NSMutableString *hex = [NSMutableString stringWithCapacity:16];
		for (size_t i = 0; i < sizeof raw; i++) [hex appendFormat:@"%02x", raw[i]];
		v = [hex copy];
		[d setObject:v forKey:kPBDeviceIdKey];
		[d synchronize];
		return v;
	}
}

@end
