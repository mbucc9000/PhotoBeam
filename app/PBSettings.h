// PBSettings.h: the user's settings (NSUserDefaults, domain = the app's bundle id). Thread-safe getters (any
// thread); setters on main only. Every setter posts PBSettingsChangedNotification on main.
#import <Foundation/Foundation.h>

extern NSString *const PBSettingsChangedNotification;

@interface PBSettings : NSObject
+ (BOOL)askBeforeConnecting;        // default NO (any device on the Wi-Fi may connect while sharing is on)
+ (void)setAskBeforeConnecting:(BOOL)on;
+ (BOOL)allowUploads;               // default YES
+ (void)setAllowUploads:(BOOL)on;
+ (BOOL)allowDeleting;              // default YES (each delete is still confirmed on the iPhone)
+ (void)setAllowDeleting:(BOOL)on;
+ (BOOL)keepScreenOn;               // default YES
+ (void)setKeepScreenOn:(BOOL)on;
+ (BOOL)clicks;                     // default YES (sounds)
+ (void)setClicks:(BOOL)on;
+ (BOOL)sharingOn;                  // the toggle's last position, default YES
+ (void)setSharingOn:(BOOL)on;
+ (NSString *)deviceId;             // 16 lowercase hex, random on first call, then persisted
@end
