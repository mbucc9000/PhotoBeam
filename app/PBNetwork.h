// PBNetwork.h: the phone's Wi-Fi address and names. Main thread only unless noted.
#import <Foundation/Foundation.h>

extern NSString *const PBNetworkChangedNotification;   // posted on main when wifiAddress changes (incl. to/from nil)

@interface PBNetwork : NSObject
+ (instancetype)shared;
- (void)start;                           // begins polling (2 s) + SCNetworkReachability callbacks
@property (nonatomic, readonly, copy) NSString *wifiAddress;   // "192.168.1.20" (en0 IPv4, not 169.254.x.x) or nil
+ (NSString *)currentWifiAddress;        // any thread: reads getifaddrs now
+ (NSString *)bonjourHost;               // any thread: "Taylors-iPhone" (gethostname minus ".local"), nil if unusable
+ (NSString *)deviceName;                // any thread: [UIDevice currentDevice].name, cached on main at start
+ (NSString *)modelName;                 // "iPhone 5" etc. from hw.machine (iPhone5,1 / iPhone5,2 -> "iPhone 5")
+ (NSString *)systemVersion;             // "6.1.2"
@end
