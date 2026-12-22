// PBCert.h: the secure address's certificates (DESIGN.md section 4.7). On first use this iPhone makes its own root
// CA (RSA 2048, about 10 years, name-constrained to private IPv4 ranges and .local) and a server certificate for its
// Wi-Fi address signed by it (397 days; made again when the address or name changes, or 30 days before it ends).
// Private keys stay in this app's keychain. The other phone trusts the CA once, through the profile below.
#import <Foundation/Foundation.h>
#import <Security/Security.h>

extern NSString *const PBCertReadyNotification;   // main; the server certificate for an address is ready

@interface PBCert : NSObject
+ (instancetype)shared;

// Main, at launch, before anything reads PhotoBeam's files. The secure address's files and keys, the paired phones
// and the history belong to the device that made them. Copied to another device (iOS 6 Clone copies /var/mobile),
// every copy would share one public name whose address record points at whichever copy asked last, so the others
// could never reach their secure address. Anything not made on this device is thrown away and made again.
+ (void)claimForThisDevice;

// Main. Makes (or checks) the CA and the server certificate for `address` and `host` ("Taylors-iPhone", or nil) in
// the background, then posts PBCertReadyNotification. Cheap when nothing changed.
- (void)prepareForAddress:(NSString *)address host:(NSString *)host;

// Any thread. The SSLSetCertificate array (the identity first) when the server certificate covers `address`, else
// nil.
- (NSArray *)sslCertificatesForAddress:(NSString *)address;

// Any thread. The Let's Encrypt certificate (identity + intermediates) for "<id>.pb.marcusisthebest.org" when that
// name points at `address` (DESIGN 4.8), and the name; nil otherwise.
- (NSArray *)publicCertificatesForAddress:(NSString *)address;
- (NSString *)publicHostForAddress:(NSString *)address;

// Any thread. The CA certificate (DER) and its SHA-256 fingerprint ("AB:CD:..."), nil until made.
- (NSData *)caCertificate;
- (NSString *)caFingerprint;
- (NSString *)caName;       // the CA's name as Certificate Trust Settings lists it

// Any thread. The .mobileconfig that installs the CA on the other phone (XML plist), nil until the CA exists.
- (NSData *)profileForDevice:(NSString *)deviceName;

// Main. Forgets the CA, the server certificate and their keys (Settings > Reset Secure Address). The other phone's
// profile then no longer matches and must be installed again.
- (void)reset;

// Any thread: the last error (a sentence for the log), or nil.
@property (readonly, copy) NSString *lastError;
@end
