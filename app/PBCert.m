// PBCert.m: see PBCert.h. All key and certificate work runs on one private serial queue; the results other threads
// read (the SSL array, the CA DER, its fingerprint) are swapped under @synchronized(self).
#import "PBCert.h"
#import "PBLog.h"
#include "pb_x509.h"
#import <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#import <UIKit/UIKit.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if_dl.h>
#include <sys/stat.h>

NSString *const PBCertReadyNotification = @"PBCertReadyNotification";

static NSString *const kPBCATag = @"com.mbucc9000.photobeam.ca";
static NSString *const kPBServerTag = @"com.mbucc9000.photobeam.server";
static NSString *const kPBServerLabel = @"PhotoBeam Server";
static const int64_t kPBCAYears = 10;
static const int64_t kPBServerDays = 397;      // at most 398 (Apple), and well under 825
static const int64_t kPBRenewDays = 30;
static NSString *const kPBPublicLabel = @"PhotoBeam Public";
static NSString *const kPBPublicDomain = @"pb.marcusisthebest.org";
static NSString *const kPBPublicService = @"http://pb.marcusisthebest.org/v1/cert";   // home server (DESIGN 4.8)
static const NSTimeInterval kPBPublicRetry = 15 * 60;

static NSString *PBTLSDir(void) {
	return @"/var/mobile/Library/PhotoBeam/TLS";
}

static NSData *PBTag(NSString *base, BOOL private) {
	return [[base stringByAppendingString:private ? @".private" : @".public"] dataUsingEncoding:NSUTF8StringEncoding];
}

#pragma mark - keychain

// *status: errSecSuccess, errSecItemNotFound (really missing), or another error (keychain trouble: never a reason
// to make new keys, which would break the profile already installed on the other phone).
static SecKeyRef PBCopyPrivateKey(NSString *base, OSStatus *status) {
	NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassKey,
	                     (__bridge id)kSecAttrApplicationTag: PBTag(base, YES),
	                     (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPrivate,
	                     (__bridge id)kSecReturnRef: @YES };
	CFTypeRef r = NULL;
	OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &r);
	if (st == errSecSuccess && !r) st = errSecItemNotFound;
	if (status) *status = st;
	if (st != errSecSuccess) return NULL;
	return (SecKeyRef)r;
}

static NSData *PBCopyPublicKeyData(NSString *base, OSStatus *status) {
	NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassKey,
	                     (__bridge id)kSecAttrApplicationTag: PBTag(base, NO),
	                     (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPublic,
	                     (__bridge id)kSecReturnData: @YES };
	CFTypeRef r = NULL;
	OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &r);
	if (st == errSecSuccess && !r) st = errSecItemNotFound;
	if (status) *status = st;
	if (st != errSecSuccess) return nil;
	return (__bridge_transfer NSData *)r;
}

static BOOL PBKeychainTrouble(OSStatus a, OSStatus b) {
	return (a != errSecSuccess && a != errSecItemNotFound) || (b != errSecSuccess && b != errSecItemNotFound);
}

static void PBDeleteKeys(NSString *base) {
	for (int i = 0; i < 2; i++) {
		NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassKey,
		                     (__bridge id)kSecAttrApplicationTag: PBTag(base, i == 0) };
		SecItemDelete((__bridge CFDictionaryRef)q);
	}
}

// RSA 2048, both halves kept in the keychain (usable after the first unlock, this device only). Takes seconds.
static BOOL PBMakeKeys(NSString *base, NSString *label) {
	PBDeleteKeys(base);
	id access = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
	NSDictionary *priv = @{ (__bridge id)kSecAttrIsPermanent: @YES,
	                        (__bridge id)kSecAttrApplicationTag: PBTag(base, YES),
	                        (__bridge id)kSecAttrLabel: label,
	                        (__bridge id)kSecAttrAccessible: access };
	NSDictionary *pub = @{ (__bridge id)kSecAttrIsPermanent: @YES,
	                       (__bridge id)kSecAttrApplicationTag: PBTag(base, NO),
	                       (__bridge id)kSecAttrLabel: label,
	                       (__bridge id)kSecAttrAccessible: access };
	NSDictionary *params = @{ (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeRSA,
	                          (__bridge id)kSecAttrKeySizeInBits: @2048,
	                          (__bridge id)kSecPrivateKeyAttrs: priv,
	                          (__bridge id)kSecPublicKeyAttrs: pub };
	SecKeyRef pk = NULL, sk = NULL;
	OSStatus st = SecKeyGeneratePair((__bridge CFDictionaryRef)params, &pk, &sk);
	if (pk) CFRelease(pk);
	if (sk) CFRelease(sk);
	if (st != errSecSuccess) PBLogE(@"tls: making a key failed (%d)", (int)st);
	return st == errSecSuccess;
}

// The keychain makes an identity by pairing a certificate with the private key whose application label equals the
// certificate's public-key hash (SHA-1 of the RSAPublicKey bytes). iOS 6's SecKeyGeneratePair doesn't set that label
// to the key's own hash, so with two keys the server certificate got paired with the CA's private key and every TLS
// key exchange failed (bad record MAC, found 2026-12-12). Each private key gets its own hash as its label.
static BOOL PBFixKeyLabel(NSString *base) {
	NSData *pub = PBCopyPublicKeyData(base, NULL);
	if (!pub.length) return NO;
	uint8_t h[20];
	CC_SHA1(pub.bytes, (CC_LONG)pub.length, h);
	NSData *label = [NSData dataWithBytes:h length:sizeof h];
	NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassKey,
	                     (__bridge id)kSecAttrApplicationTag: PBTag(base, YES),
	                     (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPrivate,
	                     (__bridge id)kSecReturnAttributes: @YES };
	CFTypeRef r = NULL;
	if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &r) == errSecSuccess && r) {
		NSDictionary *attrs = (__bridge_transfer NSDictionary *)r;
		if ([attrs[(__bridge id)kSecAttrApplicationLabel] isEqual:label]) return YES;
	}
	NSDictionary *find = @{ (__bridge id)kSecClass: (__bridge id)kSecClassKey,
	                        (__bridge id)kSecAttrApplicationTag: PBTag(base, YES),
	                        (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPrivate };
	OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)find,
	                            (__bridge CFDictionaryRef)@{ (__bridge id)kSecAttrApplicationLabel: label });
	PBLog(@"tls: private key label for %@ set to its public key hash (%d)", base, (int)st);
	return st == errSecSuccess;
}

static void PBDeleteServerCert(void) {
	NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassCertificate,
	                     (__bridge id)kSecAttrLabel: kPBServerLabel };
	SecItemDelete((__bridge CFDictionaryRef)q);
}

// The keychain identity whose certificate is exactly `der` (the server key + the certificate added for it).
static SecIdentityRef PBCopyIdentity(NSData *der) {
	NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassIdentity,
	                     (__bridge id)kSecReturnRef: @YES,
	                     (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll };
	CFTypeRef r = NULL;
	if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &r) != errSecSuccess || !r) return NULL;
	NSArray *all = (__bridge_transfer NSArray *)r;
	if (![all isKindOfClass:[NSArray class]]) all = @[ all ];
	for (id i in all) {
		SecCertificateRef c = NULL;
		if (SecIdentityCopyCertificate((__bridge SecIdentityRef)i, &c) != errSecSuccess || !c) continue;
		NSData *d = (__bridge_transfer NSData *)SecCertificateCopyData(c);
		CFRelease(c);
		if ([d isEqualToData:der]) return (SecIdentityRef)CFRetain((__bridge CFTypeRef)i);
	}
	return NULL;
}

// iOS 6: the private key inside a keychain identity (kSecClassIdentity) signs fine but can't PKCS#1-decrypt (raw
// decrypt gives garbage), so SecureTransport's RSA key exchange fails with "bad record MAC". The same key fetched by
// its tag decrypts correctly. So the identity SecureTransport gets is made here from the certificate and that key,
// with Security's own SecIdentityCreate (private, looked up at run time). Found 2026-12-12.
typedef SecIdentityRef (*PBIdentityCreateFn)(CFAllocatorRef, SecCertificateRef, SecKeyRef);

static SecIdentityRef PBMakeIdentity(NSData *der, NSString *keyBase) {
	static PBIdentityCreateFn fn;
	static BOOL looked;
	if (!looked) {
		looked = YES;
		fn = (PBIdentityCreateFn)dlsym(RTLD_DEFAULT, "SecIdentityCreate");
		if (!fn) PBLogE(@"tls: SecIdentityCreate is missing; using the keychain identity");
	}
	if (!fn) return NULL;
	SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
	SecKeyRef k = PBCopyPrivateKey(keyBase, NULL);
	SecIdentityRef ident = (c && k) ? fn(kCFAllocatorDefault, c, k) : NULL;
	if (c) CFRelease(c);
	if (k) CFRelease(k);
	return ident;
}

#pragma mark - signing

static int PBSign(void *ctx, const uint8_t *data, size_t len, uint8_t *sig, size_t cap, size_t *out) {
	SecKeyRef key = (SecKeyRef)ctx;
	uint8_t hash[32], info[51];
	CC_SHA256(data, (CC_LONG)len, hash);
	pb_x509_digestinfo_sha256(hash, info);
	size_t sl = cap;
	OSStatus st = SecKeyRawSign(key, kSecPaddingPKCS1, info, sizeof info, sig, &sl);
	if (st != errSecSuccess) {
		PBLogE(@"tls: signing failed (%d)", (int)st);
		return -1;
	}
	*out = sl;
	return 0;
}

static NSString *PBFingerprint(NSData *der) {
	uint8_t h[32];
	CC_SHA256(der.bytes, (CC_LONG)der.length, h);
	NSMutableArray *parts = [NSMutableArray arrayWithCapacity:32];
	for (int i = 0; i < 32; i++) [parts addObject:[NSString stringWithFormat:@"%02X", h[i]]];
	return [parts componentsJoinedByString:@":"];
}

#pragma mark - PBCert

@implementation PBCert {
	dispatch_queue_t _q;
	// @synchronized(self)
	NSArray *_ssl;
	NSString *_sslAddress;
	NSData *_ca;
	NSString *_caFingerprint;
	NSString *_lastError;
	NSUInteger _generation;   // bumped by -reset: a running prepare drops its result
	NSArray *_publicSSL;      // identity + intermediates of the Let's Encrypt certificate
	NSString *_publicAddress; // the Wi-Fi address its name points at
	NSString *_publicHost;    // "<id>.pb.marcusisthebest.org"
	BOOL _publicBusy;         // queue: a request to the service is on its way
}

+ (instancetype)shared {
	static PBCert *s;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		s = [[PBCert alloc] init];
	});
	return s;
}

- (instancetype)init {
	if ((self = [super init])) {
		_q = dispatch_queue_create("com.mbucc9000.photobeam.tls", DISPATCH_QUEUE_SERIAL);
		NSData *ca = [NSData dataWithContentsOfFile:[PBTLSDir() stringByAppendingPathComponent:@"ca.der"]];
		if (ca.length) {
			_ca = ca;
			_caFingerprint = PBFingerprint(ca);
		}
	}
	return self;
}

- (NSString *)lastError {
	@synchronized(self) {
		return _lastError;
	}
}

- (void)pb_fail:(NSString *)why {
	PBLogE(@"tls: %@", why);
	@synchronized(self) {
		_lastError = [why copy];
	}
}

- (NSArray *)sslCertificatesForAddress:(NSString *)address {
	@synchronized(self) {
		return (address && [_sslAddress isEqualToString:address]) ? _ssl : nil;
	}
}

- (NSData *)caCertificate {
	@synchronized(self) {
		return _ca;
	}
}

- (NSString *)caFingerprint {
	@synchronized(self) {
		return _caFingerprint;
	}
}

- (NSArray *)publicCertificatesForAddress:(NSString *)address {
	@synchronized(self) {
		return (address && [_publicAddress isEqualToString:address]) ? _publicSSL : nil;
	}
}

- (NSString *)publicHostForAddress:(NSString *)address {
	@synchronized(self) {
		return (address && [_publicAddress isEqualToString:address] && _publicSSL) ? _publicHost : nil;
	}
}

#pragma mark - the public certificate (DESIGN 4.8)

static NSString *PBB64(NSData *d) {
	if (!d.length) return @"";
	size_t cap = (d.length + 2) / 3 * 4 + 4, n = 0;
	NSMutableData *out = [NSMutableData dataWithLength:cap];
	if (pb_x509_base64(d.bytes, d.length, out.mutableBytes, cap, &n) != 0) return nil;
	return [[NSString alloc] initWithBytes:out.bytes length:n encoding:NSASCIIStringEncoding];
}

// The DER of every CERTIFICATE block in a PEM text, in order.
static NSArray *PBPEMCerts(NSString *pem) {
	NSMutableArray *out = [NSMutableArray array];
	NSString *begin = @"-----BEGIN CERTIFICATE-----", *end = @"-----END CERTIFICATE-----";
	NSUInteger at = 0;
	while (at < pem.length) {
		NSRange b = [pem rangeOfString:begin options:0 range:NSMakeRange(at, pem.length - at)];
		if (b.location == NSNotFound) break;
		NSUInteger from = NSMaxRange(b);
		NSRange e = [pem rangeOfString:end options:0 range:NSMakeRange(from, pem.length - from)];
		if (e.location == NSNotFound) break;
		NSString *body = [pem substringWithRange:NSMakeRange(from, e.location - from)];
		static const char *tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
		NSMutableData *der = [NSMutableData data];
		uint32_t acc = 0;
		int bits = 0;
		for (NSUInteger i = 0; i < body.length; i++) {
			unichar c = [body characterAtIndex:i];
			const char *p = c < 128 ? strchr(tbl, (char)c) : NULL;
			if (!p || !c) continue;   // whitespace, '=' and line breaks
			acc = (acc << 6) | (uint32_t)(p - tbl);
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				uint8_t byte = (uint8_t)(acc >> bits);
				[der appendBytes:&byte length:1];
			}
		}
		if (der.length) [out addObject:der];
		at = NSMaxRange(e);
	}
	return out;
}

static NSString *PBPublicId(NSString *dir) {
	NSString *path = [dir stringByAppendingPathComponent:@"public.plist"];
	NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:path];
	NSString *pid = d[@"id"];
	if (pid.length == 10) return pid;
	static const char *alpha = "abcdefghijklmnopqrstuvwxyz0123456789";
	char buf[11];
	for (int i = 0; i < 10; i++) buf[i] = alpha[arc4random_uniform(36)];
	buf[10] = 0;
	pid = [NSString stringWithUTF8String:buf];
	[@{ @"id": pid } writeToFile:path atomically:YES];
	return pid;
}

// queue: makes sure a Let's Encrypt certificate for "<id>.pb.marcusisthebest.org" exists and that name points at
// addr. Asks the certificate service (plain HTTP: the request is signed with the server key, the answer is public data)
// only when the name, the address or the date needs it. NO keeps the own-CA certificate as the only one.
- (BOOL)pb_q_preparePublic:(NSString *)addr generation:(NSUInteger)gen {
	NSString *dir = PBTLSDir();
	NSString *pid = PBPublicId(dir);
	NSString *name = [NSString stringWithFormat:@"%@.%@", pid, kPBPublicDomain];
	NSString *metaPath = [dir stringByAppendingPathComponent:@"public-meta.plist"];
	NSString *chainPath = [dir stringByAppendingPathComponent:@"public-chain.plist"];
	NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
	NSArray *chain = [NSArray arrayWithContentsOfFile:chainPath];
	int64_t now = (int64_t)time(NULL);
	BOOL fresh = chain.count && [meta[@"name"] isEqual:name] && [meta[@"address"] isEqual:addr] &&
	             [meta[@"notAfter"] longLongValue] - now > kPBRenewDays * 86400;
	if (!fresh) {
		if (_publicBusy) return NO;
		_publicBusy = YES;
		chain = [self pb_q_requestPublic:name address:addr];
		_publicBusy = NO;
		if (!chain.count) {
			// try again later while PhotoBeam runs (no internet, the service down, a rate limit)
			__weak PBCert *ws = self;
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kPBPublicRetry * NSEC_PER_SEC)), _q, ^{
				PBCert *s = ws;
				if (s) {
					BOOL ok = [s pb_q_preparePublic:addr generation:gen];
					if (ok) dispatch_async(dispatch_get_main_queue(), ^{
						[[NSNotificationCenter defaultCenter] postNotificationName:PBCertReadyNotification object:s];
					});
				}
			});
			return NO;
		}
	}
	NSData *leaf = chain[0];
	SecIdentityRef ident = PBCopyIdentity(leaf);
	if (!ident) {
		NSDictionary *del = @{ (__bridge id)kSecClass: (__bridge id)kSecClassCertificate,
		                       (__bridge id)kSecAttrLabel: kPBPublicLabel };
		SecItemDelete((__bridge CFDictionaryRef)del);
		SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)leaf);
		if (!c) {
			[self pb_fail:@"the public certificate doesn't parse"];
			return NO;
		}
		NSDictionary *add = @{ (__bridge id)kSecClass: (__bridge id)kSecClassCertificate,
		                       (__bridge id)kSecValueRef: (__bridge id)c,
		                       (__bridge id)kSecAttrLabel: kPBPublicLabel,
		                       (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly };
		OSStatus st = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
		CFRelease(c);
		if (st != errSecSuccess && st != errSecDuplicateItem) {
			[self pb_fail:[NSString stringWithFormat:@"the public certificate couldn't be stored (%d)", (int)st]];
			return NO;
		}
		ident = PBCopyIdentity(leaf);
	}
	if (!ident) {
		[self pb_fail:@"no identity for the public certificate (is it for the server key?)"];
		return NO;
	}
	SecIdentityRef made = PBMakeIdentity(leaf, kPBServerTag);
	if (made) {
		CFRelease(ident);
		ident = made;
	}
	NSMutableArray *ssl = [NSMutableArray arrayWithObject:(__bridge_transfer id)ident];
	for (NSUInteger i = 1; i < chain.count; i++) {
		SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)chain[i]);
		if (c) [ssl addObject:(__bridge_transfer id)c];
	}
	@synchronized(self) {
		if (gen != _generation) return NO;
		_publicSSL = ssl;
		_publicAddress = [addr copy];
		_publicHost = name;
	}
	PBLog(@"tls: public certificate ready for %@ (%lu in chain)", name, (unsigned long)chain.count);
	return YES;
}

// queue: one request to the service. The DER chain (leaf first) on success, else nil (logged).
- (NSArray *)pb_q_requestPublic:(NSString *)name address:(NSString *)addr {
	NSData *pub = PBCopyPublicKeyData(kPBServerTag, NULL);
	SecKeyRef key = PBCopyPrivateKey(kPBServerTag, NULL);
	if (!pub.length || !key) {
		if (key) CFRelease(key);
		[self pb_fail:@"no server key for the public certificate"];
		return nil;
	}
	const char *dns[1] = { name.UTF8String };
	uint8_t csr[PB_X509_BUF];
	size_t csrLen = 0;
	if (pb_x509_csr(name.UTF8String, dns, 1, pub.bytes, pub.length, PBSign, (void *)key, csr, sizeof csr, &csrLen) != 0) {
		CFRelease(key);
		[self pb_fail:@"the certificate request couldn't be made"];
		return nil;
	}
	long long ts = (long long)time(NULL);
	NSString *msg = [NSString stringWithFormat:@"photobeam-cert|%@|%@|%lld", name, addr, ts];
	NSData *m = [msg dataUsingEncoding:NSASCIIStringEncoding];
	uint8_t sig[512];
	size_t sigLen = 0;
	int signedOK = PBSign((void *)key, m.bytes, m.length, sig, sizeof sig, &sigLen);
	CFRelease(key);
	if (signedOK != 0) {
		[self pb_fail:@"the certificate request couldn't be signed"];
		return nil;
	}
	NSDictionary *body = @{ @"csr": PBB64([NSData dataWithBytes:csr length:csrLen]) ?: @"", @"ip": addr, @"ts": @(ts),
	                        @"sig": PBB64([NSData dataWithBytes:sig length:sigLen]) ?: @"" };
	NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:kPBPublicService]
	                                                   cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
	                                               timeoutInterval:150];
	req.HTTPMethod = @"POST";
	[req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
	req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];
	NSHTTPURLResponse *resp = nil;
	NSError *err = nil;
	PBLog(@"tls: asking for the public certificate of %@", name);
	NSData *data = nil;
	id j = nil;
	for (int attempt = 0; attempt < 6; attempt++) {   // 202 = Let's Encrypt still working: ask again shortly
		resp = nil;
		err = nil;
		data = [NSURLConnection sendSynchronousRequest:req returningResponse:&resp error:&err];
		j = data.length ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
		if (resp.statusCode != 202) break;
		double wait = [j isKindOfClass:[NSDictionary class]] ? [j[@"retryAfter"] doubleValue] : 0;
		sleep((unsigned)(wait >= 10 && wait <= 120 ? wait : 30));
	}
	if (resp.statusCode != 200 || ![j isKindOfClass:[NSDictionary class]]) {
		NSString *why = [j isKindOfClass:[NSDictionary class]] ? j[@"error"] : nil;
		[self pb_fail:[NSString stringWithFormat:@"public certificate: HTTP %ld %@", (long)resp.statusCode,
		               why ?: err.localizedDescription ?: @""]];
		return nil;
	}
	NSString *chainPEM = j[@"chain"];
	NSArray *chain = [chainPEM isKindOfClass:[NSString class]] ? PBPEMCerts(chainPEM) : nil;
	long long notAfter = [j[@"notAfter"] respondsToSelector:@selector(longLongValue)] ? [j[@"notAfter"] longLongValue] : 0;
	if (chain.count < 2 || notAfter <= ts) {
		[self pb_fail:@"public certificate: the answer had no usable chain"];
		return nil;
	}
	NSString *dir = PBTLSDir();
	[chain writeToFile:[dir stringByAppendingPathComponent:@"public-chain.plist"] atomically:YES];
	[@{ @"name": name, @"address": addr, @"notAfter": @(notAfter) }
		writeToFile:[dir stringByAppendingPathComponent:@"public-meta.plist"] atomically:YES];
	return chain;
}

- (NSString *)caName {
	NSData *ca = [self caCertificate];
	return ca.length ? [self pb_caCommonName:ca] : nil;
}

- (void)prepareForAddress:(NSString *)address host:(NSString *)host {
	if (!address.length) return;
	NSString *addr = [address copy], *h = [host copy];
	NSUInteger gen;
	@synchronized(self) {
		gen = _generation;
	}
	// iOS may suspend the app mid-way: hold a little background time for a key that is being made
	__block UIBackgroundTaskIdentifier task = [[UIApplication sharedApplication] beginBackgroundTaskWithExpirationHandler:^{
		[[UIApplication sharedApplication] endBackgroundTask:task];
		task = UIBackgroundTaskInvalid;
	}];
	dispatch_async(_q, ^{
		@autoreleasepool {
			BOOL ok = [self pb_q_prepare:addr host:h generation:gen];
			dispatch_async(dispatch_get_main_queue(), ^{
				if (ok) [[NSNotificationCenter defaultCenter] postNotificationName:PBCertReadyNotification object:self];
			});
			BOOL pub = ok && [self pb_q_preparePublic:addr generation:gen];
			dispatch_async(dispatch_get_main_queue(), ^{
				if (task != UIBackgroundTaskInvalid) [[UIApplication sharedApplication] endBackgroundTask:task];
				task = UIBackgroundTaskInvalid;
				if (pub) [[NSNotificationCenter defaultCenter] postNotificationName:PBCertReadyNotification object:self];
			});
		}
	});
}

- (BOOL)pb_q_stale:(NSUInteger)gen {
	@synchronized(self) {
		return gen != _generation;
	}
}

// queue: the CA (made once), then the server certificate for addr/host, then the identity for SecureTransport.
- (BOOL)pb_q_prepare:(NSString *)addr host:(NSString *)host generation:(NSUInteger)gen {
	NSFileManager *fm = [NSFileManager defaultManager];
	NSString *dir = PBTLSDir();
	[fm createDirectoryAtPath:dir withIntermediateDirectories:YES
	               attributes:@{ NSFilePosixPermissions: @0700 } error:NULL];
	NSString *caPath = [dir stringByAppendingPathComponent:@"ca.der"];
	NSString *srvPath = [dir stringByAppendingPathComponent:@"server.der"];
	NSString *metaPath = [dir stringByAppendingPathComponent:@"server.plist"];
	int64_t now = (int64_t)time(NULL);
	NSString *device = [[UIDevice currentDevice] name] ?: @"iPhone";
	if (device.length > 40) {   // cut on a whole character (an emoji is two UTF-16 units)
		NSRange r = [device rangeOfComposedCharacterSequenceAtIndex:40];
		device = [device substringToIndex:r.location];
	}

	// the CA
	NSData *ca = [NSData dataWithContentsOfFile:caPath];
	OSStatus s1 = errSecSuccess, s2 = errSecSuccess;
	SecKeyRef caKey = PBCopyPrivateKey(kPBCATag, &s1);
	NSData *caPub = PBCopyPublicKeyData(kPBCATag, &s2);
	if (PBKeychainTrouble(s1, s2)) {
		if (caKey) CFRelease(caKey);
		[self pb_fail:[NSString stringWithFormat:@"the keychain didn't answer (%d, %d); trying again later", (int)s1, (int)s2]];
		return NO;
	}
	if (!ca.length || !caKey || !caPub.length) {
		if (caKey) CFRelease(caKey);
		caKey = NULL;
		PBLog(@"tls: making this iPhone's certificate authority");
		double t0 = CFAbsoluteTimeGetCurrent();
		// files first: a crash part-way must never leave an old certificate next to new keys
		[fm removeItemAtPath:caPath error:NULL];
		[fm removeItemAtPath:srvPath error:NULL];
		[fm removeItemAtPath:metaPath error:NULL];
		if (!PBMakeKeys(kPBCATag, @"PhotoBeam CA")) {
			[self pb_fail:@"the CA key couldn't be made"];
			return NO;
		}
		caKey = PBCopyPrivateKey(kPBCATag, NULL);
		caPub = PBCopyPublicKeyData(kPBCATag, NULL);
		if (!caKey || !caPub.length) {
			if (caKey) CFRelease(caKey);
			[self pb_fail:@"the CA key couldn't be read back from the keychain"];
			return NO;
		}
		uint8_t serial[16];
		if (SecRandomCopyBytes(kSecRandomDefault, sizeof serial, serial) != 0) arc4random_buf(serial, sizeof serial);
		serial[0] &= 0x7F;
		serial[0] |= 0x01;
		NSString *cn = [NSString stringWithFormat:@"PhotoBeam %@ CA", device];
		pb_x509_params p;
		memset(&p, 0, sizeof p);
		p.serial = serial;
		p.serial_len = sizeof serial;
		p.subject_cn = p.issuer_cn = cn.UTF8String;
		p.subject_o = p.issuer_o = "PhotoBeam";
		p.not_before = now - 86400;
		p.not_after = now + kPBCAYears * 365 * 86400;
		p.rsa_pub = caPub.bytes;
		p.rsa_pub_len = caPub.length;
		p.issuer_rsa_pub = caPub.bytes;
		p.issuer_rsa_pub_len = caPub.length;
		p.is_ca = 1;
		uint8_t buf[4096];
		size_t n = 0;
		if (pb_x509_make(&p, PBSign, (void *)caKey, buf, sizeof buf, &n) != 0) {
			CFRelease(caKey);
			[self pb_fail:@"the CA certificate couldn't be made"];
			return NO;
		}
		ca = [NSData dataWithBytes:buf length:n];
		if (![ca writeToFile:caPath options:NSDataWritingAtomic error:NULL]) {
			CFRelease(caKey);
			[self pb_fail:@"the CA certificate couldn't be saved"];
			return NO;
		}
		chmod(caPath.fileSystemRepresentation, 0600);
		PBLog(@"tls: CA made in %.1f s", CFAbsoluteTimeGetCurrent() - t0);
	}
	BOOL stale = NO;
	@synchronized(self) {   // checked and published in one hold, so a reset in between can't bring it back
		stale = gen != _generation;
		if (!stale) {
			_ca = ca;
			_caFingerprint = PBFingerprint(ca);
		}
	}
	if (stale) {
		CFRelease(caKey);
		return NO;
	}

	// the server certificate: kept while it is for this address and name and has 30+ days left
	NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
	NSData *srv = [NSData dataWithContentsOfFile:srvPath];
	NSData *srvPub = PBCopyPublicKeyData(kPBServerTag, &s1);
	SecKeyRef srvKey = PBCopyPrivateKey(kPBServerTag, &s2);
	BOOL keyOK = srvKey && srvPub.length;
	if (srvKey) CFRelease(srvKey);
	if (PBKeychainTrouble(s1, s2)) {
		CFRelease(caKey);
		[self pb_fail:[NSString stringWithFormat:@"the keychain didn't answer (%d, %d); trying again later", (int)s1, (int)s2]];
		return NO;
	}
	BOOL fresh = keyOK && srv.length && [meta[@"address"] isEqual:addr] &&
	             [(meta[@"host"] ?: @"") isEqual:(host ?: @"")] &&
	             [meta[@"notAfter"] longLongValue] - now > kPBRenewDays * 86400;
	if (!fresh) {
		if (!keyOK) {
			PBLog(@"tls: making the server key");
			[fm removeItemAtPath:srvPath error:NULL];
			[fm removeItemAtPath:metaPath error:NULL];
			if (!PBMakeKeys(kPBServerTag, @"PhotoBeam Server")) {
				CFRelease(caKey);
				[self pb_fail:@"the server key couldn't be made"];
				return NO;
			}
			srvPub = PBCopyPublicKeyData(kPBServerTag, NULL);
			if (!srvPub.length) {
				CFRelease(caKey);
				[self pb_fail:@"the server key couldn't be read back from the keychain"];
				return NO;
			}
		}
		struct in_addr ina;
		if (inet_pton(AF_INET, addr.UTF8String, &ina) != 1) {
			CFRelease(caKey);
			[self pb_fail:@"the Wi-Fi address isn't IPv4"];
			return NO;
		}
		uint32_t ip = ntohl(ina.s_addr);
		// a plain DNS label only (letters, digits, hyphens): pb_x509 refuses anything else
		NSMutableString *label = [NSMutableString string];
		for (NSUInteger i = 0; i < host.length && label.length < 63; i++) {
			unichar ch = [host characterAtIndex:i];
			BOOL ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
			[label appendString:ok ? [NSString stringWithCharacters:&ch length:1] : @"-"];
		}
		while ([label hasPrefix:@"-"]) [label deleteCharactersInRange:NSMakeRange(0, 1)];
		while ([label hasSuffix:@"-"]) [label deleteCharactersInRange:NSMakeRange(label.length - 1, 1)];
		NSString *local = label.length ? [[label lowercaseString] stringByAppendingString:@".local"] : nil;
		const char *dns[1] = { local.UTF8String };
		uint8_t serial[16];
		if (SecRandomCopyBytes(kSecRandomDefault, sizeof serial, serial) != 0) arc4random_buf(serial, sizeof serial);
		serial[0] &= 0x7F;
		serial[0] |= 0x01;
		NSString *caCN = [NSString stringWithFormat:@"PhotoBeam %@ CA", device];
		pb_x509_params p;
		memset(&p, 0, sizeof p);
		p.serial = serial;
		p.serial_len = sizeof serial;
		p.subject_cn = "PhotoBeam";   // names live in the SAN; a dotted CN could be read against the "local" constraint
		p.subject_o = "PhotoBeam";
		p.issuer_cn = caCN.UTF8String;
		p.issuer_o = "PhotoBeam";
		p.not_before = now - 86400;
		p.not_after = now + kPBServerDays * 86400 - 86400;
		p.rsa_pub = srvPub.bytes;
		p.rsa_pub_len = srvPub.length;
		p.issuer_rsa_pub = caPub.bytes;
		p.issuer_rsa_pub_len = caPub.length;
		p.is_ca = 0;
		p.san_ipv4 = &ip;
		p.san_ipv4_count = 1;
		p.san_dns = local ? dns : NULL;
		p.san_dns_count = local ? 1 : 0;
		// the CA's own name must match the issuer in the CA certificate: read it from the stored one if the device
		// was renamed since (the CA keeps its first name)
		NSString *storedCN = [self pb_caCommonName:ca];
		if (storedCN.length) p.issuer_cn = storedCN.UTF8String;
		uint8_t buf[4096];
		size_t n = 0;
		int rc = pb_x509_make(&p, PBSign, (void *)caKey, buf, sizeof buf, &n);
		if (rc != 0) {
			CFRelease(caKey);
			[self pb_fail:@"the server certificate couldn't be made"];
			return NO;
		}
		srv = [NSData dataWithBytes:buf length:n];
		if (![srv writeToFile:srvPath options:NSDataWritingAtomic error:NULL]) {
			CFRelease(caKey);
			[self pb_fail:@"the server certificate couldn't be saved"];
			return NO;
		}
		chmod(srvPath.fileSystemRepresentation, 0600);
		[@{ @"address": addr, @"host": host ?: @"", @"notAfter": @(p.not_after) } writeToFile:metaPath atomically:YES];
		PBLog(@"tls: server certificate made for %@%@", addr, local ? [@" and " stringByAppendingString:local] : @"");
	}
	CFRelease(caKey);

	// the identity: the certificate goes into the keychain next to its key (labels first, see PBFixKeyLabel)
	PBFixKeyLabel(kPBCATag);
	PBFixKeyLabel(kPBServerTag);
	SecIdentityRef ident = PBCopyIdentity(srv);
	if (!ident) {
		PBDeleteServerCert();
		SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)srv);
		if (!c) {
			[self pb_fail:@"the server certificate doesn't parse"];
			return NO;
		}
		NSDictionary *add = @{ (__bridge id)kSecClass: (__bridge id)kSecClassCertificate,
		                       (__bridge id)kSecValueRef: (__bridge id)c,
		                       (__bridge id)kSecAttrLabel: kPBServerLabel,
		                       (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly };
		OSStatus st = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
		CFRelease(c);
		if (st != errSecSuccess && st != errSecDuplicateItem) {
			[self pb_fail:[NSString stringWithFormat:@"the server certificate couldn't be stored (%d)", (int)st]];
			return NO;
		}
		ident = PBCopyIdentity(srv);
	}
	if (!ident) {
		[self pb_fail:@"no identity for the server certificate"];
		return NO;
	}
	SecIdentityRef made = PBMakeIdentity(srv, kPBServerTag);
	if (made) {
		CFRelease(ident);
		ident = made;
	}
	NSArray *ssl = @[ (__bridge_transfer id)ident ];
	@synchronized(self) {
		if (gen != _generation) return NO;
		_ssl = ssl;
		_sslAddress = [addr copy];
		_lastError = nil;
	}
	[self pb_q_checkChain:srv ca:ca address:addr];
	[self pb_q_checkDecrypt:(__bridge SecIdentityRef)ssl[0]];
	return YES;
}

// Log only: does the server certificate chain to the CA with the CA as the only anchor? Catches signature or name
// mistakes on the device itself (iOS 6's trust code may not know name constraints; that's fine, it's a sanity check).
- (void)pb_q_checkChain:(NSData *)srv ca:(NSData *)ca address:(NSString *)addr {
	SecCertificateRef leaf = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)srv);
	SecCertificateRef root = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)ca);
	if (!leaf || !root) {
		if (leaf) CFRelease(leaf);
		if (root) CFRelease(root);
		return;
	}
	SecPolicyRef pol = SecPolicyCreateBasicX509();
	SecTrustRef trust = NULL;
	NSArray *certs = @[ (__bridge id)leaf ];
	if (SecTrustCreateWithCertificates((__bridge CFArrayRef)certs, pol, &trust) == errSecSuccess && trust) {
		SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef)@[ (__bridge id)root ]);
		SecTrustResultType r = kSecTrustResultInvalid;
		OSStatus st = SecTrustEvaluate(trust, &r);
		BOOL ok = st == errSecSuccess && (r == kSecTrustResultUnspecified || r == kSecTrustResultProceed);
		if (ok) PBLog(@"tls: the server certificate for %@ checks out", addr);
		else PBLogE(@"tls: the server certificate for %@ does not chain to the CA (status %d, result %d)", addr, (int)st, (int)r);
		CFRelease(trust);
	}
	if (pol) CFRelease(pol);
	CFRelease(leaf);
	CFRelease(root);
}

// Log only: can the identity's private key undo what its public key encrypts (what RSA key exchange needs)?
- (void)pb_q_checkDecrypt:(SecIdentityRef)ident {
	SecKeyRef priv = NULL, pub = NULL;
	SecCertificateRef cert = NULL;
	SecTrustRef trust = NULL;
	SecPolicyRef pol = SecPolicyCreateBasicX509();
	if (SecIdentityCopyPrivateKey(ident, &priv) != errSecSuccess || SecIdentityCopyCertificate(ident, &cert) != errSecSuccess) {
		PBLogE(@"tls: decrypt check: no key or certificate in the identity");
	} else if (SecTrustCreateWithCertificates(cert, pol, &trust) == errSecSuccess && (pub = SecTrustCopyPublicKey(trust))) {
		uint8_t secret[48], enc[512], dec[512];
		arc4random_buf(secret, sizeof secret);
		size_t el = sizeof enc, dl = sizeof dec;
		OSStatus e = SecKeyEncrypt(pub, kSecPaddingPKCS1, secret, sizeof secret, enc, &el);
		OSStatus d = e == errSecSuccess ? SecKeyDecrypt(priv, kSecPaddingPKCS1, enc, el, dec, &dl) : -1;
		BOOL same = d == errSecSuccess && dl == sizeof secret && !memcmp(dec, secret, sizeof secret);
		size_t dl2 = sizeof dec;
		OSStatus d2 = e == errSecSuccess ? SecKeyDecrypt(priv, kSecPaddingNone, enc, el, dec, &dl2) : -1;
		BOOL rawHasSecret = dl2 >= sizeof secret && !memcmp(dec + dl2 - sizeof secret, secret, sizeof secret);
		PBLog(@"tls: decrypt check: encrypt %d, decrypt %d (%lu bytes, %@), raw decrypt %d (%lu bytes, starts %02x %02x, "
		      @"secret at the end: %@), block %lu", (int)e, (int)d, (unsigned long)dl, same ? @"matches" : @"DIFFERS",
		      (int)d2, (unsigned long)dl2, dl2 ? dec[0] : 0, dl2 > 1 ? dec[1] : 0, rawHasSecret ? @"yes" : @"no",
		      (unsigned long)SecKeyGetBlockSize(priv));
	}
	if (pub) CFRelease(pub);
	if (trust) CFRelease(trust);
	if (cert) CFRelease(cert);
	if (priv) CFRelease(priv);
	if (pol) CFRelease(pol);
}

// The CA certificate's subject CN (so a renamed iPhone keeps signing with the name its CA was made with).
- (NSString *)pb_caCommonName:(NSData *)der {
	SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
	if (!c) return nil;
	NSString *s = (__bridge_transfer NSString *)SecCertificateCopySubjectSummary(c);
	CFRelease(c);
	return s;
}

- (NSData *)profileForDevice:(NSString *)deviceName {
	NSData *ca = [self caCertificate];
	if (!ca.length) return nil;
	NSString *path = [PBTLSDir() stringByAppendingPathComponent:@"profile.plist"];
	NSDictionary *ids = [NSDictionary dictionaryWithContentsOfFile:path];
	NSString *u1 = ids[@"profile"], *u2 = ids[@"payload"];
	if (!u1.length || !u2.length) {
		CFUUIDRef a = CFUUIDCreate(NULL), b = CFUUIDCreate(NULL);
		u1 = (__bridge_transfer NSString *)CFUUIDCreateString(NULL, a);
		u2 = (__bridge_transfer NSString *)CFUUIDCreateString(NULL, b);
		CFRelease(a);
		CFRelease(b);
		[@{ @"profile": u1, @"payload": u2 } writeToFile:path atomically:YES];
	}
	NSString *name = deviceName.length ? deviceName : @"this iPhone";
	NSDictionary *payload = @{
		@"PayloadCertificateFileName": @"PhotoBeam.cer",
		@"PayloadContent": ca,
		@"PayloadDescription": @"PhotoBeam's certificate authority. It can only vouch for home network addresses.",
		@"PayloadDisplayName": [NSString stringWithFormat:@"PhotoBeam on %@", name],
		@"PayloadIdentifier": [@"com.mbucc9000.photobeam.ca." stringByAppendingString:u2],
		@"PayloadType": @"com.apple.security.root",
		@"PayloadUUID": u2,
		@"PayloadVersion": @1,
	};
	NSDictionary *profile = @{
		@"PayloadContent": @[ payload ],
		@"PayloadDescription": [NSString stringWithFormat:@"Lets Safari open PhotoBeam on %@ at a secure address, so "
		                        @"photos and videos can be saved straight to Photos. It only covers addresses on your "
		                        @"home network.", name],
		@"PayloadDisplayName": [NSString stringWithFormat:@"PhotoBeam on %@", name],
		@"PayloadIdentifier": [@"com.mbucc9000.photobeam.profile." stringByAppendingString:u1],
		@"PayloadOrganization": @"PhotoBeam",
		@"PayloadRemovalDisallowed": @NO,
		@"PayloadType": @"Configuration",
		@"PayloadUUID": u1,
		@"PayloadVersion": @1,
	};
	return [NSPropertyListSerialization dataWithPropertyList:profile format:NSPropertyListXMLFormat_v1_0
	                                                 options:0 error:NULL];
}

- (void)reset {
	@synchronized(self) {
		_generation++;
		_ssl = nil;
		_sslAddress = nil;
		_ca = nil;
		_caFingerprint = nil;
	}
	dispatch_async(_q, ^{
		PBDeleteServerCert();
		PBDeleteKeys(kPBServerTag);
		PBDeleteKeys(kPBCATag);
		NSFileManager *fm = [NSFileManager defaultManager];
		for (NSString *f in @[ @"ca.der", @"server.der", @"server.plist" ])   // profile.plist stays: the new profile
			[fm removeItemAtPath:[PBTLSDir() stringByAppendingPathComponent:f] error:NULL];   // replaces the old one
		PBLog(@"tls: secure address reset");
	});
}

#pragma mark - this device

static NSString *PBHashHex(NSString *s) {
	NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
	unsigned char md[CC_SHA256_DIGEST_LENGTH];
	CC_SHA256(d.bytes, (CC_LONG)d.length, md);
	NSMutableString *hex = [NSMutableString stringWithCapacity:2 * sizeof md];
	for (size_t i = 0; i < sizeof md; i++) [hex appendFormat:@"%02x", md[i]];
	return hex;
}

// Hashes of this device's UDID (MobileGestalt) and of its Wi-Fi MAC address; either may be missing.
static NSDictionary *PBDeviceTags(void) {
	NSMutableDictionary *out = [NSMutableDictionary dictionary];
	void *h = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
	CFTypeRef (*copyAnswer)(CFStringRef) = h ? (CFTypeRef (*)(CFStringRef))dlsym(h, "MGCopyAnswer") : NULL;
	if (copyAnswer) {
		CFTypeRef v = copyAnswer(CFSTR("UniqueDeviceID"));
		if (v) {
			if (CFGetTypeID(v) == CFStringGetTypeID() && CFStringGetLength((CFStringRef)v) >= 20)
				out[@"udid"] = PBHashHex([NSString stringWithFormat:@"udid:%@", (__bridge NSString *)v]);
			CFRelease(v);
		}
	}
	struct ifaddrs *list = NULL;
	if (getifaddrs(&list) == 0) {
		for (struct ifaddrs *i = list; i; i = i->ifa_next) {
			if (!i->ifa_addr || i->ifa_addr->sa_family != AF_LINK || strcmp(i->ifa_name, "en0") != 0) continue;
			struct sockaddr_dl *sdl = (struct sockaddr_dl *)i->ifa_addr;
			if (sdl->sdl_alen == 6) {
				const unsigned char *m = (const unsigned char *)LLADDR(sdl);
				if (m[0] | m[1] | m[2] | m[3] | m[4] | m[5])
					out[@"mac"] = PBHashHex([NSString stringWithFormat:@"mac:%02x%02x%02x%02x%02x%02x",
					                         m[0], m[1], m[2], m[3], m[4], m[5]]);
			}
			break;
		}
		freeifaddrs(list);
	}
	return out;
}

+ (void)claimForThisDevice {
	NSFileManager *fm = [NSFileManager defaultManager];
	NSString *base = PBDataDirectory();
	NSString *path = [base stringByAppendingPathComponent:@"Device.plist"];
	NSDictionary *mine = PBDeviceTags();
	if (!mine.count) {
		PBLogE(@"device: this device's ID can't be read; files kept");
		return;
	}
	NSDictionary *saved = [NSDictionary dictionaryWithContentsOfFile:path];
	BOOL same = NO, differ = NO;
	for (NSString *k in mine) {
		NSString *s = saved[k];
		if (![s isKindOfClass:[NSString class]]) continue;
		if ([s isEqualToString:mine[k]]) same = YES;
		else differ = YES;
	}
	NSArray *files = @[ @"Trusted.plist", @"History.plist" ];
	BOOL had = [fm fileExistsAtPath:PBTLSDir()];
	for (NSString *f in files) had = had || [fm fileExistsAtPath:[base stringByAppendingPathComponent:f]];
	NSMutableDictionary *merged = [NSMutableDictionary dictionaryWithDictionary:saved ?: @{}];
	if (same || (saved && !differ) || (!saved && !had)) {
		// made here (or nothing to compare yet): just remember any ID read for the first time
		[merged addEntriesFromDictionary:mine];
		if (![merged isEqualToDictionary:saved ?: @{}]) [merged writeToFile:path atomically:YES];
		return;
	}
	PBLog(@"device: %@; making a new secure address", saved ? @"these files came from another device"
	                                                      : @"files from before 1.0.3 may be a copy");
	PBDeleteServerCert();
	SecItemDelete((__bridge CFDictionaryRef)@{ (__bridge id)kSecClass: (__bridge id)kSecClassCertificate,
	                                          (__bridge id)kSecAttrLabel: kPBPublicLabel });
	PBDeleteKeys(kPBServerTag);
	PBDeleteKeys(kPBCATag);
	[fm removeItemAtPath:PBTLSDir() error:NULL];
	for (NSString *f in files) [fm removeItemAtPath:[base stringByAppendingPathComponent:f] error:NULL];
	[mine writeToFile:path atomically:YES];
}

@end
