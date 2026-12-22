// PBServer.h: the web portal's HTTP server (DESIGN.md sections 3 and 4). Start/stop and all properties are main
// thread only. The server never touches UIKit; it tells its delegate about changes on main.
#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, PBServerState) {
	PBServerStateOff = 0,       // switched off
	PBServerStateStarting,      // binding (helper running)
	PBServerStateOn,            // listening on wifiAddress:port
	PBServerStateNoWifi,        // switched on, but there is no Wi-Fi address; restarts by itself when one appears
	PBServerStateFailed         // switched on, but could not bind any port (lastError says why); retries every 10 s
};

// One finished transfer (for the tape and History.plist).
@interface PBTransfer : NSObject <NSCoding>
@property (nonatomic, readonly) BOOL incoming;              // YES = uploaded from a computer to the phone
@property (nonatomic, readonly, copy) NSString *title;      // "IMG_0042.JPG" or "24 items (ZIP)"
@property (nonatomic, readonly) NSUInteger count;           // items in it (1 for a single file)
@property (nonatomic, readonly) long long bytes;
@property (nonatomic, readonly, copy) NSString *computer;   // "Chrome on Windows" (or "a computer")
@property (nonatomic, readonly, strong) NSDate *date;       // when it finished
@end

@class PBServer;

@protocol PBServerDelegate <NSObject>
- (void)serverStateDidChange:(PBServer *)server;                          // state, address, port or lastError
- (void)server:(PBServer *)server didFinishTransfer:(PBTransfer *)transfer; // already added to history
@end

@interface PBServer : NSObject
+ (instancetype)shared;
@property (nonatomic, weak) id<PBServerDelegate> delegate;

- (void)start;   // idempotent; follows Wi-Fi changes until stop
- (void)stop;    // closes the listener and every connection (in-flight transfers end)

@property (nonatomic, readonly) PBServerState state;
@property (nonatomic, readonly, copy) NSString *address;      // Wi-Fi IPv4 while On, else nil
@property (nonatomic, readonly) uint16_t port;                 // 80 normally; 8080.. when the helper failed
@property (nonatomic, readonly, copy) NSString *urlString;    // "http://192.168.1.20" (":8080" appended if not 80)
@property (nonatomic, readonly, copy) NSString *bonjourURLString;  // "http://Taylors-iPhone.local" or nil
@property (nonatomic, readonly, copy) NSString *httpsURLString;    // "https://192.168.1.20" while the secure address
                                                                   // runs (DESIGN 4.7), else nil
@property (nonatomic, readonly, copy) NSString *lastError;    // short sentence for people, or nil

// Live stats for the meter and the bottom strip (main thread; cheap, call at 10 Hz).
@property (nonatomic, readonly) double bytesPerSecond;         // smoothed, both directions
@property (nonatomic, readonly) BOOL busy;                     // a body (not just headers) moved in the last 0.5 s
@property (nonatomic, readonly) NSUInteger connectedComputers; // distinct trusted (or, with asking off, distinct
                                                               // IP) clients seen in the last 10 s
@property (nonatomic, readonly, copy) NSString *activity;      // "Sending IMG_0042.MOV" / "Receiving clip.mp4" /
                                                               // "Sending 24 items" or nil
@property (nonatomic, readonly, copy) NSArray *history;        // of PBTransfer, newest first, max 100 (persisted)
- (void)clearHistory;
@end
