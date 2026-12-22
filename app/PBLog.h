// PBLog.h: a small log file for debugging over SSH: /var/mobile/Library/PhotoBeam/PhotoBeam.log
// Lines look like "2026-12-07 15:42:01.123 [main] message". Thread-safe, buffered on a private serial queue,
// flushed at least every 2 s and on PBLogFlush(). When the file passes 256 KB it is renamed to PhotoBeam.log.1
// (replacing the old one) and a new file starts. Never log tokens, cookies or full User-Agents.
#import <Foundation/Foundation.h>

#define PBLog(fmt, ...) PBLogWrite(NO, (fmt), ##__VA_ARGS__)
#define PBLogE(fmt, ...) PBLogWrite(YES, (fmt), ##__VA_ARGS__)

#ifdef __cplusplus
extern "C" {
#endif
void PBLogWrite(BOOL error, NSString *format, ...) NS_FORMAT_FUNCTION(2, 3);
void PBLogFlush(void);
NSString *PBDataDirectory(void);   // /var/mobile/Library/PhotoBeam (created on first use, 0755)
#ifdef __cplusplus
}
#endif
