// PBLog.m: the debug log file (PBLog.h). Callers format the line on their own thread (time stamp and thread name
// are taken at the call), then one private serial queue buffers it and appends it to the file with plain POSIX I/O:
// at least every 2 s, at once when the buffer passes 32 KB, and on PBLogFlush(). The file is opened only for the
// write and closed right after (the vnode table on this phone is tight). Never the system log.
#import "PBLog.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define PB_DATA_DIR "/var/mobile/Library/PhotoBeam"
#define PB_LOG_PATH PB_DATA_DIR "/PhotoBeam.log"
#define PB_LOG_OLD_PATH PB_DATA_DIR "/PhotoBeam.log.1"

static const off_t kPBLogCap = 256 * 1024;          // rotate once the file passes this
static const NSUInteger kPBLogBufferCap = 32 * 1024; // write at once when this much is waiting
static const int64_t kPBLogFlushDelay = 2;          // seconds

static NSMutableData *gPBLogBuffer;   // log queue only
static BOOL gPBLogFlushPending;       // log queue only

NSString *PBDataDirectory(void) {
	// cheap enough to try every time, and it brings the folder back if someone deleted it
	if (mkdir(PB_DATA_DIR, 0755) != 0 && errno != EEXIST) {
		// nothing to do: callers see their own write fail
	}
	return @PB_DATA_DIR;
}

static dispatch_queue_t PBLogQueue(void) {
	static dispatch_queue_t q;
	static dispatch_once_t once;
	dispatch_once(&once, ^{ q = dispatch_queue_create("com.mbucc9000.photobeam.log", DISPATCH_QUEUE_SERIAL); });
	return q;
}

static BOOL PBLogWriteAll(int fd, const uint8_t *p, size_t len) {
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return NO;
		}
		if (n == 0) return NO;
		p += n;
		len -= (size_t)n;
	}
	return YES;
}

// log queue only
static void PBLogFlushQ(void) {
	if (!gPBLogBuffer.length) return;
	(void)PBDataDirectory();
	struct stat st;
	if (stat(PB_LOG_PATH, &st) == 0 && st.st_size >= kPBLogCap) rename(PB_LOG_PATH, PB_LOG_OLD_PATH);
	int fd = open(PB_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
	if (fd >= 0) {
		(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
		(void)PBLogWriteAll(fd, gPBLogBuffer.bytes, gPBLogBuffer.length);
		close(fd);
	}
	// on failure (disk full, folder missing) the lines are dropped: the app goes on
	[gPBLogBuffer setLength:0];
}

static void PBLogThreadName(char *out, size_t outlen) {
	if (pthread_main_np()) {
		snprintf(out, outlen, "main");
		return;
	}
	out[0] = 0;
	if (pthread_getname_np(pthread_self(), out, outlen) != 0) out[0] = 0;
	if (!out[0]) snprintf(out, outlen, "bg");
}

void PBLogWrite(BOOL error, NSString *format, ...) {
	if (!format) return;
	@autoreleasepool {
		struct timeval tv;
		gettimeofday(&tv, NULL);
		time_t secs = tv.tv_sec;
		struct tm tm;
		localtime_r(&secs, &tm);
		char stamp[32];
		strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm);
		char thread[32];
		PBLogThreadName(thread, sizeof thread);

		va_list ap;
		va_start(ap, format);
		NSString *msg = [[NSString alloc] initWithFormat:format arguments:ap];
		va_end(ap);
		if (!msg) return;
		// one line per call
		msg = [msg stringByReplacingOccurrencesOfString:@"\r" withString:@""];
		msg = [msg stringByReplacingOccurrencesOfString:@"\n" withString:@" | "];
		NSString *line = [NSString stringWithFormat:@"%s.%03d [%s] %@%@\n", stamp, (int)(tv.tv_usec / 1000), thread,
		                  error ? @"ERROR " : @"", msg];
		NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:YES];
		if (!data.length) return;

		dispatch_async(PBLogQueue(), ^{
			@autoreleasepool {
				if (!gPBLogBuffer) gPBLogBuffer = [[NSMutableData alloc] initWithCapacity:kPBLogBufferCap];
				[gPBLogBuffer appendData:data];
				if (gPBLogBuffer.length >= kPBLogBufferCap) {
					PBLogFlushQ();
				} else if (!gPBLogFlushPending) {
					gPBLogFlushPending = YES;
					dispatch_after(dispatch_time(DISPATCH_TIME_NOW, kPBLogFlushDelay * (int64_t)NSEC_PER_SEC), PBLogQueue(), ^{
						@autoreleasepool {
							gPBLogFlushPending = NO;
							PBLogFlushQ();
						}
					});
				}
			}
		});
	}
}

void PBLogFlush(void) {
	dispatch_sync(PBLogQueue(), ^{
		@autoreleasepool {
			PBLogFlushQ();
		}
	});
}
