// PBSound.m: the two UI sounds (see PBSound.h). Files are Resources/sounds/tick.caf and chime.caf (16-bit mono PCM
// from tools/make_sounds.py); each system sound id is made once and kept for the app's life.
#import "PBSound.h"
#import "PBSettings.h"
#import <AudioToolbox/AudioToolbox.h>

static SystemSoundID PBSoundNamed(NSString *name) {
	static NSMutableDictionary *ids;
	if (!ids) ids = [[NSMutableDictionary alloc] init];
	NSNumber *known = ids[name];
	if (known) return (SystemSoundID)[known unsignedIntValue];
	SystemSoundID sid = 0;
	NSString *path = [[[[NSBundle mainBundle] resourcePath] stringByAppendingPathComponent:@"sounds"]
		stringByAppendingPathComponent:[name stringByAppendingString:@".caf"]];
	if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
		NSURL *url = [NSURL fileURLWithPath:path];
		if (AudioServicesCreateSystemSoundID((__bridge CFURLRef)url, &sid) != noErr) sid = 0;
	}
	ids[name] = @(sid);   // 0 = missing or unreadable: stays silent, never retried
	return sid;
}

static void PBSoundPlay(NSString *name) {
	SystemSoundID sid = PBSoundNamed(name);
	if (sid) AudioServicesPlaySystemSound(sid);
}

void PBSoundTick(void) {
	if (![PBSettings clicks]) return;
	PBSoundPlay(@"tick");
}

void PBSoundChime(void) {
	if (![PBSettings clicks]) return;
	PBSoundPlay(@"chime");
}
