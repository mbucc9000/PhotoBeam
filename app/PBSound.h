// PBSound.h: short UI sounds from app/Resources/sounds/*.caf (made by tools/make_sounds.py; system sound ids made
// once and kept). Both are silent when PBSettings.clicks (Settings > Sounds) is NO. Main thread only.
#import <Foundation/Foundation.h>

void PBSoundTick(void);     // a soft tick when a transfer finishes
void PBSoundChime(void);    // a two-note chime when a computer is allowed
