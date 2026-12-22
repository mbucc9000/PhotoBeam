#import <UIKit/UIKit.h>
#include <string.h>
#import "PBAppDelegate.h"
#import "pb_selftest.h"

// Checks over SSH, no UI:
//   PhotoBeam --selftest     the portable C core checks (pb_http, pb_zip), prints a summary, exits 0 or 1
int main(int argc, char *argv[]) {
	if (argc >= 2 && strcmp(argv[1], "--selftest") == 0)
		return pb_selftest();
	@autoreleasepool {
		return UIApplicationMain(argc, argv, nil, NSStringFromClass([PBAppDelegate class]));
	}
}
