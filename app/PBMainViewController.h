// PBMainViewController.h: the main screen (DESIGN.md section 6): a grouped table with the address card on top, the
// Sharing switch, and the recent transfers, inside a navigation controller with Settings on the right. It is the
// PBServer delegate and shows the pairing (4.4) and delete (4.6) alerts. Main thread only.
#import <UIKit/UIKit.h>

// Posted on main after every PBServerDelegate serverStateDidChange: (the server has one delegate, this screen),
// so the app delegate (idle timer) and Settings (Address row) can follow the server state too. No userInfo.
extern NSString *const PBMainServerStateNotification;

@interface PBMainViewController : UITableViewController
- (instancetype)init;   // grouped style
@end
