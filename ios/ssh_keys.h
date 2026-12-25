#pragma once
// SSH keys for the app's own agent. The private keys are in the iOS
// Keychain, readable only on this device after Touch ID, Face ID or the
// passcode.

#import <UIKit/UIKit.h>

namespace rivt { class EventLoop; }

@interface RivtSshKeys : NSObject
+ (instancetype)shared;
// Forwarded agent connections go to these keys from now on.
- (void)startWithLoop:(rivt::EventLoop *)loop;
// Once per app start, if there are keys to unlock.
- (void)unlockAtStart;
@end

// List, import, delete.
@interface RivtSshKeysController : UITableViewController
@end
