#import "ssh_keys.h"

#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

#include "core/debug.h"
#include "net/ssh_agent.h"
#include "remote/remote_client.h"

#include <algorithm>
#include <map>
#include <memory>
#include <string>
#include <vector>

using namespace rivt::net;

// Two Keychain items per key. Finding a protected item asks for Touch ID,
// even for its attributes only, so what the app needs before that is in an
// item of its own.
static NSString *const kService = @"org.rivt.ssh-key";           // private key, protected
static NSString *const kInfoService = @"org.rivt.ssh-key.info";  // StoredKey
// Set when no key is left without an info item (the first version had none).
static NSString *const kInfoDone = @"SshKeyInfoDone";

static NSString *ns(const std::string &s) {
    NSString *r = [[NSString alloc] initWithBytes:s.data() length:s.size()
                                         encoding:NSUTF8StringEncoding];
    return r ? r : @"?";
}
static std::string str(NSString *s) { return s.UTF8String ? s.UTF8String : ""; }
static NSData *nsdata(const std::string &s) { return [NSData dataWithBytes:s.data() length:s.size()]; }
static std::string bytes(NSData *d) { return std::string((const char *)d.bytes, d.length); }

// What the Keychain shows without unlocking.
struct StoredKey {
    std::string blob;     // public key
    std::string comment;
    bool ask = false;     // Touch ID or Face ID for every use
};

static NSString *type_name(const std::string &blob) {
    std::string t = ssh_public_type(blob);
    if (t == "ssh-ed25519") return @"Ed25519";
    if (t == "ssh-rsa") return @"RSA";
    if (t.rfind("ecdsa-", 0) == 0) return @"ECDSA";
    return ns(t);
}
static NSString *title(const StoredKey &k) {
    return k.comment.empty() ? [type_name(k.blob) stringByAppendingString:@" key"] : ns(k.comment);
}

static UIViewController *top_controller() {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:UIWindowScene.class]) continue;
        UIViewController *vc = ((UIWindowScene *)s).keyWindow.rootViewController;
        while (vc.presentedViewController) vc = vc.presentedViewController;
        if (vc) return vc;
    }
    return nil;
}

static void tell(NSString *title, NSString *message) {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:message
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [top_controller() presentViewController:a animated:YES completion:nil];
}

// =================================================================
// Keychain
// =================================================================

static NSMutableDictionary *item(const std::string &blob, NSString *service = kService) {
    return [@{(id)kSecClass: (id)kSecClassGenericPassword,
              (id)kSecAttrService: service,
              (id)kSecAttrAccount: ns(ssh_fingerprint(blob))} mutableCopy];
}
static NSData *info(const StoredKey &k) {
    return [NSPropertyListSerialization dataWithPropertyList:
                @{@"blob": nsdata(k.blob), @"comment": ns(k.comment), @"ask": @(k.ask)}
                format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
}
static SecAccessControlRef access_control() {
    return SecAccessControlCreateWithFlags(nullptr, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                           kSecAccessControlUserPresence, nullptr);
}

static OSStatus save_info(const StoredKey &k) {
    NSMutableDictionary *q = item(k.blob, kInfoService);
    q[(id)kSecAttrAccessible] = (id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    q[(id)kSecAttrGeneric] = info(k);
    return SecItemAdd((__bridge CFDictionaryRef)q, nullptr);
}

// With kService this needs an authenticated context.
static std::vector<StoredKey> load_list(NSString *service = kInfoService, LAContext *context = nil) {
    std::vector<StoredKey> out;
    CFTypeRef found = nullptr;
    NSMutableDictionary *q = [@{
        (id)kSecClass: (id)kSecClassGenericPassword, (id)kSecAttrService: service,
        (id)kSecMatchLimit: (id)kSecMatchLimitAll, (id)kSecReturnAttributes: @YES} mutableCopy];
    if (context) q[(id)kSecUseAuthenticationContext] = context;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &found);
    if (st != errSecSuccess) {
        if (st != errSecItemNotFound) rivt::dbg("ssh keys: list failed (%d)", (int)st);
        return out;
    }
    for (NSDictionary *a in (NSArray *)CFBridgingRelease(found)) {
        NSData *g = a[(id)kSecAttrGeneric];
        NSDictionary *d = g ? [NSPropertyListSerialization propertyListWithData:g options:0
                                                                         format:nil error:nil] : nil;
        if (![d[@"blob"] isKindOfClass:NSData.class]) continue;
        out.push_back({bytes(d[@"blob"]), str(d[@"comment"]), (bool)[d[@"ask"] boolValue]});
    }
    std::sort(out.begin(), out.end(), [](const StoredKey &a, const StoredKey &b) {
        return a.comment != b.comment ? a.comment < b.comment : a.blob < b.blob;
    });
    return out;
}

// Are there protected items at all? Without asking the user.
static bool have_protected() {
    LAContext *c = [[LAContext alloc] init];
    c.interactionNotAllowed = YES;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)@{
        (id)kSecClass: (id)kSecClassGenericPassword, (id)kSecAttrService: kService,
        (id)kSecReturnAttributes: @YES, (id)kSecUseAuthenticationContext: c}, nullptr);
    return st != errSecItemNotFound;
}

static OSStatus save(const StoredKey &k, const SshPrivateKey &key) {
    std::string der = ssh_key_to_der(key);
    if (der.empty()) return errSecParam;
    NSMutableDictionary *q = item(k.blob);
    q[(id)kSecAttrAccessControl] = CFBridgingRelease(access_control());
    q[(id)kSecAttrLabel] = title(k);
    q[(id)kSecAttrGeneric] = info(k);
    q[(id)kSecValueData] = nsdata(der);
    memset(der.data(), 0, der.size());
    OSStatus st = SecItemAdd((__bridge CFDictionaryRef)q, nullptr);
    if (st != errSecSuccess) return st;
    st = save_info(k);
    if (st != errSecSuccess) SecItemDelete((__bridge CFDictionaryRef)item(k.blob));
    return st;
}

// May wait for the user: not on the main thread.
static SshPrivateKey load_key(const std::string &blob, LAContext *context) {
    NSMutableDictionary *q = item(blob);
    q[(id)kSecReturnData] = @YES;
    q[(id)kSecUseAuthenticationContext] = context;
    CFTypeRef found = nullptr;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &found);
    if (st != errSecSuccess) {
        rivt::dbg("ssh keys: read failed (%d)", (int)st);
        return nullptr;
    }
    SshPrivateKey k = ssh_key_from_der(bytes(CFBridgingRelease(found)));
    return k && ssh_public_blob(k) == blob ? k : nullptr;
}

// =================================================================
// The agent's keys
// =================================================================

@interface RivtSshKeys ()
@property(nonatomic, readonly) const std::vector<StoredKey> &keys;
- (OSStatus)add:(StoredKey)k key:(SshPrivateKey)key;
- (OSStatus)remove:(const std::string &)blob;
- (OSStatus)setAsk:(BOOL)ask for:(const std::string &)blob;
@end

@implementation RivtSshKeys {
    std::vector<StoredKey> _keys;
    std::map<std::string, SshPrivateKey> _open;  // unlocked, by public key
    std::unique_ptr<SshAgent> _agent;
    NSMutableArray<void (^)(void)> *_queue;      // one question at a time
    BOOL _busy, _started;
    BOOL _infoMissing;                           // see kInfoDone
}

+ (instancetype)shared {
    static RivtSshKeys *k = [[RivtSshKeys alloc] init];
    return k;
}

- (instancetype)init {
    if (!(self = [super init])) return nil;
    _queue = [NSMutableArray array];
    _keys = load_list();
    return self;
}

- (const std::vector<StoredKey> &)keys { return _keys; }

- (void)startWithLoop:(rivt::EventLoop *)loop {
    _agent = std::make_unique<SshAgent>(*loop);
    _agent->on_list = [self] {
        std::vector<SshAgent::Identity> v;
        for (const StoredKey &k : self->_keys) v.push_back({k.blob, k.comment});
        return v;
    };
    _agent->on_key = [self](const std::string &blob, SshAgent::KeyReply reply) {
        [self use:blob reply:reply];
    };
    // ssh-add -D locks the keys: they stay in the Keychain and in the list,
    // and the next use asks for Touch ID or Face ID again.
    _agent->on_remove_all = [self] { self->_open.clear(); };
    rivt::RemoteClient::set_agent_connector([self] {
        // No keys: refuse, as without an agent, and ssh tries other ways.
        return self->_keys.empty() ? -1 : self->_agent->connect();
    });
}

- (void)unlockAtStart {
    if (_started) return;
    _started = YES;
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    if (![d boolForKey:kInfoDone]) {
        _infoMissing = have_protected();
        if (!_infoMissing) [d setBool:YES forKey:kInfoDone];
        else { [self enqueue:^{ [self unlock:^{ [self next]; }]; }]; return; }
    }
    for (const StoredKey &k : _keys)
        if (!k.ask) { [self enqueue:^{ [self unlock:^{ [self next]; }]; }]; return; }
}

- (void)enqueue:(void (^)(void))work {
    [_queue addObject:work];
    if (!_busy) [self next];
}

- (void)next {
    void (^work)(void) = _queue.firstObject;
    _busy = work != nil;
    if (!work) return;
    [_queue removeObjectAtIndex:0];
    work();
}

- (const StoredKey *)find:(const std::string &)blob {
    for (const StoredKey &k : _keys)
        if (k.blob == blob) return &k;
    return nullptr;
}

- (void)use:(std::string)blob reply:(SshAgent::KeyReply)reply {
    auto open = _open.find(blob);
    if (open != _open.end()) { reply(open->second); return; }
    [self enqueue:^{
        void (^done)(SshPrivateKey) = ^(SshPrivateKey key) { reply(key); [self next]; };
        const StoredKey *k = [self find:blob];
        if (!k) { done(nullptr); return; }
        if (!k->ask) {
            // Not unlocked at the start, or by the question before this one.
            if (self->_open.count(blob)) { done(self->_open[blob]); return; }
            [self unlock:^{
                auto it = self->_open.find(blob);
                done(it == self->_open.end() ? nullptr : it->second);
            }];
            return;
        }
        [self confirm:title(*k) then:^(LAContext *context) {
            if (!context) { done(nullptr); return; }
            [self read:{blob} context:context then:^(std::map<std::string, SshPrivateKey> got) {
                done(got.count(blob) ? got[blob] : nullptr);
            }];
        }];
    }];
}

// Unlocks all keys that don't ask every time.
- (void)unlock:(void (^)(void))then {
    [self authenticate:@"Unlock your SSH keys" then:^(LAContext *context) {
        if (!context) { then(); return; }
        if (self->_infoMissing) {
            bool ok = true;
            for (const StoredKey &k : load_list(kService, context)) {
                OSStatus st = save_info(k);
                ok &= st == errSecSuccess || st == errSecDuplicateItem;
            }
            self->_keys = load_list();
            self->_infoMissing = !ok || self->_keys.empty();
            [NSUserDefaults.standardUserDefaults setBool:!self->_infoMissing forKey:kInfoDone];
        }
        std::vector<std::string> blobs;
        for (const StoredKey &k : self->_keys)
            if (!k.ask) blobs.push_back(k.blob);
        [self read:blobs context:context then:^(std::map<std::string, SshPrivateKey> got) {
            for (auto &[blob, key] : got) {
                const StoredKey *k = [self find:blob];  // may have changed meanwhile
                if (k && !k->ask) self->_open[blob] = key;
            }
            then();
        }];
    }];
}

- (void)confirm:(NSString *)name then:(void (^)(LAContext *))then {
    NSString *what = [NSString stringWithFormat:@"Use the SSH key \u201c%@\u201d", name];
    LAContext *probe = [[LAContext alloc] init];
    [probe canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:nil];
    UIViewController *top = top_controller();
    if (probe.biometryType != LABiometryTypeFaceID || !top) { [self authenticate:what then:then]; return; }
    // Face ID says yes for whoever looks at the screen, without showing
    // what for: ask first.
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Use SSH Key?"
        message:[NSString stringWithFormat:@"A program in this session wants to use \u201c%@\u201d.", name]
        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"Don't Allow" style:UIAlertActionStyleCancel
                                        handler:^(UIAlertAction *) { then(nil); }]];
    [a addAction:[UIAlertAction actionWithTitle:@"Allow" style:UIAlertActionStyleDefault
                                        handler:^(UIAlertAction *) { [self authenticate:what then:then]; }]];
    [top presentViewController:a animated:YES completion:nil];
}

// Calls back on the main thread; nil when it didn't work out.
- (void)authenticate:(NSString *)reason then:(void (^)(LAContext *))then {
    LAContext *c = [[LAContext alloc] init];
    // The same as the keys' kSecAccessControlUserPresence, so that reading
    // them with this context doesn't ask again.
    [c evaluatePolicy:LAPolicyDeviceOwnerAuthentication localizedReason:reason
                reply:^(BOOL ok, NSError *e) {
        if (!ok) rivt::dbg("ssh keys: not unlocked: %s", str(e.localizedDescription).c_str());
        dispatch_async(dispatch_get_main_queue(), ^{ then(ok ? c : nil); });
    }];
}

- (void)read:(std::vector<std::string>)blobs context:(LAContext *)context
        then:(void (^)(std::map<std::string, SshPrivateKey>))then {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::map<std::string, SshPrivateKey> got;
        for (const std::string &b : blobs)
            if (SshPrivateKey k = load_key(b, context)) got[b] = k;
        [context invalidate];
        dispatch_async(dispatch_get_main_queue(), ^{ then(got); });
    });
}

- (OSStatus)add:(StoredKey)k key:(SshPrivateKey)key {
    OSStatus st = save(k, key);
    if (st == errSecSuccess && !k.ask) _open[k.blob] = key;
    _keys = load_list();
    return st;
}

- (OSStatus)remove:(const std::string &)blob {
    OSStatus st = SecItemDelete((__bridge CFDictionaryRef)item(blob));
    if (st == errSecSuccess || st == errSecItemNotFound)
        st = SecItemDelete((__bridge CFDictionaryRef)item(blob, kInfoService));
    _open.erase(blob);
    _keys = load_list();
    return st;
}

- (OSStatus)setAsk:(BOOL)ask for:(const std::string &)blob {
    const StoredKey *k = [self find:blob];
    if (!k) return errSecItemNotFound;
    StoredKey changed = *k;
    changed.ask = ask;
    OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)item(blob, kInfoService),
                                (__bridge CFDictionaryRef)@{(id)kSecAttrGeneric: info(changed)});
    if (ask && st == errSecSuccess) _open.erase(blob);
    _keys = load_list();
    return st;
}
@end

// =================================================================
// One key
// =================================================================

@interface RivtSshKeyController : UITableViewController
- (instancetype)initWithKey:(const StoredKey &)key;
@end

@implementation RivtSshKeyController {
    StoredKey _key;
}

- (instancetype)initWithKey:(const StoredKey &)key {
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        _key = key;
        self.title = title(key);
        self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    }
    return self;
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)t { (void)t; return 3; }
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? 2 : 1;
}
- (NSString *)tableView:(UITableView *)t titleForFooterInSection:(NSInteger)s {
    (void)t;
    return s == 1 ? @"When off, the key is unlocked once each time rivt starts. To lock it again, run \u201cssh-add -D\u201d in a session." : nil;
}

- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)p {
    (void)t;
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault
                                                   reuseIdentifier:nil];
    UIListContentConfiguration *c = [UIListContentConfiguration cellConfiguration];
    if (p.section == 0 && p.row == 0) {
        c = [UIListContentConfiguration subtitleCellConfiguration];
        c.text = type_name(_key.blob);
        c.secondaryText = ns(ssh_fingerprint(_key.blob));
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    } else if (p.section == 0) {
        c.text = @"Copy Public Key";
        c.textProperties.color = self.view.tintColor;
    } else if (p.section == 1) {
        c.text = @"Ask Every Time";
        UISwitch *s = [[UISwitch alloc] init];
        s.on = _key.ask;
        s.accessibilityLabel = c.text;
        [s addTarget:self action:@selector(askChanged:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = s;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    } else {
        c.text = @"Delete Key";
        c.textProperties.color = UIColor.systemRedColor;
    }
    cell.contentConfiguration = c;
    return cell;
}

- (void)askChanged:(UISwitch *)s {
    if ([RivtSshKeys.shared setAsk:s.on for:_key.blob] == errSecSuccess) _key.ask = s.on;
    else [s setOn:_key.ask animated:YES];
}

- (void)tableView:(UITableView *)t didSelectRowAtIndexPath:(NSIndexPath *)p {
    [t deselectRowAtIndexPath:p animated:YES];
    if (p.section == 0 && p.row == 1) {
        UIPasteboard.generalPasteboard.string = ns(ssh_public_line(_key.blob, _key.comment));
        tell(@"Copied", @"The public key is on the clipboard. It isn't secret.");
    } else if (p.section == 2) {
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Delete This Key?"
            message:@"rivt can't use it any more. Copies elsewhere are not affected."
            preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        [a addAction:[UIAlertAction actionWithTitle:@"Delete" style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *) {
            OSStatus st = [RivtSshKeys.shared remove:self->_key.blob];
            if (st == errSecSuccess) [self.navigationController popViewControllerAnimated:YES];
            else tell(@"Can't Delete the Key", [NSString stringWithFormat:@"Keychain error %d.", (int)st]);
        }]];
        [self presentViewController:a animated:YES completion:nil];
    }
}
@end

// =================================================================
// All keys
// =================================================================

@interface RivtSshKeysController () <UIDocumentPickerDelegate>
@end

@implementation RivtSshKeysController

- (instancetype)init {
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        self.title = @"SSH Keys";
        self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    }
    return self;
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.tableView reloadData];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)t { (void)t; return 2; }
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? (NSInteger)RivtSshKeys.shared.keys.size() : 2;
}
- (NSString *)tableView:(UITableView *)t titleForFooterInSection:(NSInteger)s {
    (void)t;
    if (s == 1) return @"Choose the private key, not the .pub file. It is kept in the Keychain on "
                        "this device only.";
    return RivtSshKeys.shared.keys.empty()
        ? @"No keys yet. Programs in your sessions, such as ssh and git, can use the keys you add "
           "here while rivt is open. The keys never leave this device."
        : @"Programs in your sessions can use these while rivt is open.";
}

- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)p {
    (void)t;
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault
                                                   reuseIdentifier:nil];
    UIListContentConfiguration *c = [UIListContentConfiguration valueCellConfiguration];
    if (p.section == 0) {
        const StoredKey &k = RivtSshKeys.shared.keys[(size_t)p.row];
        c.text = title(k);
        c.secondaryText = k.ask ? [type_name(k.blob) stringByAppendingString:@", asks"] : type_name(k.blob);
        c.image = [UIImage systemImageNamed:@"key"];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    } else {
        c.text = p.row == 0 ? @"Import from Files\u2026" : @"Paste a Key";
        c.image = [UIImage systemImageNamed:p.row == 0 ? @"folder" : @"doc.on.clipboard"];
    }
    cell.contentConfiguration = c;
    return cell;
}

- (void)tableView:(UITableView *)t didSelectRowAtIndexPath:(NSIndexPath *)p {
    [t deselectRowAtIndexPath:p animated:YES];
    if (p.section == 0) {
        [self.navigationController pushViewController:[[RivtSshKeyController alloc]
            initWithKey:RivtSshKeys.shared.keys[(size_t)p.row]] animated:YES];
        return;
    }
    // Without a passcode the Keychain can't protect the keys.
    if (![[[LAContext alloc] init] canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:nil]) {
        tell(@"Set a Passcode First", @"SSH keys are protected by this device's passcode, Touch ID or Face ID.");
        return;
    }
    if (p.row == 0) {
        // In place: a copy would leave the key in the app's files.
        UIDocumentPickerViewController *d = [[UIDocumentPickerViewController alloc]
            initForOpeningContentTypes:@[UTTypeData] asCopy:NO];
        d.delegate = self;
        [self presentViewController:d animated:YES completion:nil];
    } else {
        NSString *text = UIPasteboard.generalPasteboard.string;
        if (!text.length) { tell(@"Nothing to Paste", @"Copy a private key first, and let rivt paste when iOS asks."); return; }
        [self import:text name:@"" pass:@"" pasted:YES];
    }
}

- (void)documentPicker:(UIDocumentPickerViewController *)d didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)d;
    NSURL *u = urls.firstObject;
    BOOL scoped = [u startAccessingSecurityScopedResource];
    __block NSString *text = nil;
    [[[NSFileCoordinator alloc] init] coordinateReadingItemAtURL:u options:0 error:nil
                                                      byAccessor:^(NSURL *f) {
        NSNumber *size = nil;
        [f getResourceValue:&size forKey:NSURLFileSizeKey error:nil];
        if (size.longLongValue <= 64 << 10)
            text = [NSString stringWithContentsOfURL:f encoding:NSUTF8StringEncoding error:nil];
    }];
    if (scoped) [u stopAccessingSecurityScopedResource];
    [self import:text name:u.lastPathComponent pass:@"" pasted:NO];
}

- (void)import:(NSString *)text name:(NSString *)name pass:(NSString *)pass
        pasted:(BOOL)pasted {
    self.view.userInteractionEnabled = NO;  // a passphrase takes a moment
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        SshPrivateKey key;
        std::string comment;
        SshKeyStatus st = parse_ssh_private_key(str(text), str(pass), key, comment);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.view.userInteractionEnabled = YES;
            switch (st) {
            case SshKeyStatus::Ok: {
                StoredKey k{ssh_public_blob(key), comment.empty() ? str(name) : comment, false};
                OSStatus err = [RivtSshKeys.shared add:k key:key];
                if (err == errSecDuplicateItem) { tell(@"Already Here", @"rivt has this key."); return; }
                if (err != errSecSuccess) {
                    tell(@"Can't Save the Key", [NSString stringWithFormat:@"Keychain error %d.", (int)err]);
                    return;
                }
                [self.tableView reloadData];
                if (!pasted) return;
                // A private key shouldn't stay where other apps can read it.
                if ([UIPasteboard.generalPasteboard.string isEqual:text]) UIPasteboard.generalPasteboard.items = @[];
                tell(@"Key Added", @"The private key was removed from the clipboard.");
                return;
            }
            case SshKeyStatus::NeedPassphrase:
            case SshKeyStatus::WrongPassphrase:
                [self askPassphrase:text name:name retry:st == SshKeyStatus::WrongPassphrase pasted:pasted];
                return;
            case SshKeyStatus::PublicKey:
                tell(@"That's the Public Key", @"Choose the private key: usually the file with the same "
                      "name but without .pub.");
                return;
            case SshKeyStatus::Unsupported:
                tell(@"Can't Use This Key", @"rivt supports RSA, Ed25519 and ECDSA keys with the usual "
                      "OpenSSH encryption. Keys on a security key can't be imported.");
                return;
            case SshKeyStatus::Invalid:
                tell(@"Not a Private Key", @"This doesn't look like an OpenSSH or PEM private key.");
                return;
            }
        });
    });
}

- (void)askPassphrase:(NSString *)text name:(NSString *)name retry:(BOOL)retry pasted:(BOOL)pasted {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Passphrase"
        message:retry ? @"That passphrase didn't work. Try again." : @"This key is protected by a passphrase."
        preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *f) {
        f.secureTextEntry = YES;
        f.placeholder = @"Passphrase";
    }];
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak UIAlertController *weak = a;
    [a addAction:[UIAlertAction actionWithTitle:@"Import" style:UIAlertActionStyleDefault
                                        handler:^(UIAlertAction *) {
        [self import:text name:name pass:weak.textFields.firstObject.text pasted:pasted];
    }]];
    [self presentViewController:a animated:YES completion:nil];
}
@end
