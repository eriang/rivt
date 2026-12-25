// The iOS app around the shared rivt code: main loop, lifecycle, and the
// screens to pick, pair and show a session. Only sessions on a rivtd are
// possible; iOS apps can't start a shell.
//
// Launch arguments, mostly for the simulator:
//   --connect <name | host[:port]> [--session <name>] [-c <command>] [--debug]

#import <UIKit/UIKit.h>
#import <Network/Network.h>

#import "ssh_keys.h"

#include "core/config.h"
#include "core/debug.h"
#include "core/event_loop.h"
#include "core/window.h"
#include "net/identity.h"
#include "net/membership.h"
#include "net/pairing.h"
#include "net/rendezvous.h"
#include "platform/ios_backend.h"
#include "platform/keysym.h"
#include "remote/remote_client.h"

#include <cstdlib>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

using rivt::KeyMod;

static NSString *ns(const std::string &s) {
    NSString *r = [[NSString alloc] initWithBytes:s.data() length:s.size()
                                         encoding:NSUTF8StringEncoding];
    return r ? r : @"?";
}
static std::string str(NSString *s) { return s.UTF8String ? s.UTF8String : ""; }

// What to open. target is a device name or host[:port].
struct Target {
    std::string device;
    std::string session;
    uint32_t session_id = 0;  // that exact session
    bool fresh = false;       // a new session called `session`
    std::string command;      // for a new session's first pane
};

struct Resolved {
    bool ok = false;
    std::string error;
    std::vector<rivt::net::Candidate> candidates;
    std::string sig_id;
};

// Blocking (directory lookup over HTTPS): network queue only.
static Resolved resolve(const std::string &target) {
    Resolved r;
    if (target.find('.') == std::string::npos && target.find(':') == std::string::npos) {
        std::string url = rivt::net::rendezvous_url();
        if (url.empty()) { r.error = "Pair this device first to use device names."; return r; }
        if (auto id = rivt::net::Identity::load_or_create())
            rivt::net::sync_membership(*id, /*found_if_missing=*/false);
        rivt::net::DirEntry e;
        if (!rivt::net::lookup_device(url, target, e)) {
            r.error = target + " was not found in the device directory.";
            return r;
        }
        r.candidates = e.candidates;
        r.sig_id = e.sig_id;
    } else {
        std::string host = target;
        int port = 7433;
        auto c = target.rfind(':');
        if (c != std::string::npos) { port = atoi(target.c_str() + c + 1); host = target.substr(0, c); }
        if (host.empty() || port < 1 || port > 65535) { r.error = "Not a valid address."; return r; }
        r.candidates.push_back({host, (uint16_t)port, "direct"});
    }
    r.ok = true;
    return r;
}

// Blocking rivt calls, one at a time, off the main thread.
static dispatch_queue_t net_queue() {
    static dispatch_queue_t q = dispatch_queue_create("org.rivt.net", DISPATCH_QUEUE_SERIAL);
    return q;
}

// =================================================================
// RivtCore: event loop and the one open terminal. Main thread only.
// =================================================================

@interface RivtCore : NSObject
+ (instancetype)shared;
@property(nonatomic, readonly) rivt::EventLoop *loop;
// Called (after teardown) when the open terminal ends by itself.
// connected: it had reached the session before.
@property(nonatomic, copy) void (^onTerminalClosed)(BOOL connected);
// Called when the open terminal reaches its session.
@property(nonatomic, copy) void (^onTerminalConnected)(void);
- (BOOL)openTerminal:(const Target &)target resolved:(const Resolved &)resolved;
- (void)closeTerminal;
- (void)setActive:(BOOL)active;
@end

@implementation RivtCore {
    std::unique_ptr<rivt::EventLoop> _loop;
    std::unique_ptr<rivt::Window> _window;
    CADisplayLink *_link;
    dispatch_source_t _wake;
    nw_path_monitor_t _path;
    BOOL _active, _inTick, _connected;
}

+ (instancetype)shared {
    static RivtCore *c = [[RivtCore alloc] init];
    return c;
}

- (instancetype)init {
    if (!(self = [super init])) return nil;
    _loop = std::make_unique<rivt::EventLoop>();
    [RivtSshKeys.shared startWithLoop:_loop.get()];
    __weak RivtCore *weak = self;
    _loop->add_timer(600, [weak]() {
        RivtCore *me = weak;
        if (me && me->_window) me->_window->toggle_cursor_blink();
    }, true);

    // Frames come from the display link; network data in between is
    // handled as soon as the event loop's fd has something.
    _link = [CADisplayLink displayLinkWithTarget:self selector:@selector(tick)];
    _link.paused = YES;
    [_link addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
    _wake = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)_loop->backend_fd(), 0,
                                   dispatch_get_main_queue());
    dispatch_source_set_event_handler(_wake, ^{ [weak pump]; });
    dispatch_resume(_wake);

    rivt::Platform::set_connectivity_handler([weak](rivt::Platform::ConnEvent e) {
        RivtCore *me = weak;
        if (me && me->_window) me->_window->connectivity_event(e);
    });
    _path = nw_path_monitor_create();
    nw_path_monitor_set_queue(_path, dispatch_get_main_queue());
    nw_path_monitor_set_update_handler(_path, ^(nw_path_t path) {
        static int last = -1;
        int up = nw_path_get_status(path) == nw_path_status_satisfied;
        if (up == last) return;
        last = up;
        rivt::Platform::connectivity_handler()(up ? rivt::Platform::ConnEvent::PathUp
                                                  : rivt::Platform::ConnEvent::PathDown);
    });
    nw_path_monitor_start(_path);
    return self;
}

- (rivt::EventLoop *)loop { return _loop.get(); }

// Not re-entrant: a callback may open an alert or close the terminal.
- (void)pump {
    if (_inTick || !_active) return;
    _inTick = YES;
    _loop->poll(0);
    _inTick = NO;
    if (_window && !_connected && !_window->remote_offline()) {
        _connected = YES;
        if (_onTerminalConnected) _onTerminalConnected();
    }
    if (_window && _window->is_closing()) {
        _window.reset();
        if (_onTerminalClosed) _onTerminalClosed(_connected);
    }
}

- (void)tick {
    [self pump];
    if (_window && _active) _window->render_if_needed();
}

// iOS freezes the app soon after it leaves the screen, and GL calls are
// not allowed there. Same handling as a laptop with its lid closed.
- (void)setActive:(BOOL)active {
    if (active == _active) return;
    _active = active;
    _link.paused = !active;
    rivt::Platform::connectivity_handler()(active ? rivt::Platform::ConnEvent::Wake
                                                  : rivt::Platform::ConnEvent::Sleep);
}

- (BOOL)openTerminal:(const Target &)t resolved:(const Resolved &)r {
    _window.reset();
    auto win = std::make_unique<rivt::Window>(rivt::Config::load(), *_loop);
    win->set_command(t.command);
    if (!win->init_remote_quic(t.device, r.candidates, r.sig_id, rivt::net::rendezvous_url(),
                               t.session, t.fresh, t.session_id))
        return NO;
    win->on_close = [](rivt::Window *w) { w->mark_closing("closed"); };
    __weak RivtCore *weak = self;
    win->on_new_window = [weak]() {  // Cmd-N: back to the device list
        dispatch_async(dispatch_get_main_queue(), ^{
            RivtCore *me = weak;
            if (!me || !me->_window) return;
            [me closeTerminal];
            if (me->_onTerminalClosed) me->_onTerminalClosed(YES);
        });
    };
    _window = std::move(win);
    _connected = NO;
    return YES;
}

// The session lives on in rivtd.
- (void)closeTerminal {
    if (!_window) return;
    _window->mark_closing("left the terminal");
    _window.reset();
}
@end

// =================================================================
// Terminal screen
// =================================================================

@interface RivtTerminalController : UIViewController
- (instancetype)initWithTarget:(const Target &)target;
@end

@implementation RivtTerminalController {
    Target _target;
    RivtTermView *_term;
    UIButton *_ctrl, *_alt;
    UILabel *_status;
    NSTimer *_repeat;
    BOOL _started;
}

- (instancetype)initWithTarget:(const Target &)target {
    if ((self = [super initWithNibName:nil bundle:nil])) _target = target;
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.title = ns(_target.device);
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"ellipsis.circle"] menu:[self actionMenu]];
    self.navigationItem.rightBarButtonItem.accessibilityLabel = @"Actions";

    _term = [[RivtTermView alloc] initWithFrame:self.view.bounds];
    UIView *bar = [self keyBar];
    _status = [[UILabel alloc] init];
    _status.textColor = UIColor.secondaryLabelColor;
    _status.text = @"Connecting\u2026";
    for (UIView *v in @[_term, bar, _status]) {
        v.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:v];
    }
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_term.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [_term.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [_term.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],
        [_term.bottomAnchor constraintEqualToAnchor:bar.topAnchor],
        [bar.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [bar.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],
        [bar.heightAnchor constraintEqualToConstant:44],
        // Follows the on-screen keyboard; the safe area without one.
        [bar.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor],
        [_status.centerXAnchor constraintEqualToAnchor:_term.centerXAnchor],
        [_status.centerYAnchor constraintEqualToAnchor:_term.centerYAnchor],
    ]];
    __weak RivtTerminalController *weak = self;
    _term.onLatchChanged = ^{ [weak updateLatches]; };
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    // Swiping right in the terminal must not leave it.
    self.navigationController.interactivePopGestureRecognizer.enabled = NO;
    if (@available(iOS 26.0, *))
        self.navigationController.interactiveContentPopGestureRecognizer.enabled = NO;
    if (_started) return;
    _started = YES;
    __weak RivtTerminalController *weak = self;
    std::string device = _target.device;
    dispatch_async(net_queue(), ^{
        Resolved r = resolve(device);
        dispatch_async(dispatch_get_main_queue(), ^{ [weak connect:r]; });
    });
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    if (!self.isMovingFromParentViewController) return;
    RivtCore.shared.onTerminalClosed = nil;
    RivtCore.shared.onTerminalConnected = nil;
    [RivtCore.shared closeTerminal];
    rivt::IosBackend::set_title_handler(nullptr);
    self.navigationController.interactivePopGestureRecognizer.enabled = YES;
    if (@available(iOS 26.0, *))
        self.navigationController.interactiveContentPopGestureRecognizer.enabled = YES;
}

- (void)connect:(Resolved)r {
    if (self.navigationController.topViewController != self) return;  // left meanwhile
    if (!r.ok) { [self failed:ns(r.error)]; return; }
    __weak RivtTerminalController *weak = self;
    rivt::IosBackend::set_host_view((__bridge void *)_term);
    rivt::IosBackend::set_title_handler([weak](const std::string &t) { weak.title = ns(t); });
    RivtCore.shared.onTerminalClosed = ^(BOOL connected) {
        if (connected) [weak leave];
        else [weak failed:@"The machine didn't answer, or it doesn't know this device. "
                           "Check that rivtd is running there and that both are paired."];
    };
    RivtCore.shared.onTerminalConnected = ^{
        RivtTerminalController *me = weak;
        if (me) me->_status.hidden = YES;
    };
    if (![RivtCore.shared openTerminal:_target resolved:r]) {
        [self failed:@"Could not start the connection."];
        return;
    }
    [_term becomeFirstResponder];
}

- (void)failed:(NSString *)why {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Can't connect" message:why
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault
                                        handler:^(UIAlertAction *) { [self leave]; }]];
    [self presentViewController:a animated:YES completion:nil];
}

- (void)leave { [self.navigationController popViewControllerAnimated:YES]; }

// ---- Actions: the desktop's Cmd shortcuts ----

- (UIMenu *)actionMenu {
    __weak RivtTerminalController *weak = self;
    auto item = ^UIAction *(NSString *title, NSString *icon, uint32_t keysym) {
        return [UIAction actionWithTitle:title image:[UIImage systemImageNamed:icon] identifier:nil
                                 handler:^(UIAction *) {
            RivtTerminalController *me = weak;
            if (me) [me->_term sendKeysym:keysym mods:KeyMod::Super text:nil];
        }];
    };
    UIMenu *edit = [UIMenu menuWithTitle:@"" image:nil identifier:nil
                                 options:UIMenuOptionsDisplayInline children:@[
        item(@"Paste", @"doc.on.clipboard", XKB_KEY_v),
        item(@"Find", @"magnifyingglass", XKB_KEY_f),
    ]];
    UIMenu *panes = [UIMenu menuWithTitle:@"" image:nil identifier:nil
                                  options:UIMenuOptionsDisplayInline children:@[
        item(@"New Tab", @"plus.square.on.square", XKB_KEY_t),
        item(@"Split Right", @"rectangle.split.2x1", XKB_KEY_d),
        item(@"Split Down", @"rectangle.split.1x2", XKB_KEY_e),
        item(@"Zoom Pane", @"arrow.up.left.and.arrow.down.right", XKB_KEY_z),
        item(@"Close Pane", @"xmark.square", XKB_KEY_w),
    ]];
    UIMenu *font = [UIMenu menuWithTitle:@"" image:nil identifier:nil
                                 options:UIMenuOptionsDisplayInline children:@[
        item(@"Bigger Text", @"textformat.size.larger", XKB_KEY_plus),
        item(@"Smaller Text", @"textformat.size.smaller", XKB_KEY_minus),
    ]];
    return [UIMenu menuWithChildren:@[edit, panes, font]];
}

// ---- Key bar: what the on-screen keyboard lacks ----

- (UIButton *)barButton:(NSString *)title label:(NSString *)label {
    UIButtonConfiguration *c = [UIButtonConfiguration grayButtonConfiguration];
    c.title = title;
    c.contentInsets = NSDirectionalEdgeInsetsMake(6, 12, 6, 12);
    c.baseForegroundColor = UIColor.labelColor;
    UIButton *b = [UIButton buttonWithConfiguration:c primaryAction:nil];
    b.accessibilityLabel = label;
    return b;
}

- (UIButton *)key:(NSString *)title label:(NSString *)label keysym:(uint32_t)keysym text:(NSString *)text {
    UIButton *b = [self barButton:title label:label];
    __weak RivtTerminalController *weak = self;
    void (^send)(void) = ^{
        RivtTerminalController *me = weak;
        if (me) [me->_term sendKeysym:keysym mods:KeyMod::NoMod text:text];
    };
    [b addAction:[UIAction actionWithHandler:^(UIAction *) {
        send();
        [weak startRepeat:send];
    }] forControlEvents:UIControlEventTouchDown];
    [b addAction:[UIAction actionWithHandler:^(UIAction *) { [weak startRepeat:nil]; }]
        forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside |
                         UIControlEventTouchCancel];
    return b;
}

- (void)startRepeat:(void (^)(void))send {
    [_repeat invalidate];
    _repeat = nil;
    if (!send) return;
    __weak RivtTerminalController *weak = self;
    _repeat = [NSTimer scheduledTimerWithTimeInterval:0.4 repeats:NO block:^(NSTimer *) {
        RivtTerminalController *me = weak;
        if (me) me->_repeat = [NSTimer scheduledTimerWithTimeInterval:0.05 repeats:YES
                                                                block:^(NSTimer *) { send(); }];
    }];
}

- (UIButton *)latch:(NSString *)title mod:(KeyMod)mod {
    UIButton *b = [self barButton:title label:title];
    __weak RivtTerminalController *weak = self;
    [b addAction:[UIAction actionWithHandler:^(UIAction *) {
        RivtTerminalController *me = weak;
        if (!me) return;
        me->_term.latchedMods = (KeyMod)((uint8_t)me->_term.latchedMods ^ (uint8_t)mod);
        [me updateLatches];
    }] forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)updateLatches {
    auto show = [](UIButton *b, bool on) {
        UIButtonConfiguration *c = b.configuration;
        c.baseBackgroundColor = on ? UIColor.systemBlueColor : nil;
        b.configuration = c;
        b.selected = on;
    };
    show(_ctrl, _term.latchedMods & KeyMod::Ctrl);
    show(_alt, _term.latchedMods & KeyMod::Alt);
}

- (UIView *)keyBar {
    _ctrl = [self latch:@"ctrl" mod:KeyMod::Ctrl];
    _alt = [self latch:@"alt" mod:KeyMod::Alt];
    UIButton *kbd = [self barButton:@"\u2328" label:@"Keyboard"];
    __weak RivtTerminalController *weak = self;
    [kbd addAction:[UIAction actionWithHandler:^(UIAction *) {
        RivtTerminalController *me = weak;
        if (!me) return;
        if (me->_term.isFirstResponder) [me->_term resignFirstResponder];
        else [me->_term becomeFirstResponder];
    }] forControlEvents:UIControlEventTouchUpInside];

    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self key:@"esc" label:@"Escape" keysym:XKB_KEY_Escape text:nil],
        [self key:@"tab" label:@"Tab" keysym:XKB_KEY_Tab text:@"\t"],
        _ctrl, _alt,
        [self key:@"\u2190" label:@"Left" keysym:XKB_KEY_Left text:nil],
        [self key:@"\u2193" label:@"Down" keysym:XKB_KEY_Down text:nil],
        [self key:@"\u2191" label:@"Up" keysym:XKB_KEY_Up text:nil],
        [self key:@"\u2192" label:@"Right" keysym:XKB_KEY_Right text:nil],
        [self key:@"|" label:@"Pipe" keysym:'|' text:@"|"],
        [self key:@"/" label:@"Slash" keysym:'/' text:@"/"],
        [self key:@"~" label:@"Tilde" keysym:'~' text:@"~"],
        [self key:@"-" label:@"Dash" keysym:'-' text:@"-"],
        kbd,
    ]];
    row.spacing = 6;
    row.alignment = UIStackViewAlignmentCenter;
    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.showsHorizontalScrollIndicator = NO;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    [scroll addSubview:row];
    [NSLayoutConstraint activateConstraints:@[
        [row.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:8],
        [row.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-8],
        [row.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor],
        [row.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor],
        [row.heightAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.heightAnchor],
    ]];
    return scroll;
}
@end

// =================================================================
// Session list of one device
// =================================================================

static void ask(UIViewController *vc, NSString *title, NSString *message, NSString *placeholder,
                NSString *button, void (^done)(NSString *)) {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:message
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *f) {
        f.placeholder = placeholder;
        f.autocorrectionType = UITextAutocorrectionTypeNo;
        f.autocapitalizationType = UITextAutocapitalizationTypeNone;
        f.smartDashesType = UITextSmartDashesTypeNo;
    }];
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    __weak UIAlertController *weak = a;
    [a addAction:[UIAlertAction actionWithTitle:button style:UIAlertActionStyleDefault
                                        handler:^(UIAlertAction *) {
        done([weak.textFields.firstObject.text
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]);
    }]];
    [vc presentViewController:a animated:YES completion:nil];
}

@interface RivtSessionsController : UITableViewController
- (instancetype)initWithDevice:(const std::string &)device;
@end

@implementation RivtSessionsController {
    std::string _device;
    std::unique_ptr<rivt::RemoteClient> _client;
    std::vector<rivt::RemoteSessionInfo> _sessions;
    NSString *_note;
}

- (instancetype)initWithDevice:(const std::string &)device {
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        _device = device;
        self.title = ns(device);
    }
    return self;
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self load];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    _client.reset();
}

- (void)load {
    _client.reset();
    _sessions.clear();
    _note = @"Loading sessions\u2026";
    [self.tableView reloadData];
    __weak RivtSessionsController *weak = self;
    std::string device = _device;
    dispatch_async(net_queue(), ^{
        Resolved r = resolve(device);
        dispatch_async(dispatch_get_main_queue(), ^{ [weak query:r]; });
    });
}

- (void)note:(NSString *)note {
    _note = note;
    [self.tableView reloadData];
}

- (void)query:(Resolved)r {
    if (self.navigationController.topViewController != self) return;
    if (!r.ok) { [self note:ns(r.error)]; return; }
    _client = std::make_unique<rivt::RemoteClient>(*RivtCore.shared.loop);
    rivt::RemoteClient *c = _client.get();
    __weak RivtSessionsController *weak = self;
    c->on_hello_ok = [c]() { c->list_sessions(); };
    c->on_session_list = [weak, c](const std::vector<rivt::RemoteSessionInfo> &list) {
        c->close();  // the object itself goes later, off this callback
        RivtSessionsController *me = weak;
        if (!me) return;
        me->_sessions = list;
        [me note:list.empty() ? @"No sessions on this device yet." : nil];
    };
    c->on_disconnect = [weak]() {
        RivtSessionsController *me = weak;
        if (me && me->_sessions.empty()) [me note:@"This device can't be reached right now."];
    };
    rivt::RemoteEndpoint ep;
    ep.candidates = r.candidates;
    ep.peer_sig_id = r.sig_id;
    ep.rendezvous = rivt::net::rendezvous_url();
    if (!c->connect(ep, false)) { [self note:@"This device can't be reached right now."]; return; }
    c->hello();
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)t { (void)t; return 2; }
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? (NSInteger)_sessions.size() : 1;
}
- (NSString *)tableView:(UITableView *)t titleForHeaderInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? @"Sessions" : nil;
}
- (NSString *)tableView:(UITableView *)t titleForFooterInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? _note : nil;
}

- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)p {
    (void)t;
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault
                                                   reuseIdentifier:nil];
    UIListContentConfiguration *c = [UIListContentConfiguration valueCellConfiguration];
    if (p.section == 0) {
        const auto &s = _sessions[(size_t)p.row];
        c.text = ns(s.name);
        c.secondaryText = [NSString stringWithFormat:@"%u pane%s", s.npanes, s.npanes == 1 ? "" : "s"];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    } else {
        c.text = @"New Session\u2026";
        c.image = [UIImage systemImageNamed:@"plus"];
    }
    cell.contentConfiguration = c;
    return cell;
}

- (void)tableView:(UITableView *)t didSelectRowAtIndexPath:(NSIndexPath *)p {
    [t deselectRowAtIndexPath:p animated:YES];
    Target target;
    target.device = _device;
    if (p.section == 0) {
        target.session = _sessions[(size_t)p.row].name;
        target.session_id = _sessions[(size_t)p.row].id;
        [self open:target];
        return;
    }
    __weak RivtSessionsController *weak = self;
    ask(self, @"New Session", nil, @"Name (optional)", @"Create", ^(NSString *name) {
        Target n = target;
        n.session = str(name);
        n.fresh = true;
        [weak open:n];
    });
}

- (void)open:(Target)target {
    [self.navigationController pushViewController:[[RivtTerminalController alloc] initWithTarget:target]
                                         animated:YES];
}
@end

// =================================================================
// Device list
// =================================================================

@interface RivtDevicesController : UITableViewController
@end

@implementation RivtDevicesController {
    std::vector<rivt::net::RosterDevice> _roster;
    NSString *_note;
}

- (instancetype)init {
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) self.title = @"rivt";
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationController.navigationBar.prefersLargeTitles = YES;
    self.refreshControl = [[UIRefreshControl alloc] init];
    [self.refreshControl addTarget:self action:@selector(reload)
                  forControlEvents:UIControlEventValueChanged];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reload];
}

- (void)reload {
    if (rivt::net::rendezvous_url().empty()) {
        _note = @"This device isn't paired. Run \u201crivt pair\u201d on one of your machines, "
                 "then choose Pair with a Code here.";
        [self.refreshControl endRefreshing];
        [self.tableView reloadData];
        return;
    }
    __weak RivtDevicesController *weak = self;
    dispatch_async(net_queue(), ^{
        std::vector<rivt::net::RosterDevice> r;
        bool ok = rivt::net::list_devices(rivt::net::rendezvous_url(), r);
        dispatch_async(dispatch_get_main_queue(), ^{
            RivtDevicesController *me = weak;
            if (!me) return;
            if (ok) me->_roster = r;
            me->_note = ok ? (r.empty() ? @"No devices are running rivtd yet." : nil)
                           : @"The device directory can't be reached.";
            [me.refreshControl endRefreshing];
            [me.tableView reloadData];
        });
    });
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)t { (void)t; return 2; }
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? (NSInteger)_roster.size() : 3;
}
- (NSString *)tableView:(UITableView *)t titleForHeaderInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? @"Devices" : nil;
}
- (NSString *)tableView:(UITableView *)t titleForFooterInSection:(NSInteger)s {
    (void)t;
    return s == 0 ? _note : nil;
}

- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)p {
    (void)t;
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault
                                                   reuseIdentifier:nil];
    UIListContentConfiguration *c = [UIListContentConfiguration valueCellConfiguration];
    if (p.section == 0) {
        const auto &d = _roster[(size_t)p.row];
        bool online = (int64_t)time(nullptr) * 1000 - d.last_seen_ms < 90000;
        c.text = ns(d.name);
        c.secondaryText = online ? @"online" : @"offline";
        c.image = [UIImage systemImageNamed:online ? @"circle.fill" : @"circle"];
        c.imageProperties.tintColor = online ? UIColor.systemGreenColor : UIColor.tertiaryLabelColor;
        c.imageProperties.maximumSize = CGSizeMake(12, 12);
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    } else {
        c.text = @[@"Connect to an Address\u2026", @"Pair with a Code\u2026", @"SSH Keys"][(NSUInteger)p.row];
        c.image = [UIImage systemImageNamed:@[@"network", @"link", @"key"][(NSUInteger)p.row]];
        if (p.row == 2) cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    }
    cell.contentConfiguration = c;
    return cell;
}

- (void)tableView:(UITableView *)t didSelectRowAtIndexPath:(NSIndexPath *)p {
    [t deselectRowAtIndexPath:p animated:YES];
    if (p.section == 0) { [self show:_roster[(size_t)p.row].name]; return; }
    if (p.row == 2) {
        [self.navigationController pushViewController:[[RivtSshKeysController alloc] init] animated:YES];
        return;
    }
    __weak RivtDevicesController *weak = self;
    if (p.row == 0) {
        ask(self, @"Connect to an Address", @"The machine must already trust this device.",
            @"host or host:port", @"Connect", ^(NSString *a) {
            // Without a dot or port it would be taken for a device name.
            std::string addr = str(a);
            if (addr.empty()) return;
            if (addr.find(':') == std::string::npos) addr += ":7433";
            [weak show:addr];
        });
    } else {
        ask(self, @"Pair with a Code", @"Run \u201crivt pair\u201d on one of your machines and "
            "enter the code it prints.", @"rivt1_\u2026", @"Pair",
            ^(NSString *code) { [weak pair:str(code)]; });
    }
}

- (void)show:(const std::string &)device {
    [self.navigationController pushViewController:[[RivtSessionsController alloc] initWithDevice:device]
                                         animated:YES];
}

// Waits (up to 10 minutes) for approval on the other device.
- (void)pair:(std::string)code {
    if (code.empty()) return;
    auto id = std::shared_ptr<rivt::net::Identity>(rivt::net::Identity::load_or_create());
    if (!id) return;
    UIAlertController *wait = [UIAlertController alertControllerWithTitle:@"Waiting for Approval"
        message:[NSString stringWithFormat:@"Approve this device on the other machine.\n\n"
                                            "Name: %s\nFingerprint: %@",
                                           getenv("RIVT_DEVICE_NAME"), ns(id->fingerprint())]
        preferredStyle:UIAlertControllerStyleAlert];
    [self presentViewController:wait animated:YES completion:nil];
    // Not net_queue(): that would hold up everything else meanwhile.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        bool ok = rivt::net::pair_join(code, *id);
        dispatch_async(dispatch_get_main_queue(), ^{
            [wait dismissViewControllerAnimated:YES completion:^{
                if (ok) { [self reload]; return; }
                UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Pairing Failed"
                    message:@"Check the code and the network, and try again with a new code."
                    preferredStyle:UIAlertControllerStyleAlert];
                [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault
                                                    handler:nil]];
                [self presentViewController:a animated:YES completion:nil];
            }];
        });
    });
}
@end

// =================================================================
// App and scene
// =================================================================

@interface RivtSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation RivtSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session
      options:(UISceneConnectionOptions *)options {
    (void)session; (void)options;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    UINavigationController *nav = [[UINavigationController alloc]
        initWithRootViewController:[[RivtDevicesController alloc] init]];
    self.window.rootViewController = nav;
    [self.window makeKeyAndVisible];

    NSArray<NSString *> *args = NSProcessInfo.processInfo.arguments;
    auto value = ^std::string(NSString *flag) {
        NSUInteger i = [args indexOfObject:flag];
        return i != NSNotFound && i + 1 < args.count ? str(args[i + 1]) : std::string();
    };
    Target t;
    t.device = value(@"--connect");
    if (t.device.empty()) return;
    t.session = value(@"--session");
    t.command = value(@"-c");
    t.fresh = !t.command.empty() && t.session.empty();
    [nav pushViewController:[[RivtTerminalController alloc] initWithTarget:t] animated:NO];
}
- (void)sceneDidBecomeActive:(UIScene *)scene { (void)scene; [RivtSshKeys.shared unlockAtStart]; }
- (void)sceneWillEnterForeground:(UIScene *)scene { (void)scene; [RivtCore.shared setActive:YES]; }
- (void)sceneDidEnterBackground:(UIScene *)scene { (void)scene; [RivtCore.shared setActive:NO]; }
@end

@interface RivtAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation RivtAppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)app; (void)options;
    // Only Library/ and Documents/ are writable in the app's home, so the
    // desktop's ~/.config and ~/.local are moved there.
    NSURL *lib = [NSFileManager.defaultManager URLForDirectory:NSApplicationSupportDirectory
                                                      inDomain:NSUserDomainMask
                                             appropriateForURL:nil create:YES error:nil];
    auto dir = ^(const char *env, NSString *name) {
        NSURL *u = [lib URLByAppendingPathComponent:name isDirectory:YES];
        [NSFileManager.defaultManager createDirectoryAtURL:u withIntermediateDirectories:YES
                                                attributes:nil error:nil];
        // The device key identifies this device: keep it out of backups.
        [u setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
        setenv(env, u.fileSystemRepresentation, 1);
    };
    dir("XDG_CONFIG_HOME", @"config");
    dir("XDG_STATE_HOME", @"state");
    dir("XDG_DATA_HOME", @"data");
    // OpenSSL finds no system certificates on iOS.
    if (NSString *ca = [NSBundle.mainBundle pathForResource:@"cacert" ofType:@"pem"])
        setenv("SSL_CERT_FILE", ca.fileSystemRepresentation, 1);
    // Goes into the pairing request; iOS gives apps only the model name.
    NSMutableString *name = [NSMutableString string];
    for (NSString *part in [UIDevice.currentDevice.name.lowercaseString
             componentsSeparatedByCharactersInSet:
                 [NSCharacterSet characterSetWithCharactersInString:
                     @"abcdefghijklmnopqrstuvwxyz0123456789"].invertedSet])
        if (part.length) [name appendFormat:@"%s%@", name.length ? "-" : "", part];
    setenv("RIVT_DEVICE_NAME", name.length ? name.UTF8String : "ios", 1);

    if ([NSProcessInfo.processInfo.arguments containsObject:@"--debug"]) rivt::debug_enabled() = true;
    return YES;
}
@end

int main(int argc, char *argv[]) {
    signal(SIGPIPE, SIG_IGN);
    setlocale(LC_CTYPE, "");
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([RivtAppDelegate class]));
    }
}
