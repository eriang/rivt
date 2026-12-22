// iOS platform backend: an OpenGL ES view plus keyboard and touch input,
// translated to the same KeyEvent/MouseEvent the desktop backends send.
// The app around it (screens, main loop, lifecycle) is ios/app.mm.

#import <UIKit/UIKit.h>
#import <OpenGLES/EAGL.h>
#import <OpenGLES/ES3/gl.h>

#include "platform/ios_backend.h"
#include "platform/keysym.h"
#include "core/debug.h"

#include <algorithm>
#include <cmath>

using rivt::KeyMod;

namespace {
__weak RivtTermView *g_host_view = nil;
std::function<void(const std::string &)> g_title_handler;

NSString *to_ns(const std::string &s) {
    return [[NSString alloc] initWithBytes:s.data() length:s.size() encoding:NSUTF8StringEncoding];
}
} // namespace

// =================================================================
// IosBackend
// =================================================================

namespace rivt {

struct IosBackend::Impl {
    __weak RivtTermView *view = nil;
    EAGLContext *gl = nil;
    GLuint fbo = 0, rbo = 0;
};

IosBackend::IosBackend() : m_impl(new Impl) {}

IosBackend::~IosBackend() {
    destroy_window();
    delete m_impl;
}

void IosBackend::set_host_view(void *view) {
    g_host_view = (__bridge RivtTermView *)view;
}

void IosBackend::set_title_handler(std::function<void(const std::string &)> handler) {
    g_title_handler = std::move(handler);
}

bool IosBackend::create_window(int, int, const std::string &title) {
    RivtTermView *v = g_host_view;
    if (!v) return false;
    m_impl->view = v;
    v.backend = this;
    CGFloat s = v.contentScaleFactor;
    m_w = std::max(1, (int)(v.bounds.size.width * s));
    m_h = std::max(1, (int)(v.bounds.size.height * s));
    set_title(title);
    return true;
}

void IosBackend::destroy_window() {
    if (m_impl->view.backend == this) m_impl->view.backend = nullptr;
    m_impl->view = nil;
    if (m_impl->gl) {
        [EAGLContext setCurrentContext:m_impl->gl];
        if (m_impl->fbo) glDeleteFramebuffers(1, &m_impl->fbo);
        if (m_impl->rbo) glDeleteRenderbuffers(1, &m_impl->rbo);
        [EAGLContext setCurrentContext:nil];
        m_impl->gl = nil;
    }
}

void IosBackend::set_title(const std::string &title) {
    if (g_title_handler) g_title_handler(title);
}

void IosBackend::get_size(int &width, int &height) {
    width = m_w;
    height = m_h;
}

float IosBackend::get_dpi_scale() {
    RivtTermView *v = m_impl->view;
    return v ? (float)v.contentScaleFactor : 2.0f;
}

bool IosBackend::create_gl_context() {
    m_impl->gl = [[EAGLContext alloc] initWithAPI:kEAGLRenderingAPIOpenGLES3];
    if (!m_impl->gl) {
        rivt::logmsg("ios: no OpenGL ES 3 context\n");
        return false;
    }
    [EAGLContext setCurrentContext:m_impl->gl];
    glGenFramebuffers(1, &m_impl->fbo);
    glGenRenderbuffers(1, &m_impl->rbo);
    rebuild_drawable();
    return glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
}

// (Re)allocate the color buffer from the layer's current size.
void IosBackend::rebuild_drawable() {
    glBindFramebuffer(GL_FRAMEBUFFER, m_impl->fbo);
    glBindRenderbuffer(GL_RENDERBUFFER, m_impl->rbo);
    [m_impl->gl renderbufferStorage:GL_RENDERBUFFER
                       fromDrawable:(CAEAGLLayer *)m_impl->view.layer];
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, m_impl->rbo);
    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        rivt::logmsg("ios: incomplete framebuffer (%dx%d)\n", m_w, m_h);
    m_drawable_dirty = false;
}

void IosBackend::make_current() {
    [EAGLContext setCurrentContext:m_impl->gl];
    if (m_drawable_dirty) rebuild_drawable();
    glBindFramebuffer(GL_FRAMEBUFFER, m_impl->fbo);
}

void IosBackend::swap_buffers() {
    glBindRenderbuffer(GL_RENDERBUFFER, m_impl->rbo);
    [m_impl->gl presentRenderbuffer:GL_RENDERBUFFER];
}

void IosBackend::view_resized(int w, int h) {
    if (w < 1 || h < 1 || (w == m_w && h == m_h)) return;
    m_w = w;
    m_h = h;
    m_drawable_dirty = true;
    // on_resize can touch GL state (viewport, glyph atlas).
    [EAGLContext setCurrentContext:m_impl->gl];
    if (on_resize) on_resize(w, h);
}

void IosBackend::set_clipboard(const std::string &text, bool) {
    if (NSString *s = to_ns(text)) UIPasteboard.generalPasteboard.string = s;
}

std::string IosBackend::get_clipboard(bool) {
    const char *s = UIPasteboard.generalPasteboard.string.UTF8String;
    return s ? s : "";
}

std::string IosBackend::get_clipboard_data(const std::string &mime_type, bool primary) {
    if (mime_type.empty() || mime_type == "text/plain") return get_clipboard(primary);
    if (mime_type == "image/png") {
        UIImage *img = UIPasteboard.generalPasteboard.image;
        NSData *png = img ? UIImagePNGRepresentation(img) : nil;
        if (png.length) return std::string((const char *)png.bytes, png.length);
    }
    return {};
}

} // namespace rivt

// =================================================================
// Hardware keys
// =================================================================

namespace {

// Keys that don't produce text; 0 for the rest.
uint32_t special_keysym(UIKeyboardHIDUsage code) {
    if (code >= UIKeyboardHIDUsageKeyboardF1 && code <= UIKeyboardHIDUsageKeyboardF12)
        return XKB_KEY_F1 + (uint32_t)(code - UIKeyboardHIDUsageKeyboardF1);
    switch (code) {
        case UIKeyboardHIDUsageKeyboardEscape:             return XKB_KEY_Escape;
        case UIKeyboardHIDUsageKeyboardReturnOrEnter:      return XKB_KEY_Return;
        case UIKeyboardHIDUsageKeypadEnter:                return XKB_KEY_KP_Enter;
        case UIKeyboardHIDUsageKeyboardTab:                return XKB_KEY_Tab;
        case UIKeyboardHIDUsageKeyboardDeleteOrBackspace:  return XKB_KEY_BackSpace;
        case UIKeyboardHIDUsageKeyboardDeleteForward:      return XKB_KEY_Delete;
        case UIKeyboardHIDUsageKeyboardInsert:             return XKB_KEY_Insert;
        case UIKeyboardHIDUsageKeyboardHome:               return XKB_KEY_Home;
        case UIKeyboardHIDUsageKeyboardEnd:                return XKB_KEY_End;
        case UIKeyboardHIDUsageKeyboardPageUp:             return XKB_KEY_Page_Up;
        case UIKeyboardHIDUsageKeyboardPageDown:           return XKB_KEY_Page_Down;
        case UIKeyboardHIDUsageKeyboardLeftArrow:          return XKB_KEY_Left;
        case UIKeyboardHIDUsageKeyboardRightArrow:         return XKB_KEY_Right;
        case UIKeyboardHIDUsageKeyboardUpArrow:            return XKB_KEY_Up;
        case UIKeyboardHIDUsageKeyboardDownArrow:          return XKB_KEY_Down;
        default: return 0;
    }
}

KeyMod translate_mods(UIKeyModifierFlags f) {
    KeyMod m = KeyMod::NoMod;
    if (f & UIKeyModifierShift)     m = m | KeyMod::Shift;
    if (f & UIKeyModifierControl)   m = m | KeyMod::Ctrl;
    if (f & UIKeyModifierAlternate) m = m | KeyMod::Alt;
    if (f & UIKeyModifierCommand)   m = m | KeyMod::Super;
    return m;
}

uint32_t first_codepoint(NSString *s) {
    if (s.length == 0) return 0;
    unichar c = [s characterAtIndex:0];
    if (CFStringIsSurrogateHighCharacter(c) && s.length > 1)
        return CFStringGetLongCharacterForSurrogatePair(c, [s characterAtIndex:1]);
    return c;
}

constexpr NSTimeInterval kRepeatDelay = 0.4, kRepeatInterval = 0.035;

} // namespace

// =================================================================
// RivtTermView
// =================================================================

@interface RivtTermView () <UIGestureRecognizerDelegate>
@end

@implementation RivtTermView {
    NSTimer *_repeat;
    UIKeyboardHIDUsage _repeatCode;
    CGFloat _scrollRest;   // px scrolled but not yet worth a line
    CGFloat _pinchBase;
}

+ (Class)layerClass { return [CAEAGLLayer class]; }

- (instancetype)initWithFrame:(CGRect)frame {
    if (!(self = [super initWithFrame:frame])) return nil;
    CAEAGLLayer *l = (CAEAGLLayer *)self.layer;
    l.opaque = YES;
    l.drawableProperties = @{kEAGLDrawablePropertyRetainedBacking: @NO,
                             kEAGLDrawablePropertyColorFormat: kEAGLColorFormatRGBA8};
    self.contentScaleFactor = UIScreen.mainScreen.scale;
    self.multipleTouchEnabled = YES;
    self.accessibilityIdentifier = @"terminal";
    self.isAccessibilityElement = YES;

    [self addGestureRecognizer:[[UITapGestureRecognizer alloc]
        initWithTarget:self action:@selector(tapped:)]];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc]
        initWithTarget:self action:@selector(panned:)];
    pan.allowedScrollTypesMask = UIScrollTypeMaskAll;  // trackpad and wheel too
    [self addGestureRecognizer:pan];
    UILongPressGestureRecognizer *hold = [[UILongPressGestureRecognizer alloc]
        initWithTarget:self action:@selector(held:)];
    hold.minimumPressDuration = 0.35;
    [self addGestureRecognizer:hold];
    [self addGestureRecognizer:[[UIPinchGestureRecognizer alloc]
        initWithTarget:self action:@selector(pinched:)]];
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    if (!_backend) return;
    CGFloat s = self.contentScaleFactor;
    _backend->view_resized((int)(self.bounds.size.width * s), (int)(self.bounds.size.height * s));
}

- (void)setBackend:(rivt::IosBackend *)backend {
    _backend = backend;
    if (!backend) [self stopRepeat];
}

// ---------------- Keyboard ----------------

- (BOOL)canBecomeFirstResponder { return YES; }

- (BOOL)becomeFirstResponder {
    BOOL ok = [super becomeFirstResponder];
    if (ok && _backend && _backend->on_focus) _backend->on_focus(true);
    return ok;
}

- (BOOL)resignFirstResponder {
    [self stopRepeat];
    BOOL ok = [super resignFirstResponder];
    if (ok && _backend && _backend->on_focus) _backend->on_focus(false);
    return ok;
}

- (void)sendKeysym:(uint32_t)keysym mods:(KeyMod)mods text:(NSString *)text {
    if (!_backend || !_backend->on_key) return;
    rivt::KeyEvent ke{};
    ke.keysym = keysym;
    ke.mods = mods | _latchedMods;
    if (const char *t = text.UTF8String) ke.text = t;
    ke.pressed = true;
    if (_latchedMods != KeyMod::NoMod) {
        _latchedMods = KeyMod::NoMod;
        if (_onLatchChanged) _onLatchChanged();
    }
    _backend->on_key(ke);
}

// UIKeyInput: text from the on-screen keyboard, and from a hardware one
// for keys that pressesBegan passes on.
- (BOOL)hasText { return YES; }

- (void)insertText:(NSString *)text {
    if ([text isEqualToString:@"\n"])
        [self sendKeysym:XKB_KEY_Return mods:KeyMod::NoMod text:@"\r"];
    else if ([text isEqualToString:@"\t"])
        [self sendKeysym:XKB_KEY_Tab mods:KeyMod::NoMod text:text];
    else
        [self sendKeysym:first_codepoint(text) mods:KeyMod::NoMod text:text];
}

- (void)deleteBackward {
    [self sendKeysym:XKB_KEY_BackSpace mods:KeyMod::NoMod text:nil];
}

// UITextInputTraits: a terminal wants the characters as typed.
- (UITextAutocorrectionType)autocorrectionType { return UITextAutocorrectionTypeNo; }
- (UITextAutocapitalizationType)autocapitalizationType { return UITextAutocapitalizationTypeNone; }
- (UITextSpellCheckingType)spellCheckingType { return UITextSpellCheckingTypeNo; }
- (UITextSmartQuotesType)smartQuotesType { return UITextSmartQuotesTypeNo; }
- (UITextSmartDashesType)smartDashesType { return UITextSmartDashesTypeNo; }
- (UITextSmartInsertDeleteType)smartInsertDeleteType { return UITextSmartInsertDeleteTypeNo; }
- (UIKeyboardAppearance)keyboardAppearance { return UIKeyboardAppearanceDark; }

// Returns NO for keys that should become text the normal way, so that
// layouts, dead keys and Option combinations work.
- (BOOL)handleKey:(UIKey *)key {
    KeyMod mods = translate_mods(key.modifierFlags);
    if (uint32_t sym = special_keysym(key.keyCode)) {
        [self sendKeysym:sym mods:mods text:nil];
        return YES;
    }
    if (!(mods & KeyMod::Ctrl) && !(mods & KeyMod::Super)) return NO;
    NSString *plain = key.charactersIgnoringModifiers;
    if (plain.length == 0) return NO;  // a modifier on its own
    [self sendKeysym:first_codepoint(plain) mods:mods text:plain];
    return YES;
}

- (void)pressesBegan:(NSSet<UIPress *> *)presses withEvent:(UIPressesEvent *)event {
    BOOL handled = NO;
    for (UIPress *p in presses) {
        if (!p.key || ![self handleKey:p.key]) continue;
        handled = YES;
        // UIKit repeats text input, not raw presses.
        [self stopRepeat];
        UIKey *key = p.key;
        _repeatCode = key.keyCode;
        __weak RivtTermView *weak = self;
        _repeat = [NSTimer scheduledTimerWithTimeInterval:kRepeatDelay repeats:NO
                                                    block:^(NSTimer *) {
            RivtTermView *me = weak;
            if (!me) return;
            me->_repeat = [NSTimer scheduledTimerWithTimeInterval:kRepeatInterval repeats:YES
                                                            block:^(NSTimer *t) {
                RivtTermView *v = weak;
                if (v) [v handleKey:key]; else [t invalidate];
            }];
        }];
    }
    if (!handled) [super pressesBegan:presses withEvent:event];
}

- (void)pressesEnded:(NSSet<UIPress *> *)presses withEvent:(UIPressesEvent *)event {
    for (UIPress *p in presses)
        if (p.key.keyCode == _repeatCode) [self stopRepeat];
    [super pressesEnded:presses withEvent:event];
}

- (void)pressesCancelled:(NSSet<UIPress *> *)presses withEvent:(UIPressesEvent *)event {
    [self stopRepeat];
    [super pressesCancelled:presses withEvent:event];
}

- (void)stopRepeat {
    [_repeat invalidate];
    _repeat = nil;
}

// ---------------- Touch ----------------

- (void)sendMouse:(rivt::MouseButton)button at:(CGPoint)p pressed:(bool)pressed
           motion:(bool)motion lines:(int)lines {
    if (!_backend || !_backend->on_mouse) return;
    CGFloat s = self.contentScaleFactor;
    rivt::MouseEvent me{};
    me.x = (int)(p.x * s);
    me.y = (int)(p.y * s);
    me.button = button;
    me.mods = KeyMod::NoMod;
    me.pressed = pressed;
    me.motion = motion;
    me.scroll_lines = lines;
    _backend->on_mouse(me);
}

- (void)tapped:(UITapGestureRecognizer *)g {
    CGPoint p = [g locationInView:self];
    [self sendMouse:rivt::MouseButton::Left at:p pressed:true motion:false lines:0];
    [self sendMouse:rivt::MouseButton::Left at:p pressed:false motion:false lines:0];
    if (!self.isFirstResponder) [self becomeFirstResponder];
}

- (void)panned:(UIPanGestureRecognizer *)g {
    if (g.state == UIGestureRecognizerStateBegan) _scrollRest = 0;
    if (g.state != UIGestureRecognizerStateChanged || !_backend) return;
    int cell = std::max(1, _backend->cell_height());
    _scrollRest += [g translationInView:self].y * self.contentScaleFactor;
    [g setTranslation:CGPointZero inView:self];
    int lines = (int)(_scrollRest / cell);
    if (lines == 0) return;
    _scrollRest -= lines * cell;
    // Finger down = older lines, as everywhere on iOS.
    [self sendMouse:lines > 0 ? rivt::MouseButton::ScrollUp : rivt::MouseButton::ScrollDown
                 at:[g locationInView:self] pressed:true motion:false lines:std::abs(lines)];
}

// Hold, then drag: select text. Releasing copies it (the desktop code
// copies on release; iOS has a single clipboard).
- (void)held:(UILongPressGestureRecognizer *)g {
    CGPoint p = [g locationInView:self];
    switch (g.state) {
    case UIGestureRecognizerStateBegan:
        [[[UISelectionFeedbackGenerator alloc] init] selectionChanged];
        [self sendMouse:rivt::MouseButton::Left at:p pressed:true motion:false lines:0];
        break;
    case UIGestureRecognizerStateChanged:
        [self sendMouse:rivt::MouseButton::Left at:p pressed:true motion:true lines:0];
        break;
    case UIGestureRecognizerStateEnded:
    case UIGestureRecognizerStateCancelled:
        [self sendMouse:rivt::MouseButton::Left at:p pressed:false motion:false lines:0];
        break;
    default: break;
    }
}

// Pinch changes the font size a step at a time (Cmd +/-).
- (void)pinched:(UIPinchGestureRecognizer *)g {
    if (g.state == UIGestureRecognizerStateBegan) _pinchBase = 1;
    if (g.state != UIGestureRecognizerStateChanged) return;
    CGFloat r = g.scale / _pinchBase;
    if (r > 0.88 && r < 1.14) return;
    _pinchBase = g.scale;
    [self sendKeysym:r > 1 ? XKB_KEY_plus : XKB_KEY_minus mods:KeyMod::Super text:nil];
}

@end
