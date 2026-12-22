#pragma once
#include "platform/platform.h"

#ifdef __OBJC__
#import <UIKit/UIKit.h>
#endif

namespace rivt {

// UIKit backend: draws into the RivtTermView that the app has on screen.
// The app sets the view with set_host_view() before it creates a Window;
// there is one terminal at a time. Plain C++ header, like cocoa_backend.h.
class IosBackend : public Platform {
public:
    IosBackend();
    ~IosBackend() override;

    // RivtTermView *, not retained; nullptr when it goes away.
    static void set_host_view(void *view);
    // Called with every title change ("host / session  ·  direct").
    static void set_title_handler(std::function<void(const std::string &)> handler);

    bool create_window(int width, int height, const std::string &title) override;
    void destroy_window() override;
    void set_title(const std::string &title) override;
    void get_size(int &width, int &height) override;
    void resize_window(int, int) override {}
    bool fixed_size() const override { return true; }
    void show_window() override {}
    void set_size_hints(int, int cell_h, int, int) override { m_cell_h = cell_h; }

    bool create_gl_context() override;
    void make_current() override;
    void swap_buffers() override;

    int get_event_fd() override { return -1; }
    void process_events() override {}

    void set_clipboard(const std::string &text, bool primary) override;
    std::string get_clipboard(bool primary) override;
    std::string get_clipboard_data(const std::string &mime_type, bool primary) override;

    float get_dpi_scale() override;

    // For RivtTermView.
    void view_resized(int w, int h);
    int cell_height() const { return m_cell_h; }

private:
    void rebuild_drawable();

    struct Impl;
    Impl *m_impl;
    int m_w = 0, m_h = 0;
    int m_cell_h = 0;
    bool m_drawable_dirty = true;
};

} // namespace rivt

#ifdef __OBJC__
// The terminal surface: GL layer, keyboard (on-screen and hardware) and touch.
@interface RivtTermView : UIView <UIKeyInput>
@property(nonatomic, assign) rivt::IosBackend *backend;
// Modifiers latched from the key bar; the next key uses them up.
@property(nonatomic) rivt::KeyMod latchedMods;
@property(nonatomic, copy) void (^onLatchChanged)(void);
- (void)sendKeysym:(uint32_t)keysym mods:(rivt::KeyMod)mods text:(NSString *)text;
@end
#endif
