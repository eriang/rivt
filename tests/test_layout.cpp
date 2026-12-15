// LayoutTree zoom: the zoomed pane fills the area, the others keep their
// normal size but are hidden, and unzooming restores everything.
#include "core/layout.h"
#include <cstdio>
#include <memory>

using namespace rivt;

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

int main() {
    Config cfg;
    cfg.scrollback_lines = 10;
    Pane a(10, 10, cfg), b(10, 10, cfg), c(10, 10, cfg);
    LayoutTree t;
    t.init(&a);
    CHECK(t.split(&a, &b, SplitDir::Vertical));
    CHECK(t.split(&b, &c, SplitDir::Horizontal));
    t.compute_layout(0, 0, 800, 400, 2, 10, 20);

    PaneRect ra = a.rect, rb = b.rect, rc = c.rect;
    int bc = b.screen().cols(), br = b.screen().rows();
    CHECK(!a.hidden && !b.hidden && !c.hidden);
    CHECK(t.pane_at(rb.x + 1, rb.y + 1) == &b);

    // Zoom b: it takes the whole area, the others are hidden and untouched.
    t.set_zoomed(&b);
    t.compute_layout(0, 0, 800, 400, 2, 10, 20);
    CHECK(!b.hidden && a.hidden && c.hidden);
    CHECK(b.rect.x == 0 && b.rect.y == 0 && b.rect.w == 800 && b.rect.h == 400);
    CHECK(b.screen().cols() == 80 && b.screen().rows() == 20);
    CHECK(a.rect.w == ra.w && a.rect.h == ra.h);
    CHECK(t.pane_at(5, 5) == &b);                 // not the hidden pane under it
    CHECK(t.pane_at(ra.x + 1, ra.y + 1) == &b);
    CHECK(t.divider_at(ra.x + ra.w + 1, 100, 4) == nullptr);
    CHECK(t.navigate(&b, NavDir::Left) == &b);

    // Unzoom: back to the original geometry.
    t.set_zoomed(nullptr);
    t.compute_layout(0, 0, 800, 400, 2, 10, 20);
    CHECK(!a.hidden && !b.hidden && !c.hidden);
    CHECK(b.rect.x == rb.x && b.rect.w == rb.w && b.rect.h == rb.h);
    CHECK(c.rect.y == rc.y && c.rect.h == rc.h);
    CHECK(b.screen().cols() == bc && b.screen().rows() == br);

    // Splitting while zoomed drops the zoom.
    t.set_zoomed(&a);
    t.compute_layout(0, 0, 800, 400, 2, 10, 20);
    Pane d(10, 10, cfg);
    CHECK(t.split(&a, &d, SplitDir::Horizontal));
    CHECK(t.zoomed() == nullptr);
    t.compute_layout(0, 0, 800, 400, 2, 10, 20);
    CHECK(!a.hidden && !b.hidden && !c.hidden && !d.hidden);

    // Closing the zoomed pane drops the zoom too.
    t.set_zoomed(&b);
    CHECK(t.remove(&b));
    CHECK(t.zoomed() == nullptr);
    t.compute_layout(0, 0, 800, 400, 2, 10, 20);
    CHECK(!a.hidden && !c.hidden && !d.hidden);

    // A lone pane can't be zoomed.
    LayoutTree one;
    Pane e(10, 10, cfg);
    one.init(&e);
    one.set_zoomed(&e);
    one.compute_layout(0, 0, 800, 400, 2, 10, 20);
    CHECK(one.zoomed() == nullptr && !e.hidden);

    if (failures) return 1;
    std::printf("layout zoom: ok\n");
    return 0;
}
