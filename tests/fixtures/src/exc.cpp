// Fixture: C++ exceptions across frames. Unwinding needs .eh_frame / .pdata / __unwind_info,
// which all-strip must never touch.
#include <cstdio>
#include <stdexcept>
#include <string>
#include <typeinfo>

struct Widget {
    virtual ~Widget() = default;
    virtual int value() const { return 1; }
};
struct Gadget : Widget {
    int value() const override { return 2; }
};

static int thrower(int depth) {
    if (depth == 0) throw std::runtime_error("deep failure");
    return thrower(depth - 1) + 1;
}

int main() {
    int caught = 0;
    for (int i = 0; i < 3; i++) {
        try {
            thrower(5 + i);
        } catch (const std::exception &e) {
            caught++;
            std::printf("caught: %s\n", e.what());
        }
    }
    Gadget g;
    Widget *w = &g;
    // RTTI: dynamic_cast compares type info at run time.
    std::printf("dynamic_cast ok=%d value=%d caught=%d\n", dynamic_cast<Gadget *>(w) != nullptr, w->value(), caught);
    return 0;
}
