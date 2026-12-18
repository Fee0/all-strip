#include <cstdio>
#include <map>
#include <stdexcept>
#include <string>
#include <typeinfo>

struct Shape { virtual ~Shape() {} virtual double area() const = 0; };
struct Square : Shape { double s; explicit Square(double s) : s(s) {} double area() const override { return s * s; } };

static int deep(int n) {
    if (n == 0) throw std::runtime_error("bottom reached");
    return deep(n - 1) + 1;
}

int main() {
    std::map<std::string, int> m{{"a", 1}, {"b", 2}};
    try { deep(20); } catch (const std::exception &e) {
        // typeid names come from RTTI strings, which stripping must keep.
        std::printf("caught %s: %s\n", typeid(e).name(), e.what());
    }
    Square sq(3);
    Shape &sh = sq;
    std::printf("%s %.1f %zu\n", typeid(sh).name(), sh.area(), m.size());
    try { throw 42; } catch (int v) { std::printf("int %d\n", v); }
    return 0;
}
