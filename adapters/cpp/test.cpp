#include "guard.hpp"

#include <cassert>
#include <thread>

using namespace depend_shirudo;

void updates() {
    Slot slot;
    assert(slot.pin()->generation == 0 && slot.pin()->mode == Mode::off);
    assert(slot.replace(1, Mode::observe, 4, "Ab"));
    const auto v1 = slot.pin();
    assert(v1->check("😀").decision == Decision::pass);
    assert(v1->check("中文").decision == Decision::would_block);
    assert(v1->check("Ab").decision == Decision::would_block);
    assert(v1->check("ab").decision == Decision::pass);
    assert(!slot.replace(1, Mode::enforce, 4, "Ab"));
    assert(!slot.replace(0, Mode::off, 0, "-"));
    assert(!slot.replace(2, Mode::enforce, 4, "Ä"));
    assert(!slot.replace(2, Mode::enforce, 4097, "X"));
    assert(!slot.replace(2, Mode::off, 0, "X"));
    assert(!slot.replace(2147483648ULL, Mode::enforce, 4, "X"));
    assert(slot.pin() == v1);
    assert(slot.replace(2, Mode::enforce, 4, "Ab"));
    const auto v2 = slot.pin();
    assert(slot.replace(3, Mode::off, 0, "-"));
    assert(v1->check("Ab").decision == Decision::would_block);
    assert(v2->check("Ab").decision == Decision::blocked);
    assert(slot.pin()->check("Ab").decision == Decision::pass);
}

void retained_entry() {
    Slot slot;
    int calls = 0;
    int value = 42;
    // Retaining the entry point before any version is loaded must not pin it.
    const auto entry = [&](std::string_view label) -> int& {
        const auto pin = slot.pin();
        return pin->check(label).invoke([&]() -> int& {
            ++calls;
            // The call holds no update lock, even while the original runs.
            assert(slot.replace(2, Mode::enforce, 16, "A"));
            assert(pin->generation == 1);
            return value;
        });
    };
    assert(slot.replace(1, Mode::observe, 16, "A"));
    assert(&entry("A") == &value && calls == 1);
    try {
        entry("A");
        assert(false);
    } catch (const Blocked& e) {
        assert(e.generation == 2 && calls == 1);
    }
    struct AppError {};
    AppError original_error;
    try {
        slot.pin()->check("Z").invoke([&] { throw &original_error; });
        assert(false);
    } catch (const AppError* e) {
        assert(e == &original_error);
    }
}

void concurrent_readers_and_writers() {
    Slot slot;
    auto write = [&](int first) {
        for (int n = first; n <= 2000; n += 2) {
            const auto mode = n % 2 == 0 ? Mode::enforce : Mode::observe;
            if (!slot.replace(n, mode, 2, "A"))
                assert(slot.pin()->generation > static_cast<unsigned>(n));
        }
    };
    std::thread odd(write, 1), even(write, 2);
    unsigned last = 0;
    for (int i = 0; i < 2000; ++i) {
        const auto pin = slot.pin();
        const auto verdict = pin->check("A");
        assert(verdict.generation >= last);
        last = verdict.generation;
        assert(verdict.decision == (last == 0 ? Decision::pass :
               last % 2 == 0 ? Decision::blocked : Decision::would_block));
    }
    odd.join();
    even.join();
    assert(slot.pin()->generation == 2000);
}

int main() {
    updates();
    retained_entry();
    concurrent_readers_and_writers();
}
