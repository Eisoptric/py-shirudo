#pragma once

#include <algorithm>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace depend_shirudo {

enum class Mode { off, observe, enforce };
enum class Decision { pass, would_block, blocked };

// A refusal is distinct from any exception thrown by the original function.
struct Blocked final : std::exception {
    const std::uint32_t generation;
    explicit Blocked(std::uint32_t g) : generation(g) {}
    const char* what() const noexcept override { return "guard refused the call"; }
};

struct Verdict {
    const std::uint32_t generation;
    const Decision decision;

    template <typename F, typename... Args>
    decltype(auto) invoke(F&& original, Args&&... args) const {
        if (decision == Decision::blocked) throw Blocked(generation);
        return std::invoke(std::forward<F>(original), std::forward<Args>(args)...);
    }
};

// Pins retain a complete, immutable version until their last owner releases it.
class Snapshot final {
    friend class Slot;
    const std::size_t limit_;
    const std::string prefix_;

    Snapshot(std::uint32_t gen, Mode m, std::size_t limit, std::string_view prefix)
        : limit_(limit), prefix_(prefix), generation(gen), mode(m) {}

public:
    const std::uint32_t generation;
    const Mode mode;

    // label is a UTF-8 string. It is never retained by the guard.
    [[nodiscard]] Verdict check(std::string_view label) const noexcept {
        if (mode == Mode::off ||
            (label.size() <= limit_ && label.substr(0, prefix_.size()) != prefix_)) {
            return {generation, Decision::pass};
        }
        return {generation, mode == Mode::observe ? Decision::would_block : Decision::blocked};
    }
};

class Slot final {
public:
    using Pin = std::shared_ptr<const Snapshot>;

    [[nodiscard]] Pin pin() const {
        std::lock_guard<std::mutex> guard(mutex_);
        return current_;
    }

    // The host supplies authenticated, scope-checked data. No I/O or code loading.
    [[nodiscard]] bool replace(std::uint64_t generation, Mode mode, std::uint64_t limit,
                               std::string_view prefix) {
        if (!generation || generation > 2147483647) return false;
        switch (mode) {
        case Mode::off:
            if (limit != 0 || prefix != "-") return false;
            break;
        case Mode::observe:
        case Mode::enforce:
            if (!limit || limit > 4096 || prefix.empty() || prefix.size() > 16 ||
                !std::all_of(prefix.begin(), prefix.end(), [](char ch) {
                    return ('A' <= ch && ch <= 'Z') || ('a' <= ch && ch <= 'z');
                })) return false;
            break;
        default:
            return false;
        }
        Pin next(new Snapshot(static_cast<std::uint32_t>(generation), mode,
                              static_cast<std::size_t>(limit), prefix));
        std::lock_guard<std::mutex> guard(mutex_);
        if (generation <= current_->generation) return false;
        current_.swap(next);
        return true;
    }

private:
    mutable std::mutex mutex_;
    Pin current_{new Snapshot(0, Mode::off, 0, "-")};
};

} // namespace depend_shirudo
