#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace depend_shirudo {
template<class Signature> class MethodSlot;

template<class R, class... Args>
class MethodSlot<R(Args...)> {
public:
    using Body = std::function<R(Args...)>;
    struct Revision {
        std::uint64_t generation;
        std::string mode;
        std::uint64_t variant;
        std::uint64_t active;
        Body body;
    };
    using Pin = std::shared_ptr<const Revision>;

    explicit MethodSlot(std::vector<Body> table) : table_(std::move(table)) {
        if (table_.empty() || table_.size() > 65536) throw std::invalid_argument("method table");
        for (const auto& fn : table_) if (!fn) throw std::invalid_argument("empty method");
        current_ = std::make_shared<Revision>(Revision{0, "off", 0, 0, table_[0]});
    }
    MethodSlot(const MethodSlot&) = delete;
    MethodSlot& operator=(const MethodSlot&) = delete;
    Pin pin() const { return std::atomic_load(&current_); }

    R operator()(Args... args) const {
        auto revision = pin();
        return revision->body(std::forward<Args>(args)...);
    }

    bool apply(std::uint64_t generation, std::string_view mode, std::uint64_t variant,
               std::optional<std::uint64_t> previous = std::nullopt) {
        if (generation > 2147483647 || variant >= table_.size() ||
            (previous && *previous >= table_.size()) ||
            (mode != "off" && mode != "observe" && mode != "enforce") ||
            ((mode == "off") != (variant == 0))) return false;
        auto prior = pin();
        while (generation > prior->generation) {
            auto active = mode == "observe" ? previous.value_or(prior->active) : variant;
            Pin next = std::make_shared<Revision>(Revision{generation, std::string(mode), variant,
                active, table_[active]});
            if (std::atomic_compare_exchange_weak(&current_, &prior, next)) return true;
        }
        return false;
    }
private:
    const std::vector<Body> table_;
    Pin current_;
};
} // namespace depend_shirudo
