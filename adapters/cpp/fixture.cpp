// Local conformance fixture only. No production control transport.
#include "guard.hpp"
#include "method.hpp"

#include <charconv>
#include <iostream>
#include <unordered_map>
#include <vector>

namespace {
using namespace depend_shirudo;
using Text = std::string_view;

bool decimal(Text word, std::uint64_t& out) {
    if (word.empty() || (word.size() > 1 && word.front() == '0')) return false;
    const auto end = word.data() + word.size();
    const auto result = std::from_chars(word.data(), end, out);
    return result.ec == std::errc{} && result.ptr == end;
}

bool valid_id(Text id) {
    return !id.empty() && id.size() <= 32 && std::all_of(id.begin(), id.end(), [](char c) {
        return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9');
    });
}

// C++17 has no locale-independent UTF-8 word validator. Match Unicode White_Space.
bool valid_label(Text label) {
    if (label.empty()) return false;
    for (std::size_t i = 0; i < label.size();) {
        const auto first = static_cast<unsigned char>(label[i++]);
        if (first < 128) {
            if (first == 32 || (9 <= first && first <= 13)) return false;
            continue;
        }
        if (first < 0xc2 || first > 0xf4) return false;
        const unsigned count = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        if (count > label.size() - i) return false;
        unsigned cp = first & (0x3fU >> count);
        for (unsigned n = 0; n < count; ++n) {
            const auto c = static_cast<unsigned char>(label[i++]);
            if ((c & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (c & 0x3f);
        }
        if ((count == 2 && cp < 0x800) || (count == 3 && cp < 0x10000) ||
            (0xd800 <= cp && cp <= 0xdfff) || cp > 0x10ffff ||
            cp == 0x85 || cp == 0xa0 || cp == 0x1680 || (0x2000 <= cp && cp <= 0x200a) ||
            cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f || cp == 0x3000)
            return false;
    }
    return true;
}

std::string result(const Slot::Pin& pin, Text label) {
    const Verdict verdict = pin->check(label);
    int calls = 0;
    try {
        verdict.invoke([&] { ++calls; });
    } catch (const Blocked&) {
        // Only an explicit guard refusal is handled here.
    }
    const char* outcome = verdict.decision == Decision::blocked ? "blocked"
        : verdict.decision == Decision::would_block ? "would_block" : "pass";
    return "RESULT " + std::to_string(verdict.generation) + " " + outcome + " " + std::to_string(calls);
}

class Fixture {
    Slot slot_;
    MethodSlot<int(int)> unit_{{[](int x) { return x; }, [](int x) { return 2*x; },
                                [](int x) { return 3*x; }}};
    MethodSlot<int(int)>::Pin held_;
    const std::function<int()> total_ = [this] { return unit_(7); };
    struct Pending { Slot::Pin pin; std::string label; };
    std::unordered_map<std::string, Pending> pending_;

public:
    std::string execute(Text line) {
        std::vector<Text> w;
        for (;;) {
            const auto space = line.find(' ');
            w.push_back(line.substr(0, space));
            if (w.size() > 5 || w.back().empty()) return "ERROR";
            if (space == Text::npos) break;
            line.remove_prefix(space + 1);
        }
        if (w.size() == 1 && w[0] == "QUIT") return "BYE";
        if ((w.size() == 4 || w.size() == 5) && w[0] == "MSET") {
            std::uint64_t generation, variant;
            std::optional<std::uint64_t> previous;
            if (w.size() == 5 && !decimal(w[4], previous.emplace())) return "ERROR";
            if (decimal(w[1], generation) && decimal(w[3], variant) &&
                unit_.apply(generation, w[2], variant, previous)) return "OK " + std::to_string(generation);
            return "ERROR";
        }
        if (w.size() == 1 && w[0] == "MGET") return "VALUE " + std::to_string(total_());
        if (w.size() == 1 && w[0] == "MSTATE") {
            const auto m = unit_.pin();
            return "METHOD " + std::to_string(m->generation) + " " + m->mode +
                " " + std::to_string(m->variant) + " " + std::to_string(m->active);
        }
        if (w.size() == 1 && w[0] == "MPIN" && !held_) {
            held_ = unit_.pin();
            return "HELD " + std::to_string(held_->generation);
        }
        if (w.size() == 1 && w[0] == "MEND" && held_) {
            auto old = std::move(held_);
            return "VALUE " + std::to_string(old->body(7));
        }
        if (w.size() == 1 && w[0] == "STATE") {
            const auto cur = slot_.pin();
            const char* mode = cur->mode == Mode::off ? "off"
                : cur->mode == Mode::observe ? "observe" : "enforce";
            return "STATE " + std::to_string(cur->generation) + " " + mode;
        }
        if (w.size() == 5 && w[0] == "APPLY") {
            std::uint64_t generation, limit;
            if (!decimal(w[1], generation) || !decimal(w[3], limit)) return "ERROR";
            Mode mode;
            if (w[2] == "observe") mode = Mode::observe;
            else if (w[2] == "enforce") mode = Mode::enforce;
            else if (w[2] == "off") mode = Mode::off;
            else return "ERROR";
            if (!slot_.replace(generation, mode, limit, w[4])) return "ERROR";
            return "OK " + std::to_string(generation);
        }
        if (w.size() == 2 && w[0] == "CALL" && valid_label(w[1]))
            return result(slot_.pin(), w[1]);
        if (w.size() == 3 && w[0] == "BEGIN" && valid_id(w[1]) && valid_label(w[2])) {
            const auto pin = slot_.pin();
            if (!pending_.emplace(std::string(w[1]), Pending{pin, std::string(w[2])}).second)
                return "ERROR";
            return "PIN " + std::to_string(pin->generation);
        }
        if (w.size() == 2 && w[0] == "END" && valid_id(w[1])) {
            const auto entry = pending_.find(std::string(w[1]));
            if (entry == pending_.end()) return "ERROR";
            auto reply = result(entry->second.pin, entry->second.label);
            pending_.erase(entry);
            return reply;
        }
        return "ERROR";
    }
};
} // namespace

int main() {
    Fixture fixture;
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto response = fixture.execute(line);
        std::cout << response << std::endl;
        if (response == "BYE") break;
    }
}
