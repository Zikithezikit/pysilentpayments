#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "core/context.hpp"
#include "core/status.hpp"

// libFuzzer's entry point. Each harness defines it.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

namespace fuzz {

// A property the harness checks did not hold: stop, so that libFuzzer keeps
// the input.
inline void require(bool condition) {
    if (!condition) {
        std::abort();
    }
}

inline void init() {
    require(sp::context_init() == sp::Status::Ok);
}

// Hands out the input piece by piece. Past the end it gives zeros and empty
// spans, so every input is a valid test case.
class Input {
public:
    Input(const std::uint8_t* data, std::size_t size) : rest_(data, size) {}

    std::uint8_t byte() {
        if (rest_.empty()) {
            return 0;
        }
        const std::uint8_t value = rest_.front();
        rest_ = rest_.subspan(1);
        return value;
    }

    std::span<const std::uint8_t> bytes(std::size_t count) {
        const std::size_t taken = count < rest_.size() ? count : rest_.size();
        const std::span<const std::uint8_t> head = rest_.first(taken);
        rest_ = rest_.subspan(taken);
        return head;
    }

    std::span<const std::uint8_t> rest() { return bytes(rest_.size()); }

private:
    std::span<const std::uint8_t> rest_;
};

}  // namespace fuzz
