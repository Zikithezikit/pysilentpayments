// The witness rules of a taproot input, checked against a second statement of
// BIP-341 and BIP-352 written for this harness: for a fixed output key, the
// fuzzer chooses the witness.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/inputs.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

#include "harness.hpp"

namespace {

using Bytes = std::span<const std::uint8_t>;

constexpr std::size_t XONLY_SIZE = 32;
constexpr std::size_t CONTROL_BASE_SIZE = 33;
constexpr std::size_t CONTROL_NODE_SIZE = 32;
constexpr std::size_t CONTROL_MAX_SIZE = CONTROL_BASE_SIZE + (128 * CONTROL_NODE_SIZE);
constexpr std::uint8_t ANNEX_TAG = 0x50;

// The generator point G: a key that is certainly on the curve (SEC 2).
constexpr std::array<std::uint8_t, XONLY_SIZE> OUTPUT_KEY = {
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98};
// BIP-341: the x coordinate of the point H.
constexpr std::array<std::uint8_t, XONLY_SIZE> NUMS_H = {
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0};

enum class Expected : std::uint8_t { Key, NoKey, Error };

Expected expected_for(std::size_t items, Bytes last, Bytes second_last) {
    if (items == 0) {
        return Expected::NoKey;
    }
    Bytes control = last;
    if (items >= 2 && !last.empty() && last.front() == ANNEX_TAG) {
        --items;
        control = second_last;
    }
    if (items == 1) {
        return Expected::Key;
    }
    const bool size_is_valid = control.size() >= CONTROL_BASE_SIZE &&
                               control.size() <= CONTROL_MAX_SIZE &&
                               (control.size() - CONTROL_BASE_SIZE) % CONTROL_NODE_SIZE == 0;
    if (!size_is_valid) {
        return Expected::Error;
    }
    return std::ranges::equal(control.subspan(1, XONLY_SIZE), NUMS_H) ? Expected::NoKey
                                                                      : Expected::Key;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    fuzz::init();
    fuzz::Input input(data, size);

    std::array<std::uint8_t, 2 + XONLY_SIZE> script_pubkey = {0x51, 0x20};
    std::ranges::copy(OUTPUT_KEY, script_pubkey.begin() + 2);

    sp::InputView view;
    view.script_pubkey = script_pubkey;
    view.witness_items = input.byte() % 4U;
    const std::size_t second_last_size =
        (static_cast<std::size_t>(input.byte()) << 8U) | input.byte();
    view.witness_second_last = input.bytes(second_last_size);
    view.witness_last = input.rest();

    sp::InputKey key;
    const sp::Status status = sp::extract_input_key(view, key);
    switch (expected_for(view.witness_items, view.witness_last, view.witness_second_last)) {
        case Expected::Key:
            fuzz::require(status == sp::Status::Ok && key.found);
            fuzz::require(key.key.front() == 0x02);
            fuzz::require(std::ranges::equal(std::span(key.key).subspan(1), OUTPUT_KEY));
            break;
        case Expected::NoKey:
            fuzz::require(status == sp::Status::Ok && !key.found);
            break;
        case Expected::Error:
            fuzz::require(status == sp::Status::InvalidControlBlock && !key.found);
            break;
    }
    return 0;
}
