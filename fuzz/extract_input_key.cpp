// Key extraction on arbitrary scripts and witness tails.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/inputs.hpp"
#include "core/keys.hpp"
#include "core/status.hpp"

#include "harness.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    fuzz::init();
    fuzz::Input input(data, size);

    sp::InputView view;
    view.witness_items = input.byte();
    const std::size_t script_pubkey_size = input.byte();
    const std::size_t last_size = input.byte();
    const std::size_t second_last_size = input.byte();
    view.script_pubkey = input.bytes(script_pubkey_size);
    view.witness_last = input.bytes(last_size);
    view.witness_second_last = input.bytes(second_last_size);
    view.script_sig = input.rest();

    sp::InputKey key;
    const sp::Status status = sp::extract_input_key(view, key);
    fuzz::require(status == sp::Status::Ok || status == sp::Status::InvalidControlBlock);
    if (status != sp::Status::Ok) {
        fuzz::require(!key.found);
    }
    if (key.found) {
        fuzz::require(sp::check_public_key(key.key) == sp::Status::Ok);
        // A script that gives a key is one of the four known kinds.
        fuzz::require(!sp::spends_future_segwit(view.script_pubkey));
    } else {
        fuzz::require(key.key == std::array<std::uint8_t, sp::COMPRESSED_PUBKEY_SIZE>{});
    }
    return 0;
}
