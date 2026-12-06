// The scan of a P2PKH scriptSig for the public key. The output pays to the
// generator point G; the fuzzer chooses the scriptSig and whether the harness
// plants the key in it.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "core/hash160.hpp"
#include "core/inputs.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

#include "harness.hpp"

namespace {

// The compressed encoding of the generator point G (SEC 2).
constexpr std::array<std::uint8_t, sp::COMPRESSED_PUBKEY_SIZE> KEY = {
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0,
    0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d,
    0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    fuzz::init();
    fuzz::Input input(data, size);

    // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    std::array<std::uint8_t, 3 + sp::HASH160_SIZE + 2> script_pubkey = {0x76, 0xa9, 0x14};
    sp::hash160(KEY, std::span(script_pubkey).subspan<3, sp::HASH160_SIZE>());
    script_pubkey.at(script_pubkey.size() - 2) = 0x88;
    script_pubkey.back() = 0xac;

    const bool plant = (input.byte() & 1U) != 0;
    const std::size_t before = input.byte();
    std::vector<std::uint8_t> script_sig;
    const std::span<const std::uint8_t> head = input.bytes(before);
    script_sig.insert(script_sig.end(), head.begin(), head.end());
    if (plant) {
        script_sig.insert(script_sig.end(), KEY.begin(), KEY.end());
    }
    const std::span<const std::uint8_t> tail = input.rest();
    script_sig.insert(script_sig.end(), tail.begin(), tail.end());

    sp::InputView view;
    view.script_pubkey = script_pubkey;
    view.script_sig = script_sig;
    sp::InputKey key;
    fuzz::require(sp::extract_input_key(view, key) == sp::Status::Ok);
    // Only G hashes to the value in the script, wherever it stands.
    if (key.found) {
        fuzz::require(key.key == KEY);
    }
    const bool present = !std::ranges::search(script_sig, KEY).empty();
    fuzz::require(key.found == present);
    fuzz::require(!plant || key.found);
    return 0;
}
