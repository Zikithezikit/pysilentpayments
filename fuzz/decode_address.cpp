// Address decoding. Random bytes almost never have a valid checksum, so each
// input is decoded twice: as it is, and as the data symbols of an address to
// which the harness adds the prefix and a correct checksum.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "core/address.hpp"
#include "core/bech32m.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

#include "harness.hpp"

namespace {

namespace bech32m = sp::bech32m;

// A version 0 address that decodes must encode back to the same string.
void check_round_trip(std::string_view lower_case_address, const sp::DecodedAddress& decoded) {
    if (decoded.version != 0) {
        return;
    }
    std::array<char, sp::V0_ADDRESS_MAX_LENGTH> out{};
    std::size_t length = 0;
    fuzz::require(sp::encode_address(decoded.hrp, decoded.scan_pubkey, decoded.spend_pubkey, out,
                                     length) == sp::Status::Ok);
    fuzz::require(std::string_view(out.data(), length) == lower_case_address);
}

void decode_raw(std::span<const std::uint8_t> data) {
    std::string address(data.begin(), data.end());
    sp::DecodedAddress decoded;
    if (sp::decode_address(address, decoded) != sp::Status::Ok) {
        return;
    }
    fuzz::require(address.size() <= sp::MAX_ADDRESS_LENGTH);
    for (char& character : address) {
        if (character >= 'A' && character <= 'Z') {
            character = static_cast<char>(character - 'A' + 'a');
        }
    }
    check_round_trip(address, decoded);
}

void decode_with_checksum(fuzz::Input input) {
    const std::string_view hrp = (input.byte() & 1U) != 0 ? sp::HRP_TESTNET : sp::HRP_MAINNET;
    std::string address(hrp);
    address.push_back(bech32m::SEPARATOR);
    std::uint32_t state = bech32m::polymod_start(hrp);
    for (const std::uint8_t byte : input.rest()) {
        const auto symbol = static_cast<std::uint8_t>(byte & bech32m::SYMBOL_MASK);
        state = bech32m::polymod_step(state, symbol);
        address.push_back(bech32m::char_from_symbol(symbol));
    }
    for (std::size_t i = 0; i < bech32m::CHECKSUM_SIZE; ++i) {
        state = bech32m::polymod_step(state, 0);
    }
    state ^= bech32m::CHECKSUM_CONSTANT;
    for (std::size_t i = 0; i < bech32m::CHECKSUM_SIZE; ++i) {
        const std::size_t shift = bech32m::SYMBOL_BITS * (bech32m::CHECKSUM_SIZE - 1 - i);
        address.push_back(bech32m::char_from_symbol(
            static_cast<std::uint8_t>((state >> shift) & bech32m::SYMBOL_MASK)));
    }
    sp::DecodedAddress decoded;
    const sp::Status status = sp::decode_address(address, decoded);
    // The checksum is right by construction, so that is never the complaint.
    fuzz::require(status != sp::Status::AddressChecksum);
    fuzz::require(status != sp::Status::AddressPrefix);
    if (status == sp::Status::Ok) {
        check_round_trip(address, decoded);
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    fuzz::init();
    decode_raw({data, size});
    decode_with_checksum(fuzz::Input(data, size));
    return 0;
}
