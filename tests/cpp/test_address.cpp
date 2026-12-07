#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>

#include "core/address.hpp"
#include "core/bech32m.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

#include "support.hpp"

namespace {

namespace bech32m = sp::bech32m;

constexpr std::size_t PAYLOAD_SYMBOLS = 106;
constexpr std::uint32_t BECH32_CONSTANT = 1;

std::string encode(std::string_view hrp, const test::PublicKey& scan,
                   const test::PublicKey& spend) {
    std::array<char, sp::V0_ADDRESS_MAX_LENGTH> out{};
    std::size_t length = 0;
    REQUIRE(sp::encode_address(hrp, scan, spend, out, length) == sp::Status::Ok);
    return {out.data(), length};
}

sp::Status decode(std::string_view address, sp::DecodedAddress& decoded) {
    return sp::decode_address(std::span<const char>(address.data(), address.size()), decoded);
}

sp::Status decode(std::string_view address) {
    sp::DecodedAddress decoded;
    return decode(address, decoded);
}

// The data symbols of a valid address: version, payload, without the checksum.
std::vector<std::uint8_t> symbols_of(std::string_view address) {
    const std::size_t separator = address.rfind(bech32m::SEPARATOR);
    std::vector<std::uint8_t> symbols;
    for (const char character : address.substr(separator + 1)) {
        symbols.push_back(bech32m::symbol_from_char(character));
    }
    symbols.resize(symbols.size() - bech32m::CHECKSUM_SIZE);
    return symbols;
}

// Builds a string with a correct checksum for any prefix and any symbols.
std::string build(std::string_view hrp, std::vector<std::uint8_t> symbols,
                  std::uint32_t constant = bech32m::CHECKSUM_CONSTANT) {
    std::uint32_t state = bech32m::polymod_start(hrp);
    for (const std::uint8_t symbol : symbols) {
        state = bech32m::polymod_step(state, symbol);
    }
    for (std::size_t i = 0; i < bech32m::CHECKSUM_SIZE; ++i) {
        state = bech32m::polymod_step(state, 0);
    }
    state ^= constant;
    for (std::size_t i = 0; i < bech32m::CHECKSUM_SIZE; ++i) {
        const std::size_t shift = bech32m::SYMBOL_BITS * (bech32m::CHECKSUM_SIZE - 1 - i);
        symbols.push_back(static_cast<std::uint8_t>((state >> shift) & bech32m::SYMBOL_MASK));
    }
    std::string out(hrp);
    out.push_back(bech32m::SEPARATOR);
    for (const std::uint8_t symbol : symbols) {
        out.push_back(bech32m::char_from_symbol(symbol));
    }
    return out;
}

std::string upper(std::string text) {
    std::ranges::transform(text, text.begin(), [](char c) {
        return c >= 'a' && c <= 'z' ? static_cast<char>(c - ('a' - 'A')) : c;
    });
    return text;
}

struct Fixture {
    test::PublicKey scan = test::valid_point(1);
    test::PublicKey spend = test::valid_point(2);
    std::string address = encode(sp::HRP_MAINNET, scan, spend);
    std::vector<std::uint8_t> symbols = symbols_of(address);
};

}  // namespace

TEST_CASE_FIXTURE(Fixture, "an encoded address decodes to the same keys") {
    for (const std::string_view hrp : {sp::HRP_MAINNET, sp::HRP_TESTNET}) {
        const std::string encoded = encode(hrp, scan, spend);
        CHECK(encoded.size() == hrp.size() + 1 + 1 + PAYLOAD_SYMBOLS + bech32m::CHECKSUM_SIZE);
        CHECK(encoded.substr(0, hrp.size() + 2) == std::string(hrp) + "1q");

        sp::DecodedAddress decoded;
        REQUIRE(decode(encoded, decoded) == sp::Status::Ok);
        CHECK(decoded.hrp == hrp);
        CHECK(decoded.version == 0);
        CHECK(decoded.scan_pubkey == scan);
        CHECK(decoded.spend_pubkey == spend);
    }
    CHECK(build(sp::HRP_MAINNET, symbols) == address);
}

TEST_CASE_FIXTURE(Fixture, "encode_address refuses bad input") {
    std::array<char, sp::V0_ADDRESS_MAX_LENGTH> out{};
    std::size_t length = 99;
    CHECK(sp::encode_address("bc", scan, spend, out, length) == sp::Status::AddressPrefix);
    CHECK(length == 0);
    CHECK(sp::encode_address("SP", scan, spend, out, length) == sp::Status::AddressPrefix);
    CHECK(sp::encode_address("sp", test::PublicKey{}, spend, out, length) ==
          sp::Status::InvalidPublicKey);
    CHECK(sp::encode_address("sp", scan, test::PublicKey{}, out, length) ==
          sp::Status::InvalidPublicKey);

    const std::span<char> too_small = std::span(out).first(sp::V0_ADDRESS_MAX_LENGTH - 1);
    CHECK(sp::encode_address("tsp", scan, spend, too_small, length) == sp::Status::InvalidLength);
    CHECK(sp::encode_address("sp", scan, spend, too_small, length) == sp::Status::Ok);
    CHECK(length == sp::V0_ADDRESS_MAX_LENGTH - 1);
}

TEST_CASE_FIXTURE(Fixture, "decoding ignores case but refuses mixed case") {
    sp::DecodedAddress decoded;
    REQUIRE(decode(upper(address), decoded) == sp::Status::Ok);
    CHECK(decoded.hrp == sp::HRP_MAINNET);
    CHECK(decoded.scan_pubkey == scan);
    CHECK(decoded.spend_pubkey == spend);

    std::string mixed = address;
    mixed.front() = 'S';
    CHECK(decode(mixed) == sp::Status::AddressMalformed);
}

TEST_CASE_FIXTURE(Fixture, "decoding refuses strings that are not Bech32") {
    CHECK(decode("") == sp::Status::AddressMalformed);
    CHECK(decode("sp") == sp::Status::AddressMalformed);
    CHECK(decode("spqqqqqqqq") == sp::Status::AddressMalformed);
    CHECK(decode("sp1qqqqqq") == sp::Status::AddressMalformed);

    std::string with_space = address;
    with_space[10] = ' ';
    CHECK(decode(with_space) == sp::Status::AddressMalformed);
    std::string with_delete = address;
    with_delete[10] = '\x7f';
    CHECK(decode(with_delete) == sp::Status::AddressMalformed);
    std::string with_b = address;
    with_b[10] = 'b';
    CHECK(decode(with_b) == sp::Status::AddressMalformed);

    const std::string long_address = "sp1" + std::string(sp::MAX_ADDRESS_LENGTH - 2, 'q');
    CHECK(long_address.size() == sp::MAX_ADDRESS_LENGTH + 1);
    CHECK(decode(long_address) == sp::Status::AddressTooLong);
}

TEST_CASE_FIXTURE(Fixture, "decoding checks the checksum and its constant") {
    std::string changed = address;
    changed[20] = changed[20] == 'q' ? 'p' : 'q';
    CHECK(decode(changed) == sp::Status::AddressChecksum);
    CHECK(decode(build(sp::HRP_MAINNET, symbols, BECH32_CONSTANT)) == sp::Status::AddressChecksum);
}

TEST_CASE_FIXTURE(Fixture, "decoding refuses other prefixes") {
    CHECK(decode(build("bc", symbols)) == sp::Status::AddressPrefix);
    CHECK(decode(build("spx", symbols)) == sp::Status::AddressPrefix);
    CHECK(decode(build("s", symbols)) == sp::Status::AddressPrefix);
    CHECK(decode("1" + address.substr(3)) == sp::Status::AddressPrefix);
}

TEST_CASE_FIXTURE(Fixture, "version 0 carries exactly two keys") {
    std::vector<std::uint8_t> longer = symbols;
    longer.push_back(0);
    CHECK(decode(build(sp::HRP_MAINNET, longer)) == sp::Status::AddressPayload);

    std::vector<std::uint8_t> shorter = symbols;
    shorter.pop_back();
    CHECK(decode(build(sp::HRP_MAINNET, shorter)) == sp::Status::AddressPayload);

    std::vector<std::uint8_t> padded = symbols;
    padded.at(PAYLOAD_SYMBOLS) |= 0x01;
    CHECK(decode(build(sp::HRP_MAINNET, padded)) == sp::Status::AddressPayload);
}

TEST_CASE_FIXTURE(Fixture, "versions 1 to 30 use the first two keys, version 31 fails") {
    for (const std::uint8_t version : {std::uint8_t{1}, std::uint8_t{16}, std::uint8_t{30}}) {
        std::vector<std::uint8_t> future = symbols;
        future.at(0) = version;
        sp::DecodedAddress decoded;
        REQUIRE(decode(build(sp::HRP_TESTNET, future), decoded) == sp::Status::Ok);
        CHECK(decoded.version == version);
        CHECK(decoded.scan_pubkey == scan);

        future.at(PAYLOAD_SYMBOLS) |= 0x03;
        future.insert(future.end(), 40, std::uint8_t{31});
        REQUIRE(decode(build(sp::HRP_TESTNET, future), decoded) == sp::Status::Ok);
        CHECK(decoded.hrp == sp::HRP_TESTNET);
        CHECK(decoded.scan_pubkey == scan);
        CHECK(decoded.spend_pubkey == spend);

        future.resize(PAYLOAD_SYMBOLS);
        CHECK(decode(build(sp::HRP_TESTNET, future)) == sp::Status::AddressPayload);
    }
    std::vector<std::uint8_t> reserved = symbols;
    reserved.at(0) = 31;
    CHECK(decode(build(sp::HRP_MAINNET, reserved)) == sp::Status::AddressVersion);
}

TEST_CASE_FIXTURE(Fixture, "an address at the length limit is still read") {
    std::vector<std::uint8_t> future = symbols;
    future.at(0) = 1;
    const std::size_t fixed = sp::HRP_MAINNET.size() + 1 + bech32m::CHECKSUM_SIZE;
    future.resize(sp::MAX_ADDRESS_LENGTH - fixed, 0);
    const std::string at_limit = build(sp::HRP_MAINNET, future);
    CHECK(at_limit.size() == sp::MAX_ADDRESS_LENGTH);
    CHECK(decode(at_limit) == sp::Status::Ok);

    future.push_back(0);
    CHECK(decode(build(sp::HRP_MAINNET, future)) == sp::Status::AddressTooLong);
}

TEST_CASE_FIXTURE(Fixture, "decoding refuses keys that are not points") {
    // Symbols 1 to 7 hold the first 35 bits of the scan key, prefix included.
    std::vector<std::uint8_t> bad_scan = symbols;
    std::fill_n(bad_scan.begin() + 1, 7, std::uint8_t{0});
    CHECK(decode(build(sp::HRP_MAINNET, bad_scan)) == sp::Status::InvalidPublicKey);

    // The prefix byte of the spend key starts at bit 264 and ends in payload
    // symbols 53 and 54.
    std::vector<std::uint8_t> bad_spend = symbols;
    bad_spend.at(1 + 53) = 0;
    bad_spend.at(1 + 54) = 0;
    CHECK(decode(build(sp::HRP_MAINNET, bad_spend)) == sp::Status::InvalidPublicKey);
}
