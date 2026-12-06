#include "core/address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <numeric>
#include <span>
#include <string_view>

#include "core/bech32m.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

namespace {

constexpr std::size_t BYTE_BITS = 8;
constexpr std::size_t PAYLOAD_SIZE = 2 * COMPRESSED_PUBKEY_SIZE;
// ceil(66 * 8 / 5) = 106 symbols; the last one carries two padding bits.
constexpr std::size_t PAYLOAD_SYMBOLS =
    (PAYLOAD_SIZE * BYTE_BITS + bech32m::SYMBOL_BITS - 1) / bech32m::SYMBOL_BITS;
constexpr std::size_t PADDING_BITS =
    (PAYLOAD_SYMBOLS * bech32m::SYMBOL_BITS) - (PAYLOAD_SIZE * BYTE_BITS);
constexpr std::uint8_t PADDING_MASK = (1U << PADDING_BITS) - 1;
// Version symbol and payload: what the decoder has to keep.
constexpr std::size_t HEAD_SYMBOLS = 1 + PAYLOAD_SYMBOLS;
constexpr std::size_t V0_DATA_SYMBOLS = HEAD_SYMBOLS + bech32m::CHECKSUM_SIZE;
static_assert(HRP_MAINNET.size() <= HRP_TESTNET.size());
static_assert(HRP_TESTNET.size() + 1 + V0_DATA_SYMBOLS == V0_ADDRESS_MAX_LENGTH);
static_assert(V0_ADDRESS_MAX_LENGTH <= MAX_ADDRESS_LENGTH);

constexpr std::uint8_t VERSION_0 = 0;
// BIP-352, "Versions": reserved for a change that is not backwards compatible.
constexpr std::uint8_t VERSION_RESERVED = 31;

// Printable ASCII, the only characters Bech32 allows (BIP-173).
constexpr char FIRST_PRINTABLE = '!';
constexpr char LAST_PRINTABLE = '~';
constexpr char CASE_BIT = 'a' - 'A';

using Payload = std::array<std::uint8_t, PAYLOAD_SIZE>;
using HeadSymbols = std::array<std::uint8_t, HEAD_SYMBOLS>;

[[nodiscard]] constexpr bool is_upper(char c) noexcept {
    return c >= 'A' && c <= 'Z';
}
[[nodiscard]] constexpr bool is_lower(char c) noexcept {
    return c >= 'a' && c <= 'z';
}
[[nodiscard]] constexpr char to_lower(char c) noexcept {
    return is_upper(c) ? static_cast<char>(c + CASE_BIT) : c;
}

// Checks the character rules of BIP-173 and finds the last separator.
[[nodiscard]] Status find_separator(std::span<const char> address,
                                    std::size_t& separator) noexcept {
    if (address.size() > MAX_ADDRESS_LENGTH) {
        return Status::AddressTooLong;
    }
    bool lower = false;
    bool upper = false;
    bool found = false;
    for (std::size_t i = 0; i < address.size(); ++i) {
        const char c = address[i];
        if (c < FIRST_PRINTABLE || c > LAST_PRINTABLE) {
            return Status::AddressMalformed;
        }
        lower = lower || is_lower(c);
        upper = upper || is_upper(c);
        if (c == bech32m::SEPARATOR) {
            separator = i;
            found = true;
        }
    }
    if (lower && upper) {
        return Status::AddressMalformed;
    }
    // A version symbol and the checksum have to follow the separator.
    if (!found || address.size() - separator - 1 < 1 + bech32m::CHECKSUM_SIZE) {
        return Status::AddressMalformed;
    }
    return Status::Ok;
}

[[nodiscard]] Status match_hrp(std::span<const char> prefix, std::string_view& hrp) noexcept {
    for (const std::string_view candidate : {HRP_MAINNET, HRP_TESTNET}) {
        bool equal = prefix.size() == candidate.size();
        for (std::size_t i = 0; equal && i < candidate.size(); ++i) {
            equal = to_lower(prefix[i]) == candidate[i];
        }
        if (equal) {
            hrp = candidate;
            return Status::Ok;
        }
    }
    return Status::AddressPrefix;
}

// Reads the data part: verifies the checksum and keeps the version symbol and
// the first PAYLOAD_SYMBOLS payload symbols.
[[nodiscard]] Status read_data(std::string_view hrp, std::span<const char> data,
                               HeadSymbols& head) noexcept {
    if (data.size() < 1 + bech32m::CHECKSUM_SIZE || data.size() > MAX_ADDRESS_LENGTH) {
        return Status::AddressMalformed;
    }
    std::uint32_t state = bech32m::polymod_start(hrp);
    for (std::size_t i = 0; i < data.size(); ++i) {
        const std::uint8_t symbol = bech32m::symbol_from_char(to_lower(data[i]));
        if (symbol >= bech32m::SYMBOL_COUNT) {
            return Status::AddressMalformed;
        }
        state = bech32m::polymod_step(state, symbol);
        if (i < head.size()) {
            head[i] = symbol;
        }
    }
    if (state != bech32m::CHECKSUM_CONSTANT) {
        return Status::AddressChecksum;
    }
    return Status::Ok;
}

// The symbol at `index`, or zero past the end.
[[nodiscard]] std::uint32_t symbol_or_zero(std::span<const std::uint8_t, PAYLOAD_SYMBOLS> symbols,
                                           std::size_t index) noexcept {
    return index < symbols.size() ? symbols[index] : 0U;
}

// Regroups 5-bit symbols into bytes. Each byte lies within three symbols.
void payload_from_symbols(std::span<const std::uint8_t, PAYLOAD_SYMBOLS> symbols,
                          Payload& payload) noexcept {
    constexpr std::size_t WINDOW_BITS = 3 * bech32m::SYMBOL_BITS;
    static_assert(bech32m::SYMBOL_BITS - 1 + BYTE_BITS <= WINDOW_BITS);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        const std::size_t bit = i * BYTE_BITS;
        const std::size_t first = bit / bech32m::SYMBOL_BITS;
        const std::size_t offset = bit % bech32m::SYMBOL_BITS;
        const std::uint32_t window =
            (symbol_or_zero(symbols, first) << (2 * bech32m::SYMBOL_BITS)) |
            (symbol_or_zero(symbols, first + 1) << bech32m::SYMBOL_BITS) |
            symbol_or_zero(symbols, first + 2);
        payload[i] = static_cast<std::uint8_t>(window >> (WINDOW_BITS - BYTE_BITS - offset));
    }
}

// Regroups bytes into 5-bit symbols, zero-padded. Each symbol lies within two bytes.
void symbols_from_payload(const Payload& payload,
                          std::span<std::uint8_t, PAYLOAD_SYMBOLS> symbols) noexcept {
    constexpr std::size_t WINDOW_BITS = 2 * BYTE_BITS;
    static_assert(BYTE_BITS - 1 + bech32m::SYMBOL_BITS <= WINDOW_BITS);
    for (std::size_t i = 0; i < symbols.size(); ++i) {
        const std::size_t bit = i * bech32m::SYMBOL_BITS;
        const std::size_t first = bit / BYTE_BITS;
        const std::size_t offset = bit % BYTE_BITS;
        const std::uint32_t high = payload[first];
        const std::uint32_t low = first + 1 < payload.size() ? payload[first + 1] : 0U;
        const std::uint32_t window = (high << BYTE_BITS) | low;
        symbols[i] = static_cast<std::uint8_t>(
            (window >> (WINDOW_BITS - bech32m::SYMBOL_BITS - offset)) & bech32m::SYMBOL_MASK);
    }
}

// Applies the version rules to the number of payload symbols and the padding.
[[nodiscard]] Status check_version(const HeadSymbols& head, std::size_t payload_symbols) noexcept {
    const std::uint8_t version = head.front();
    if (version >= VERSION_RESERVED) {
        return Status::AddressVersion;
    }
    if (payload_symbols < PAYLOAD_SYMBOLS) {
        return Status::AddressPayload;
    }
    if (version != VERSION_0) {
        return Status::Ok;
    }
    if (payload_symbols != PAYLOAD_SYMBOLS || (head.back() & PADDING_MASK) != 0) {
        return Status::AddressPayload;
    }
    return Status::Ok;
}

[[nodiscard]] Status check_keys(PublicKeyView scan_pubkey, PublicKeyView spend_pubkey) noexcept {
    if (const Status status = check_public_key(scan_pubkey); status != Status::Ok) {
        return status;
    }
    return check_public_key(spend_pubkey);
}

}  // namespace

Status encode_address(std::string_view hrp, PublicKeyView scan_pubkey, PublicKeyView spend_pubkey,
                      std::span<char> out, std::size_t& length) noexcept {
    length = 0;
    if (hrp != HRP_MAINNET && hrp != HRP_TESTNET) {
        return Status::AddressPrefix;
    }
    const std::size_t total = hrp.size() + 1 + V0_DATA_SYMBOLS;
    if (out.size() < total) {
        return Status::InvalidLength;
    }
    if (const Status status = check_keys(scan_pubkey, spend_pubkey); status != Status::Ok) {
        return status;
    }
    Payload payload{};
    for (std::size_t i = 0; i < COMPRESSED_PUBKEY_SIZE; ++i) {
        payload[i] = scan_pubkey[i];
        payload[COMPRESSED_PUBKEY_SIZE + i] = spend_pubkey[i];
    }
    // The checksum symbols are zero while the checksum is computed.
    std::array<std::uint8_t, V0_DATA_SYMBOLS> data{};
    data.front() = VERSION_0;
    symbols_from_payload(payload, std::span(data).subspan<1, PAYLOAD_SYMBOLS>());
    const std::uint32_t state = bech32m::CHECKSUM_CONSTANT ^
                                std::accumulate(data.begin(), data.end(),
                                                bech32m::polymod_start(hrp), bech32m::polymod_step);
    for (std::size_t i = 0; i < bech32m::CHECKSUM_SIZE; ++i) {
        const std::size_t shift = bech32m::SYMBOL_BITS * (bech32m::CHECKSUM_SIZE - 1 - i);
        data[HEAD_SYMBOLS + i] = static_cast<std::uint8_t>((state >> shift) & bech32m::SYMBOL_MASK);
    }
    for (std::size_t i = 0; i < hrp.size(); ++i) {
        out[i] = hrp[i];
    }
    out[hrp.size()] = bech32m::SEPARATOR;
    for (std::size_t i = 0; i < data.size(); ++i) {
        out[hrp.size() + 1 + i] = bech32m::char_from_symbol(data[i]);
    }
    length = total;
    return Status::Ok;
}

Status decode_address(std::span<const char> address, DecodedAddress& out) noexcept {
    out = DecodedAddress{};
    std::size_t separator = 0;
    if (const Status status = find_separator(address, separator); status != Status::Ok) {
        return status;
    }
    std::string_view hrp;
    if (const Status status = match_hrp(address.first(separator), hrp); status != Status::Ok) {
        return status;
    }
    const std::span<const char> data = address.subspan(separator + 1);
    HeadSymbols head{};
    if (const Status status = read_data(hrp, data, head); status != Status::Ok) {
        return status;
    }
    const std::size_t payload_symbols = data.size() - 1 - bech32m::CHECKSUM_SIZE;
    if (const Status status = check_version(head, payload_symbols); status != Status::Ok) {
        return status;
    }
    Payload payload{};
    payload_from_symbols(std::span(head).subspan<1, PAYLOAD_SYMBOLS>(), payload);
    const std::span<const std::uint8_t, PAYLOAD_SIZE> keys(payload);
    const PublicKeyView scan_pubkey = keys.first<COMPRESSED_PUBKEY_SIZE>();
    const PublicKeyView spend_pubkey = keys.last<COMPRESSED_PUBKEY_SIZE>();
    if (const Status status = check_keys(scan_pubkey, spend_pubkey); status != Status::Ok) {
        return status;
    }
    out.hrp = hrp;
    out.version = head.front();
    for (std::size_t i = 0; i < COMPRESSED_PUBKEY_SIZE; ++i) {
        out.scan_pubkey[i] = scan_pubkey[i];
        out.spend_pubkey[i] = spend_pubkey[i];
    }
    return Status::Ok;
}

}  // namespace sp
