// Matching a secret key to the scriptPubKey its input spends. The first byte
// picks one of two runs:
//
// - a template: the script is built from the key's public key as one of the
//   four kinds of BIP-352, "Inputs For Shared Secret Derivation". It must
//   match, with the kind of its template, and stop matching once any one byte
//   of it changes, because no two templates have the same length.
// - raw input: script and key come from the fuzzer. A match must be one of
//   the four templates, of the kind it reports.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "core/hash160.hpp"
#include "core/inputs.hpp"
#include "core/keys.hpp"
#include "core/status.hpp"

#include "harness.hpp"

namespace {

using Bytes = std::vector<std::uint8_t>;
using PublicKey = std::array<std::uint8_t, sp::COMPRESSED_PUBKEY_SIZE>;
using Hash = std::array<std::uint8_t, sp::HASH160_SIZE>;

constexpr std::uint8_t OP_0 = 0x00;
constexpr std::uint8_t OP_1 = 0x51;
constexpr std::uint8_t OP_DUP = 0x76;
constexpr std::uint8_t OP_EQUAL = 0x87;
constexpr std::uint8_t OP_EQUALVERIFY = 0x88;
constexpr std::uint8_t OP_HASH160 = 0xa9;
constexpr std::uint8_t OP_CHECKSIG = 0xac;
// An x-only key: the compressed key without its parity byte (BIP-340).
constexpr std::size_t XONLY_SIZE = sp::COMPRESSED_PUBKEY_SIZE - 1;
constexpr std::uint8_t HASH_PUSH = sp::HASH160_SIZE;
constexpr std::uint8_t XONLY_PUSH = XONLY_SIZE;
constexpr std::size_t P2PKH_SIZE = 3 + sp::HASH160_SIZE + 2;
constexpr std::size_t P2SH_SIZE = 2 + sp::HASH160_SIZE + 1;
constexpr std::size_t P2TR_SIZE = 2 + XONLY_SIZE;

enum class Template : std::uint8_t { P2pkh, P2shP2wpkh, P2wpkh, P2tr };
constexpr std::size_t TEMPLATES = 4;

void append(Bytes& bytes, std::span<const std::uint8_t> item) {
    bytes.insert(bytes.end(), item.begin(), item.end());
}

Hash key_hash(const PublicKey& pubkey) {
    Hash hash{};
    sp::hash160(pubkey, hash);
    return hash;
}

Bytes p2wpkh(const PublicKey& pubkey) {
    Bytes script{OP_0, HASH_PUSH};
    append(script, key_hash(pubkey));
    return script;
}

Bytes script_for(Template kind, const PublicKey& pubkey) {
    switch (kind) {
        case Template::P2pkh: {
            Bytes script{OP_DUP, OP_HASH160, HASH_PUSH};
            append(script, key_hash(pubkey));
            append(script, std::array{OP_EQUALVERIFY, OP_CHECKSIG});
            return script;
        }
        case Template::P2shP2wpkh: {
            const Bytes redeem_script = p2wpkh(pubkey);
            std::array<std::uint8_t, sp::P2WPKH_SCRIPT_SIZE> fixed{};
            fuzz::require(redeem_script.size() == fixed.size());
            std::ranges::copy(redeem_script, fixed.begin());
            Hash hash{};
            sp::hash160(fixed, hash);
            Bytes script{OP_HASH160, HASH_PUSH};
            append(script, hash);
            script.push_back(OP_EQUAL);
            return script;
        }
        case Template::P2wpkh:
            return p2wpkh(pubkey);
        case Template::P2tr: {
            Bytes script{OP_1, XONLY_PUSH};
            append(script, std::span(pubkey).subspan<1>());
            return script;
        }
    }
    return {};
}

void check_template(fuzz::Input& input) {
    const auto kind = static_cast<Template>(input.byte() % TEMPLATES);
    const std::size_t position = input.byte();
    const std::uint8_t flip = input.byte();
    const std::span<const std::uint8_t> bytes = input.bytes(sp::SECRET_KEY_SIZE);
    if (bytes.size() != sp::SECRET_KEY_SIZE) {
        return;
    }
    const sp::SecretKeyView key = bytes.first<sp::SECRET_KEY_SIZE>();
    PublicKey pubkey{};
    if (sp::create_public_key(key, pubkey) != sp::Status::Ok) {
        sp::InputKeyKind ignored = sp::InputKeyKind::Plain;
        fuzz::require(sp::match_secret_key({}, key, ignored) == sp::Status::InvalidSecretKey);
        return;
    }
    Bytes script = script_for(kind, pubkey);
    sp::InputKeyKind found = sp::InputKeyKind::Plain;
    fuzz::require(sp::match_secret_key(script, key, found) == sp::Status::Ok);
    const sp::InputKeyKind expected =
        kind == Template::P2tr ? sp::InputKeyKind::Taproot : sp::InputKeyKind::Plain;
    fuzz::require(found == expected);
    if (flip == 0) {
        return;
    }
    script.at(position % script.size()) ^= flip;
    fuzz::require(sp::match_secret_key(script, key, found) == sp::Status::SecretKeyMismatch);
}

bool is_template(std::span<const std::uint8_t> script, sp::InputKeyKind kind) {
    if (kind == sp::InputKeyKind::Taproot) {
        return script.size() == P2TR_SIZE && script[0] == OP_1 && script[1] == XONLY_PUSH;
    }
    switch (script.size()) {
        case P2PKH_SIZE:
            return script[0] == OP_DUP && script[1] == OP_HASH160 && script[2] == HASH_PUSH &&
                   script[P2PKH_SIZE - 2] == OP_EQUALVERIFY &&
                   script[P2PKH_SIZE - 1] == OP_CHECKSIG;
        case P2SH_SIZE:
            return script[0] == OP_HASH160 && script[1] == HASH_PUSH &&
                   script[P2SH_SIZE - 1] == OP_EQUAL;
        case sp::P2WPKH_SCRIPT_SIZE:
            return script[0] == OP_0 && script[1] == HASH_PUSH;
        default:
            return false;
    }
}

void check_raw(fuzz::Input& input) {
    const std::span<const std::uint8_t> bytes = input.bytes(sp::SECRET_KEY_SIZE);
    if (bytes.size() != sp::SECRET_KEY_SIZE) {
        return;
    }
    const std::span<const std::uint8_t> script = input.rest();
    sp::InputKeyKind kind = sp::InputKeyKind::Plain;
    const sp::Status status =
        sp::match_secret_key(script, bytes.first<sp::SECRET_KEY_SIZE>(), kind);
    fuzz::require(status == sp::Status::Ok || status == sp::Status::SecretKeyMismatch ||
                  status == sp::Status::InvalidSecretKey || status == sp::Status::InvalidLength);
    if (status == sp::Status::Ok) {
        fuzz::require(is_template(script, kind));
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    fuzz::init();
    fuzz::Input input(data, size);
    if (input.byte() % 2 == 0) {
        check_template(input);
    } else {
        check_raw(input);
    }
    return 0;
}
