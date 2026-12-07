#include "core/inputs.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/hash160.hpp"
#include "core/keys.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace sp {

namespace {

using Bytes = std::span<const std::uint8_t>;

// The opcodes of the script templates in BIP-352, "Inputs For Shared Secret
// Derivation". A push opcode below 0x4c is the number of bytes it pushes.
constexpr std::uint8_t OP_0 = 0x00;
constexpr std::uint8_t OP_1 = 0x51;
constexpr std::uint8_t OP_16 = 0x60;
constexpr std::uint8_t OP_DUP = 0x76;
constexpr std::uint8_t OP_EQUAL = 0x87;
constexpr std::uint8_t OP_EQUALVERIFY = 0x88;
constexpr std::uint8_t OP_HASH160 = 0xa9;
constexpr std::uint8_t OP_CHECKSIG = 0xac;

constexpr std::size_t XONLY_SIZE = 32;
constexpr std::uint8_t EVEN_PREFIX = 0x02;
constexpr std::uint8_t ODD_PREFIX = 0x03;

// OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
constexpr std::size_t P2PKH_HASH_OFFSET = 3;
constexpr std::size_t P2PKH_SIZE = P2PKH_HASH_OFFSET + HASH160_SIZE + 2;
// OP_HASH160 <20 bytes> OP_EQUAL
constexpr std::size_t P2SH_HASH_OFFSET = 2;
constexpr std::size_t P2SH_SIZE = P2SH_HASH_OFFSET + HASH160_SIZE + 1;
// OP_0 <20 bytes>
constexpr std::size_t P2WPKH_HASH_OFFSET = 2;
constexpr std::size_t P2WPKH_SIZE = P2WPKH_HASH_OFFSET + HASH160_SIZE;
static_assert(P2WPKH_SIZE == P2WPKH_SCRIPT_SIZE);
// OP_1 <32 bytes>
constexpr std::size_t P2TR_KEY_OFFSET = 2;
constexpr std::size_t P2TR_SIZE = P2TR_KEY_OFFSET + XONLY_SIZE;
// The scriptSig of P2SH-P2WPKH: one push of the P2WPKH script.
constexpr std::size_t NESTED_SCRIPT_SIG_SIZE = 1 + P2WPKH_SIZE;

// BIP-141, "Witness program": a version opcode and one push of 2 to 40 bytes.
constexpr std::size_t WITNESS_PROGRAM_OFFSET = 2;
constexpr std::size_t WITNESS_PROGRAM_MIN_SIZE = 2;
constexpr std::size_t WITNESS_PROGRAM_MAX_SIZE = 40;

// BIP-341, "Script validation rules": the annex starts with this byte, and a
// control block is a version byte, the internal key and up to 128 hashes.
constexpr std::uint8_t ANNEX_TAG = 0x50;
constexpr std::size_t CONTROL_KEY_OFFSET = 1;
constexpr std::size_t CONTROL_BASE_SIZE = CONTROL_KEY_OFFSET + XONLY_SIZE;
constexpr std::size_t CONTROL_NODE_SIZE = 32;
constexpr std::size_t CONTROL_MAX_NODES = 128;
constexpr std::size_t CONTROL_MAX_SIZE =
    CONTROL_BASE_SIZE + (CONTROL_NODE_SIZE * CONTROL_MAX_NODES);

// BIP-341, "Constructing and spending Taproot outputs": the x coordinate of
// the point H, which has no known discrete logarithm.
constexpr std::array<std::uint8_t, XONLY_SIZE> NUMS_H = {
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0};

static_assert(HASH160_SIZE < OP_1);
static_assert(P2WPKH_SIZE < OP_1);
static_assert(XONLY_SIZE + 1 == COMPRESSED_PUBKEY_SIZE);

[[nodiscard]] bool is_p2pkh(Bytes script) noexcept {
    if (script.size() != P2PKH_SIZE) {
        return false;
    }
    if (script[0] != OP_DUP || script[1] != OP_HASH160) {
        return false;
    }
    if (script[2] != HASH160_SIZE) {
        return false;
    }
    if (script[P2PKH_SIZE - 2] != OP_EQUALVERIFY) {
        return false;
    }
    return script[P2PKH_SIZE - 1] == OP_CHECKSIG;
}

[[nodiscard]] bool is_p2sh(Bytes script) noexcept {
    if (script.size() != P2SH_SIZE) {
        return false;
    }
    if (script[0] != OP_HASH160) {
        return false;
    }
    if (script[1] != HASH160_SIZE) {
        return false;
    }
    return script[P2SH_SIZE - 1] == OP_EQUAL;
}

[[nodiscard]] bool is_p2wpkh(Bytes script) noexcept {
    if (script.size() != P2WPKH_SIZE) {
        return false;
    }
    if (script[0] != OP_0) {
        return false;
    }
    return script[1] == HASH160_SIZE;
}

[[nodiscard]] bool is_p2tr(Bytes script) noexcept {
    if (script.size() != P2TR_SIZE) {
        return false;
    }
    if (script[0] != OP_1) {
        return false;
    }
    return script[1] == XONLY_SIZE;
}

// Takes `candidate` as the key of the input if it is a point on the curve.
// If it is not, the input does not count, which is not a failure.
[[nodiscard]] Status accept_key(PublicKeyView candidate, InputKey& out) noexcept {
    const Status status = check_public_key(candidate);
    if (status == Status::InvalidPublicKey) {
        return Status::Ok;
    }
    if (status != Status::Ok) {
        return status;
    }
    std::ranges::copy(candidate, out.key.begin());
    out.found = true;
    return Status::Ok;
}

[[nodiscard]] bool hashes_to(PublicKeyView candidate,
                             std::span<const std::uint8_t, HASH160_SIZE> expected) noexcept {
    // A compressed key starts with one of two bytes; anything else cannot be
    // the key and need not be hashed.
    if (candidate[0] != EVEN_PREFIX && candidate[0] != ODD_PREFIX) {
        return false;
    }
    std::array<std::uint8_t, HASH160_SIZE> hash{};
    hash160(candidate, hash);
    return std::ranges::equal(hash, expected);
}

// P2PKH. The scriptSig of a valid spend can be malleated by a third party, so
// the key is not taken from a fixed position: it is the last 33 bytes of the
// scriptSig that hash to the value in the scriptPubKey.
[[nodiscard]] Status key_from_p2pkh(const InputView& input, InputKey& out) noexcept {
    const Bytes script_sig = input.script_sig;
    if (script_sig.size() > MAX_SCRIPT_SIZE) {
        return Status::InvalidLength;
    }
    const auto expected = input.script_pubkey.subspan<P2PKH_HASH_OFFSET, HASH160_SIZE>();
    for (std::size_t end = script_sig.size(); end >= COMPRESSED_PUBKEY_SIZE && !out.found; --end) {
        const PublicKeyView candidate =
            script_sig.subspan(end - COMPRESSED_PUBKEY_SIZE).first<COMPRESSED_PUBKEY_SIZE>();
        if (!hashes_to(candidate, expected)) {
            continue;
        }
        if (const Status status = accept_key(candidate, out); status != Status::Ok) {
            return status;
        }
    }
    return Status::Ok;
}

// P2WPKH, native or nested in P2SH: the key is the last witness item.
// Uncompressed keys are not counted.
[[nodiscard]] Status key_from_witness(const InputView& input, InputKey& out) noexcept {
    if (input.witness_items == 0 || input.witness_last.size() != COMPRESSED_PUBKEY_SIZE) {
        return Status::Ok;
    }
    return accept_key(input.witness_last.first<COMPRESSED_PUBKEY_SIZE>(), out);
}

[[nodiscard]] bool is_nested_p2wpkh(Bytes script_sig) noexcept {
    if (script_sig.size() != NESTED_SCRIPT_SIG_SIZE) {
        return false;
    }
    if (script_sig[0] != P2WPKH_SIZE) {
        return false;
    }
    return is_p2wpkh(script_sig.subspan(1));
}

// Finds the control block of a taproot spend, if it is a script path spend,
// and checks its size.
[[nodiscard]] Status find_control_block(const InputView& input, Bytes& control,
                                        bool& script_path) noexcept {
    std::size_t items = input.witness_items;
    control = input.witness_last;
    // BIP-341: with two or more items, a last item that starts with 0x50 is
    // the annex and is set aside.
    if (items > 1 && !control.empty() && control.front() == ANNEX_TAG) {
        --items;
        control = input.witness_second_last;
    }
    script_path = items > 1;
    if (!script_path) {
        return Status::Ok;
    }
    if (control.size() < CONTROL_BASE_SIZE) {
        return Status::InvalidControlBlock;
    }
    if (control.size() > CONTROL_MAX_SIZE) {
        return Status::InvalidControlBlock;
    }
    if ((control.size() - CONTROL_BASE_SIZE) % CONTROL_NODE_SIZE != 0) {
        return Status::InvalidControlBlock;
    }
    return Status::Ok;
}

// P2TR: the key is the output key in the scriptPubKey, for a key path and for
// a script path spend. The one exception is a script path spend whose
// internal key is H; that input does not count.
[[nodiscard]] Status key_from_p2tr(const InputView& input, InputKey& out) noexcept {
    if (input.witness_items == 0) {
        return Status::Ok;
    }
    Bytes control;
    bool script_path = false;
    if (const Status status = find_control_block(input, control, script_path);
        status != Status::Ok) {
        return status;
    }
    if (script_path &&
        std::ranges::equal(control.subspan(CONTROL_KEY_OFFSET, XONLY_SIZE), NUMS_H)) {
        return Status::Ok;
    }
    // An x-only key stands for the point with an even Y coordinate (BIP-340).
    std::array<std::uint8_t, COMPRESSED_PUBKEY_SIZE> candidate{};
    candidate.front() = EVEN_PREFIX;
    std::ranges::copy(input.script_pubkey.subspan(P2TR_KEY_OFFSET),
                      std::span(candidate).subspan(1).begin());
    return accept_key(candidate, out);
}

[[nodiscard]] Status require_equal(Bytes ours, Bytes theirs) noexcept {
    return std::ranges::equal(ours, theirs) ? Status::Ok : Status::SecretKeyMismatch;
}

// P2PKH, P2WPKH and P2SH-P2WPKH commit to the HASH160 of the public key.
[[nodiscard]] Status match_key_hash(Bytes script_pubkey, PublicKeyView pubkey) noexcept {
    std::array<std::uint8_t, HASH160_SIZE> hash{};
    hash160(pubkey, hash);
    if (is_p2pkh(script_pubkey)) {
        return require_equal(hash, script_pubkey.subspan(P2PKH_HASH_OFFSET, HASH160_SIZE));
    }
    if (is_p2wpkh(script_pubkey)) {
        return require_equal(hash, script_pubkey.subspan(P2WPKH_HASH_OFFSET));
    }
    if (!is_p2sh(script_pubkey)) {
        return Status::SecretKeyMismatch;
    }
    // The redeem script of P2SH-P2WPKH is the P2WPKH script of the key hash.
    std::array<std::uint8_t, P2WPKH_SCRIPT_SIZE> redeem_script{OP_0, HASH160_SIZE};
    std::ranges::copy(hash, std::span(redeem_script).subspan<P2WPKH_HASH_OFFSET>().begin());
    hash160(redeem_script, hash);
    return require_equal(hash, script_pubkey.subspan(P2SH_HASH_OFFSET, HASH160_SIZE));
}

}  // namespace

Status match_secret_key(Bytes script_pubkey, SecretKeyView secret_key,
                        InputKeyKind& kind) noexcept {
    if (script_pubkey.size() > MAX_SCRIPT_SIZE) {
        return Status::InvalidLength;
    }
    // The public key is computed in constant time; everything after it
    // compares public data.
    std::array<std::uint8_t, COMPRESSED_PUBKEY_SIZE> pubkey{};
    if (const Status status = create_public_key(secret_key, pubkey); status != Status::Ok) {
        return status;
    }
    if (is_p2tr(script_pubkey)) {
        kind = InputKeyKind::Taproot;
        // BIP-341: the output key is the X coordinate, with either parity.
        return require_equal(std::span(pubkey).subspan<1>(),
                             script_pubkey.subspan(P2TR_KEY_OFFSET));
    }
    kind = InputKeyKind::Plain;
    return match_key_hash(script_pubkey, pubkey);
}

Status extract_input_key(const InputView& input, InputKey& out) noexcept {
    out = InputKey{};
    const Bytes script_pubkey = input.script_pubkey;
    if (input.script_sig.size() > MAX_SCRIPT_SIZE || script_pubkey.size() > MAX_SCRIPT_SIZE) {
        return Status::InvalidLength;
    }
    if (input.witness_items > MAX_WITNESS_SIZE || input.witness_last.size() > MAX_WITNESS_SIZE ||
        input.witness_second_last.size() > MAX_WITNESS_SIZE) {
        return Status::InvalidLength;
    }
    if (is_p2pkh(script_pubkey)) {
        return key_from_p2pkh(input, out);
    }
    if (is_p2sh(script_pubkey) && is_nested_p2wpkh(input.script_sig)) {
        return key_from_witness(input, out);
    }
    if (is_p2wpkh(script_pubkey)) {
        return key_from_witness(input, out);
    }
    if (is_p2tr(script_pubkey)) {
        return key_from_p2tr(input, out);
    }
    return Status::Ok;
}

bool spends_future_segwit(Bytes script_pubkey) noexcept {
    const std::size_t size = script_pubkey.size();
    if (size < WITNESS_PROGRAM_OFFSET + WITNESS_PROGRAM_MIN_SIZE) {
        return false;
    }
    if (size > WITNESS_PROGRAM_OFFSET + WITNESS_PROGRAM_MAX_SIZE) {
        return false;
    }
    // OP_2 to OP_16 are the versions above 1.
    if (script_pubkey[0] <= OP_1 || script_pubkey[0] > OP_16) {
        return false;
    }
    return script_pubkey[1] == size - WITNESS_PROGRAM_OFFSET;
}

}  // namespace sp
