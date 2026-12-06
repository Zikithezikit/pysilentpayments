#pragma once

#include <cstddef>

namespace sp {

// Per-group recipient limit of BIP-352. Must equal
// SECP256K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT; secp.cpp checks that.
inline constexpr std::size_t K_MAX = 2323;

inline constexpr std::size_t SECRET_KEY_SIZE = 32;
inline constexpr std::size_t COMPRESSED_PUBKEY_SIZE = 33;
// A label is a compressed point; its tweak is a scalar.
inline constexpr std::size_t LABEL_SIZE = COMPRESSED_PUBKEY_SIZE;
inline constexpr std::size_t TWEAK_SIZE = 32;

// BIP-352, "Address encoding": the limit recommended for decoders, so that
// later versions can carry more data.
inline constexpr std::size_t MAX_ADDRESS_LENGTH = 1023;

// Consensus limit on the size of a script (MAX_SCRIPT_SIZE in Bitcoin Core's
// script/script.h). A longer scriptSig or scriptPubKey cannot be spent.
inline constexpr std::size_t MAX_SCRIPT_SIZE = 10000;
// BIP-141: a block weighs at most 4,000,000 units. A byte of witness data
// weighs one unit and any other byte of a transaction weighs four.
inline constexpr std::size_t MAX_BLOCK_WEIGHT = 4000000;
inline constexpr std::size_t WITNESS_SCALE_FACTOR = 4;
// Bounds the number of items in a witness and the size of each.
inline constexpr std::size_t MAX_WITNESS_SIZE = MAX_BLOCK_WEIGHT;

// An outpoint as a transaction serializes it: the 32-byte txid, then the
// output index as four little-endian bytes.
inline constexpr std::size_t OUTPOINT_SIZE = 36;
// The smallest input: an outpoint, the length byte of an empty scriptSig and
// the four bytes of the sequence number.
inline constexpr std::size_t MIN_INPUT_SIZE = OUTPOINT_SIZE + 1 + 4;
// No transaction that fits in a block has more inputs than this.
inline constexpr std::size_t MAX_INPUTS =
    MAX_BLOCK_WEIGHT / (WITNESS_SCALE_FACTOR * MIN_INPUT_SIZE);

// BIP-340: a public key as its x coordinate. A silent payment output is one.
inline constexpr std::size_t XONLY_PUBKEY_SIZE = 32;
// A taproot output: eight bytes of amount, the length byte of the script,
// then OP_1, a push of 32 bytes and the key (BIP-341).
inline constexpr std::size_t P2TR_OUTPUT_SIZE = 8 + 1 + 2 + XONLY_PUBKEY_SIZE;
// No transaction that fits in a block has more taproot outputs than this.
inline constexpr std::size_t MAX_TAPROOT_OUTPUTS =
    MAX_BLOCK_WEIGHT / (WITNESS_SCALE_FACTOR * P2TR_OUTPUT_SIZE);
// Every recipient gets a taproot output.
inline constexpr std::size_t MAX_RECIPIENTS = MAX_TAPROOT_OUTPUTS;
// The smallest output: eight bytes of amount and the length byte of an empty
// script. No transaction that fits in a block has more outputs than this.
inline constexpr std::size_t MIN_OUTPUT_SIZE = 8 + 1;
inline constexpr std::size_t MAX_OUTPUTS =
    MAX_BLOCK_WEIGHT / (WITNESS_SCALE_FACTOR * MIN_OUTPUT_SIZE);

// The most labels one scan takes. BIP-352 sets no limit, since a label number
// has 32 bits; this one bounds the memory of a call. A wallet that follows the
// BIP's advice has a handful of labels.
inline constexpr std::size_t MAX_LABELS = 1000000;

}  // namespace sp
