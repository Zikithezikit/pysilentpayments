#include "core/hash160.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>

#include "core/keys.hpp"
#include "core/limits.hpp"

namespace sp {

namespace {

constexpr std::size_t BYTE_BITS = 8;
constexpr std::size_t WORD_SIZE = 4;
constexpr std::size_t BLOCK_SIZE = 64;
constexpr std::size_t BLOCK_WORDS = BLOCK_SIZE / WORD_SIZE;
constexpr std::size_t SHA256_SIZE = 32;
// Both hashes pad a message with this byte, zeros and the 8-byte bit length.
constexpr std::uint8_t PADDING_BYTE = 0x80;
constexpr std::size_t LENGTH_SIZE = 8;

// A public key, a P2WPKH script and a SHA-256 hash fit in a single padded
// block. The code below relies on it: there is no loop over blocks.
static_assert(COMPRESSED_PUBKEY_SIZE + 1 + LENGTH_SIZE <= BLOCK_SIZE);
static_assert(P2WPKH_SCRIPT_SIZE + 1 + LENGTH_SIZE <= BLOCK_SIZE);
static_assert(SHA256_SIZE + 1 + LENGTH_SIZE <= BLOCK_SIZE);
static_assert(HASH160_SIZE % WORD_SIZE == 0);

using Block = std::array<std::uint8_t, BLOCK_SIZE>;

// FIPS 180-4, section 4.2.2.
constexpr std::size_t SHA256_ROUNDS = 64;
constexpr std::array<std::uint32_t, SHA256_ROUNDS> SHA256_K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
// FIPS 180-4, section 5.3.3.
constexpr std::size_t SHA256_WORDS = SHA256_SIZE / WORD_SIZE;
constexpr std::array<std::uint32_t, SHA256_WORDS> SHA256_INIT = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

// "RIPEMD-160: A Strengthened Version of RIPEMD" (Dobbertin, Bosselaers,
// Preneel, 1996), appendix A: the message word and the rotation for each of
// the 80 steps of the left and of the right line, and the round constants.
constexpr std::size_t RIPEMD_STEPS = 80;
constexpr std::size_t RIPEMD_ROUND_STEPS = 16;
constexpr std::size_t RIPEMD_ROUNDS = RIPEMD_STEPS / RIPEMD_ROUND_STEPS;
constexpr std::size_t RIPEMD_WORDS = HASH160_SIZE / WORD_SIZE;
constexpr int RIPEMD_C_ROTATION = 10;
using StepTable = std::array<std::uint8_t, RIPEMD_STEPS>;
constexpr StepTable RIPEMD_WORD_LEFT = {
    0,  1, 2,  3, 4,  5,  6, 7,  8, 9,  10, 11, 12, 13, 14, 15, 7,  4,  13, 1,
    10, 6, 15, 3, 12, 0,  9, 5,  2, 14, 11, 8,  3,  10, 14, 4,  9,  15, 8,  1,
    2,  7, 0,  6, 13, 11, 5, 12, 1, 9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15,
    14, 5, 6,  2, 4,  0,  5, 9,  7, 12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13};
constexpr StepTable RIPEMD_WORD_RIGHT = {
    5,  14, 7,  0,  9,  2,  11, 4,  13, 6, 15, 8, 1,  10, 3,  12, 6, 11, 3, 7,
    0,  13, 5,  10, 14, 15, 8,  12, 4,  9, 1,  2, 15, 5,  1,  3,  7, 14, 6, 9,
    11, 8,  12, 2,  10, 0,  4,  13, 8,  6, 4,  1, 3,  11, 15, 0,  5, 12, 2, 13,
    9,  7,  10, 14, 12, 15, 10, 4,  1,  5, 8,  7, 6,  2,  13, 14, 0, 3,  9, 11};
constexpr StepTable RIPEMD_ROTATION_LEFT = {
    11, 14, 15, 12, 5, 8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,  7,  6,  8,  13,
    11, 9,  7,  15, 7, 12, 15, 9,  11, 7,  13, 12, 11, 13, 6,  7,  14, 9,  13, 15,
    14, 8,  13, 6,  5, 12, 7,  5,  11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,
    8,  6,  5,  12, 9, 15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6};
constexpr StepTable RIPEMD_ROTATION_RIGHT = {
    8,  9,  9,  11, 13, 15, 15, 5, 7,  7,  8,  11, 14, 14, 12, 6,  9,  13, 15, 7,
    12, 8,  9,  11, 7,  7,  12, 7, 6,  15, 13, 11, 9,  7,  15, 11, 8,  6,  6,  14,
    12, 13, 5,  14, 13, 13, 7,  5, 15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,
    12, 5,  15, 8,  8,  5,  12, 9, 12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11};
constexpr std::array<std::uint32_t, RIPEMD_ROUNDS> RIPEMD_K_LEFT = {
    0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e};
constexpr std::array<std::uint32_t, RIPEMD_ROUNDS> RIPEMD_K_RIGHT = {
    0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000};
constexpr std::array<std::uint32_t, RIPEMD_WORDS> RIPEMD_INIT = {0x67452301, 0xefcdab89, 0x98badcfe,
                                                                 0x10325476, 0xc3d2e1f0};

// The tables above are typed in by hand. In each round the message words are
// used once each, and every rotation is a real one.
[[nodiscard]] constexpr bool is_word_order(const StepTable& table) noexcept {
    for (std::size_t round = 0; round < RIPEMD_ROUNDS; ++round) {
        std::array<bool, BLOCK_WORDS> seen{};
        for (std::size_t i = 0; i < RIPEMD_ROUND_STEPS; ++i) {
            const std::uint8_t word = table[(round * RIPEMD_ROUND_STEPS) + i];
            if (word >= BLOCK_WORDS || seen[word]) {
                return false;
            }
            seen[word] = true;
        }
    }
    return true;
}
constexpr std::uint8_t WORD_BITS = WORD_SIZE * BYTE_BITS;
static_assert(RIPEMD_ROUND_STEPS == BLOCK_WORDS);
static_assert(is_word_order(RIPEMD_WORD_LEFT));
static_assert(is_word_order(RIPEMD_WORD_RIGHT));
static_assert(std::ranges::all_of(RIPEMD_ROTATION_LEFT,
                                  [](std::uint8_t r) { return r > 0 && r < WORD_BITS; }));
static_assert(std::ranges::all_of(RIPEMD_ROTATION_RIGHT,
                                  [](std::uint8_t r) { return r > 0 && r < WORD_BITS; }));

// Writes `message`, the padding and the bit length into one block. SHA-256
// stores the length big-endian, RIPEMD-160 little-endian.
void pad(std::span<const std::uint8_t> message, bool big_endian_length, Block& block) noexcept {
    block.fill(0);
    for (std::size_t i = 0; i < message.size(); ++i) {
        block[i] = message[i];
    }
    block[message.size()] = PADDING_BYTE;
    const std::uint64_t bits = message.size() * BYTE_BITS;
    for (std::size_t i = 0; i < LENGTH_SIZE; ++i) {
        const auto byte = static_cast<std::uint8_t>(bits >> (BYTE_BITS * i));
        block[big_endian_length ? BLOCK_SIZE - 1 - i : BLOCK_SIZE - LENGTH_SIZE + i] = byte;
    }
}

[[nodiscard]] std::uint32_t load_word(const Block& block, std::size_t index,
                                      bool big_endian) noexcept {
    std::uint32_t word = 0;
    for (std::size_t i = 0; i < WORD_SIZE; ++i) {
        const std::size_t shift = BYTE_BITS * (big_endian ? WORD_SIZE - 1 - i : i);
        word |= static_cast<std::uint32_t>(block[(index * WORD_SIZE) + i]) << shift;
    }
    return word;
}

void store_word(std::uint32_t word, bool big_endian,
                std::span<std::uint8_t, WORD_SIZE> out) noexcept {
    for (std::size_t i = 0; i < WORD_SIZE; ++i) {
        const std::size_t shift = BYTE_BITS * (big_endian ? WORD_SIZE - 1 - i : i);
        out[i] = static_cast<std::uint8_t>(word >> shift);
    }
}

// FIPS 180-4, section 6.2.2, for a message of one block.
void sha256_block(const Block& block, std::span<std::uint8_t, SHA256_SIZE> out) noexcept {
    std::array<std::uint32_t, SHA256_ROUNDS> w{};
    for (std::size_t t = 0; t < BLOCK_WORDS; ++t) {
        w[t] = load_word(block, t, true);
    }
    for (std::size_t t = BLOCK_WORDS; t < SHA256_ROUNDS; ++t) {
        const std::uint32_t s0 =
            std::rotr(w[t - 15], 7) ^ std::rotr(w[t - 15], 18) ^ (w[t - 15] >> 3U);
        const std::uint32_t s1 =
            std::rotr(w[t - 2], 17) ^ std::rotr(w[t - 2], 19) ^ (w[t - 2] >> 10U);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    // The working variables a to h, in that order.
    std::array<std::uint32_t, SHA256_WORDS> v = SHA256_INIT;
    for (std::size_t t = 0; t < SHA256_ROUNDS; ++t) {
        const std::uint32_t sum1 = std::rotr(v[4], 6) ^ std::rotr(v[4], 11) ^ std::rotr(v[4], 25);
        const std::uint32_t choose = (v[4] & v[5]) ^ (~v[4] & v[6]);
        const std::uint32_t t1 = v[7] + sum1 + choose + SHA256_K[t] + w[t];
        const std::uint32_t sum0 = std::rotr(v[0], 2) ^ std::rotr(v[0], 13) ^ std::rotr(v[0], 22);
        const std::uint32_t majority = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        v = {t1 + sum0 + majority, v[0], v[1], v[2], v[3] + t1, v[4], v[5], v[6]};
    }
    for (std::size_t i = 0; i < SHA256_WORDS; ++i) {
        store_word(SHA256_INIT[i] + v[i], true, out.subspan(i * WORD_SIZE).first<WORD_SIZE>());
    }
}

// The five boolean functions of RIPEMD-160, in the order the left line uses
// them. The right line uses them in reverse.
[[nodiscard]] std::uint32_t ripemd_f(std::size_t round, std::uint32_t x, std::uint32_t y,
                                     std::uint32_t z) noexcept {
    switch (round) {
        case 0:
            return x ^ y ^ z;
        case 1:
            return (x & y) | (~x & z);
        case 2:
            return (x | ~y) ^ z;
        case 3:
            return (x & z) | (y & ~z);
        default:
            return x ^ (y | ~z);
    }
}

using RipemdState = std::array<std::uint32_t, RIPEMD_WORDS>;

// One step of either line: the state (A, B, C, D, E) becomes
// (E, rotl(A + f + X + K, s) + E, B, rotl(C, 10), D).
void ripemd_step(RipemdState& v, std::uint32_t f, std::uint32_t word, std::uint32_t k,
                 std::uint8_t rotation) noexcept {
    const std::uint32_t t = std::rotl(v[0] + f + word + k, rotation) + v[4];
    v = {v[4], t, v[1], std::rotl(v[2], RIPEMD_C_ROTATION), v[3]};
}

// RIPEMD-160 for a message of one block.
void ripemd160_block(const Block& block, std::span<std::uint8_t, HASH160_SIZE> out) noexcept {
    std::array<std::uint32_t, BLOCK_WORDS> x{};
    for (std::size_t i = 0; i < BLOCK_WORDS; ++i) {
        x[i] = load_word(block, i, false);
    }
    RipemdState left = RIPEMD_INIT;
    RipemdState right = RIPEMD_INIT;
    for (std::size_t j = 0; j < RIPEMD_STEPS; ++j) {
        const std::size_t round = j / RIPEMD_ROUND_STEPS;
        ripemd_step(left, ripemd_f(round, left[1], left[2], left[3]), x[RIPEMD_WORD_LEFT[j]],
                    RIPEMD_K_LEFT[round], RIPEMD_ROTATION_LEFT[j]);
        ripemd_step(right, ripemd_f(RIPEMD_ROUNDS - 1 - round, right[1], right[2], right[3]),
                    x[RIPEMD_WORD_RIGHT[j]], RIPEMD_K_RIGHT[round], RIPEMD_ROTATION_RIGHT[j]);
    }
    // The two lines are combined with the words rotated by one position.
    for (std::size_t i = 0; i < RIPEMD_WORDS; ++i) {
        const std::uint32_t word = RIPEMD_INIT[(i + 1) % RIPEMD_WORDS] +
                                   left[(i + 2) % RIPEMD_WORDS] + right[(i + 3) % RIPEMD_WORDS];
        store_word(word, false, out.subspan(i * WORD_SIZE).first<WORD_SIZE>());
    }
}

// RIPEMD-160(SHA-256(message)), for the message sizes checked above.
void hash160_of(std::span<const std::uint8_t> message,
                std::span<std::uint8_t, HASH160_SIZE> out) noexcept {
    Block block{};
    pad(message, true, block);
    std::array<std::uint8_t, SHA256_SIZE> digest{};
    sha256_block(block, digest);
    pad(digest, false, block);
    ripemd160_block(block, out);
}

}  // namespace

void hash160(PublicKeyView key, std::span<std::uint8_t, HASH160_SIZE> out) noexcept {
    hash160_of(key, out);
}

void hash160(P2wpkhScriptView script, std::span<std::uint8_t, HASH160_SIZE> out) noexcept {
    hash160_of(script, out);
}

}  // namespace sp
