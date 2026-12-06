// The only file that calls libsecp256k1.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>

#include <secp256k1.h>
#include <secp256k1_silentpayments.h>

#include "core/context.hpp"
#include "core/keys.hpp"
#include "core/labels.hpp"
#include "core/limits.hpp"
#include "core/os_random.hpp"
#include "core/secure.hpp"
#include "core/status.hpp"

namespace sp {

static_assert(K_MAX == SECP256K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT);
// libsecp256k1 takes keys, tweaks and labels as bare pointers to arrays of
// these sizes (seckey32, tweak32, out33 in its headers).
static_assert(SECRET_KEY_SIZE == 32);
static_assert(TWEAK_SIZE == 32);
static_assert(COMPRESSED_PUBKEY_SIZE == 33);
static_assert(LABEL_SIZE == 33);

namespace {

struct ContextHolder {
    secp256k1_context* ctx = nullptr;
    std::atomic<std::uint64_t> illegal_calls{0};
};

// The one mutable global: written by context_init(), read-only afterwards
// apart from the atomic counter.
ContextHolder g_context;  // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)

// libsecp256k1 calls this instead of aborting when an argument breaks its API
// contract. We only count the event; CallGuard turns it into Status::Internal.
void on_illegal_argument(const char* /*message*/, void* data) noexcept {
    if (data == nullptr) {
        return;
    }
    auto* calls = static_cast<std::atomic<std::uint64_t>*>(data);
    calls->fetch_add(1, std::memory_order_relaxed);
}

// Brackets one or more libsecp256k1 calls. If the illegal-argument callback
// fired in between, possibly on another thread, the results must be discarded.
class CallGuard {
public:
    CallGuard() noexcept : before_(illegal_calls()) {}

    [[nodiscard]] bool clean() const noexcept { return illegal_calls() == before_; }

private:
    [[nodiscard]] static std::uint64_t illegal_calls() noexcept {
        return g_context.illegal_calls.load(std::memory_order_relaxed);
    }

    std::uint64_t before_;
};

// Breaks the API contract on purpose (an output buffer declared too small) and
// expects the callback to record it instead of the process aborting.
[[nodiscard]] bool illegal_callback_works(const secp256k1_context* ctx) noexcept {
    const CallGuard guard;
    const secp256k1_pubkey pubkey{};
    std::array<unsigned char, COMPRESSED_PUBKEY_SIZE> out{};
    std::size_t out_size = 0;
    if (secp256k1_ec_pubkey_serialize(ctx, out.data(), &out_size, &pubkey,
                                      SECP256K1_EC_COMPRESSED) != 0) {
        return false;
    }
    return !guard.clean();
}

[[nodiscard]] Status prepare_context(secp256k1_context* ctx) noexcept {
    secp256k1_context_set_illegal_callback(ctx, on_illegal_argument, &g_context.illegal_calls);

    SecretBytes<SECRET_KEY_SIZE> seed;
    if (const Status status = os_random(seed.bytes()); status != Status::Ok) {
        return status;
    }
    if (secp256k1_context_randomize(ctx, seed.bytes().data()) != 1) {
        return Status::Internal;
    }
    if (!illegal_callback_works(ctx)) {
        return Status::Internal;
    }
    return Status::Ok;
}

[[nodiscard]] bool parse_pubkey(secp256k1_pubkey& out, PublicKeyView in) noexcept {
    return secp256k1_ec_pubkey_parse(g_context.ctx, &out, in.data(), in.size()) == 1;
}

[[nodiscard]] Status serialize_pubkey(std::span<std::uint8_t, COMPRESSED_PUBKEY_SIZE> out,
                                      const secp256k1_pubkey& pubkey) noexcept {
    std::size_t size = out.size();
    if (secp256k1_ec_pubkey_serialize(g_context.ctx, out.data(), &size, &pubkey,
                                      SECP256K1_EC_COMPRESSED) != 1) {
        return Status::Internal;
    }
    if (size != out.size()) {
        return Status::Internal;
    }
    return Status::Ok;
}

// The part of create_label that talks to the library. The caller clears the
// outputs when this fails.
[[nodiscard]] Status make_label(SecretKeyView scan_key, std::uint32_t m,
                                std::span<std::uint8_t, LABEL_SIZE> label,
                                std::span<std::uint8_t, TWEAK_SIZE> label_tweak) noexcept {
    const CallGuard guard;
    if (secp256k1_ec_seckey_verify(g_context.ctx, scan_key.data()) != 1) {
        return Status::InvalidSecretKey;
    }
    secp256k1_silentpayments_label parsed{};
    // With a valid scan key this fails only if the hash is not a valid scalar.
    if (secp256k1_silentpayments_recipient_label_create(g_context.ctx, &parsed, label_tweak.data(),
                                                        scan_key.data(), m) != 1) {
        return Status::InvalidLabel;
    }
    if (secp256k1_silentpayments_recipient_label_serialize(g_context.ctx, label.data(), &parsed) !=
        1) {
        return Status::Internal;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

}  // namespace

Status check_public_key(PublicKeyView key) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const CallGuard guard;
    secp256k1_pubkey parsed{};
    if (!parse_pubkey(parsed, key)) {
        return Status::InvalidPublicKey;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

Status create_label(SecretKeyView scan_key, std::uint32_t m,
                    std::span<std::uint8_t, LABEL_SIZE> label,
                    std::span<std::uint8_t, TWEAK_SIZE> label_tweak) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const Status status = make_label(scan_key, m, label, label_tweak);
    if (status != Status::Ok) {
        secure_wipe(label);
        secure_wipe(label_tweak);
        return status;
    }
    return Status::Ok;
}

Status create_labeled_spend_pubkey(
    PublicKeyView spend_pubkey, LabelView label,
    std::span<std::uint8_t, COMPRESSED_PUBKEY_SIZE> labeled_spend_pubkey) noexcept {
    if (g_context.ctx == nullptr) {
        return Status::Internal;
    }
    const CallGuard guard;
    secp256k1_pubkey spend{};
    if (!parse_pubkey(spend, spend_pubkey)) {
        return Status::InvalidPublicKey;
    }
    secp256k1_silentpayments_label parsed_label{};
    if (secp256k1_silentpayments_recipient_label_parse(g_context.ctx, &parsed_label,
                                                       label.data()) != 1) {
        return Status::InvalidLabel;
    }
    secp256k1_pubkey labeled{};
    if (secp256k1_silentpayments_recipient_create_labeled_spend_pubkey(
            g_context.ctx, &labeled, &spend, &parsed_label) != 1) {
        return Status::PointAtInfinity;
    }
    if (const Status status = serialize_pubkey(labeled_spend_pubkey, labeled);
        status != Status::Ok) {
        return status;
    }
    if (!guard.clean()) {
        return Status::Internal;
    }
    return Status::Ok;
}

Status context_init() noexcept {
    if (g_context.ctx != nullptr) {
        return Status::Ok;
    }
    secp256k1_selftest();
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (ctx == nullptr) {
        return Status::Internal;
    }
    if (const Status status = prepare_context(ctx); status != Status::Ok) {
        secp256k1_context_destroy(ctx);
        return status;
    }
    g_context.ctx = ctx;
    return Status::Ok;
}

}  // namespace sp
