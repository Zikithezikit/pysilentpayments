// The only file that calls libsecp256k1.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include <secp256k1.h>
#include <secp256k1_silentpayments.h>

#include "core/context.hpp"
#include "core/limits.hpp"
#include "core/os_random.hpp"
#include "core/secure.hpp"
#include "core/status.hpp"

namespace sp {

static_assert(K_MAX == SECP256K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT);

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

}  // namespace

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
