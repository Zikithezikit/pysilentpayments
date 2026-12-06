#include "core/os_random.hpp"

#include <cstdint>
#include <span>

#include "core/status.hpp"

#ifdef _WIN32
#include <windows.h>

#include <bcrypt.h>
#else
#include <unistd.h>
#ifdef __APPLE__
#include <sys/random.h>
#endif
#endif

namespace sp {

Status os_random(std::span<std::uint8_t> out) noexcept {
    if (out.empty() || out.size() > OS_RANDOM_MAX) {
        return Status::InvalidLength;
    }
#ifdef _WIN32
    const NTSTATUS result = BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (result < 0) {
        return Status::RandomnessUnavailable;
    }
#else
    if (getentropy(out.data(), out.size()) != 0) {
        return Status::RandomnessUnavailable;
    }
#endif
    return Status::Ok;
}

}  // namespace sp
