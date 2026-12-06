// Python bindings. This is the only code that touches Python objects.

#include <nanobind/nanobind.h>

#include "core/context.hpp"
#include "core/limits.hpp"
#include "core/status.hpp"

namespace nb = nanobind;

namespace {

const char* version() noexcept {
    return PYSP_VERSION;
}

}  // namespace

NB_MODULE(_native, m) {
    if (sp::context_init() != sp::Status::Ok) {
        throw nb::import_error("pysilentpayments: could not initialize libsecp256k1");
    }

    m.attr("K_MAX") = sp::K_MAX;
    m.def("version", &version, "Version of the package this module was built from.");
}
