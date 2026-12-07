#include <doctest/doctest.h>

#include "core/context.hpp"

TEST_CASE("the context can be initialized, and again") {
    CHECK(sp::context_init() == sp::Status::Ok);
    CHECK(sp::context_init() == sp::Status::Ok);
}
