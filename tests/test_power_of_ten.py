"""The standard checker must catch what it claims to catch."""

from pathlib import Path

import check_power_of_ten as checker

CORE_FILE = checker.CORE / "example.cpp"
GUARDED = """\
Status parse(std::span<const std::uint8_t> in) noexcept {
    if (in.empty()) {
        return Status::InvalidLength;
    }
    if (in.size() > LIMIT) {
        return Status::InvalidLength;
    }
    return Status::Ok;
}
"""


def messages(findings: list[checker.Finding]) -> list[str]:
    return [finding.message for finding in findings]


def test_the_repository_passes() -> None:
    assert checker.main() == 0


def test_comments_and_strings_are_not_code() -> None:
    code = checker.strip_cpp('int x = 1;  // goto\nconst char* s = "while";\n')
    assert "goto" not in code
    assert "while" not in code
    assert code.count("\n") == 2


def test_banned_tokens_are_reported() -> None:
    code = "void f() noexcept {\n    while (true) {\n    }\n    auto* p = new int;\n}\n"
    found = messages(list(checker.check_cpp_tokens(CORE_FILE, code, in_core=True)))
    assert any("rule 2" in message for message in found)
    assert any("rule 3" in message for message in found)
    outside = messages(list(checker.check_cpp_tokens(CORE_FILE, code, in_core=False)))
    assert any("rule 2" in message for message in outside)
    assert not any("rule 3" in message for message in outside)


def test_static_assert_is_not_assert() -> None:
    code = "static_assert(sizeof(int) == 4);\n"
    assert not list(checker.check_cpp_tokens(CORE_FILE, code, in_core=True))


def test_libsecp256k1_is_called_from_the_adapter_only() -> None:
    code = "    secp256k1_selftest();\n"
    assert messages(list(checker.check_cpp_tokens(CORE_FILE, code, in_core=True)))
    adapter = checker.CORE / checker.ADAPTER
    assert not list(checker.check_cpp_tokens(adapter, code, in_core=True))


def test_preprocessor_is_limited_to_includes() -> None:
    code = "#pragma once\n#include <span>\n#define N 4\n#ifdef _WIN32\n#endif\n"
    found = messages(list(checker.check_preprocessor(CORE_FILE, code)))
    assert len(found) == 3
    assert "#define" in found[0]
    platform_file = checker.CORE / "os_random.cpp"
    assert len(list(checker.check_preprocessor(platform_file, code))) == 1


def test_guard_clauses_are_counted() -> None:
    (function,) = checker.cpp_functions(GUARDED)
    assert function.name == "parse"
    assert function.length == 9
    assert function.assertions == 2


def test_one_line_functions_are_left_out() -> None:
    assert checker.cpp_functions("int size() const noexcept { return 4; }\n") == []


def test_long_functions_are_reported() -> None:
    body = "    step();\n" * checker.MAX_FUNCTION_LINES
    functions = checker.cpp_functions(f"void f() noexcept {{\n{body}}}\n")
    assert messages(list(checker.check_function_sizes(CORE_FILE, functions)))
    assert not list(checker.check_function_sizes(CORE_FILE, checker.cpp_functions(GUARDED)))


def test_python_rules() -> None:
    source = (
        "def f(n):\n"
        "    if n < 0:\n"
        "        raise ValueError\n"
        "    require_bytes(n)\n"
        "    assert n\n"
        "    while n:\n"
        "        n -= 1\n"
        "    return f(n)\n"
    )
    findings, (function,) = checker.check_python(Path(checker.PACKAGE / "example.py"), source)
    found = messages(findings)
    assert len(found) == 3
    assert any("rule 5" in message for message in found)
    assert any("rule 2" in message for message in found)
    assert any("rule 1" in message for message in found)
    assert function.assertions == 2


def test_density_ignores_the_static_assert_entry() -> None:
    functions = [checker.Function("f", 1, 10, 1), checker.Function("static_assert", 0, 0, 3)]
    assert checker.density(functions) == (1, 4.0)
