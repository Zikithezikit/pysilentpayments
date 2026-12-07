# Coding standard

pysilentpayments follows the ten rules of Gerard Holzmann's "The Power of Ten:
Rules for Developing Safety-Critical Code" (NASA/JPL, 2006), adapted to a C++
core with a Python binding. The rules were written for C. Where C++ or Python
makes a rule impossible to follow to the letter, this file says what the rule
means here and how it is checked.

The code has three layers:

- the core, `src/core/`: C++20, built without exceptions and without RTTI;
- the binding, `src/bindings/`: the only C++ that touches Python, written with
  nanobind;
- the Python package, `src/pysilentpayments/`.

libsecp256k1 under `extern/` is upstream code, built unmodified, and outside
this standard. Tests and the fuzz harnesses under `fuzz/` follow the rules
where they can. pytest and doctest need `assert` and macros, and libFuzzer
calls a C function with a pointer and a length, so rules 5, 8 and 9 do not
apply to them.

`scripts/check.sh` runs every check named below, and CI runs that script on
each pull request and once a day.

## The rules

### 1. Simple control flow

No `goto`, no `setjmp` or `longjmp`, no recursion.

- Core: no exceptions either. The core is compiled with `-fno-exceptions` and
  `-fno-rtti`, every function is `noexcept`, and a failure is a value of
  `sp::Status`.
- Binding: an exception is thrown only to report an error to Python, at the
  end of a binding function (D-01).
- Python: exceptions are the error mechanism. No function calls itself.

Checked by `tools/check_power_of_ten.py` (the keywords, and direct recursion
in Python), clang-tidy `misc-no-recursion` and the compiler flags.

### 2. Every loop has a fixed upper bound

A loop runs over a range whose length was compared with a named constant from
`src/core/limits.hpp` before the loop starts, or over a constant.

- Core and binding: `for` only. `while` and `do` are not used.
- Python: `for` over a sequence whose length was validated. `while` is not
  used.

Checked by `tools/check_power_of_ten.py`.

### 3. No dynamic allocation after initialization

- Core: none at all. No `new`, `malloc`, `std::vector`, `std::string` or
  smart-pointer factories. Inputs and outputs are `std::span`s over memory the
  caller owns, and working memory has a fixed size.
- Binding: one allocation of working memory per call, sized by the constants
  in `limits.hpp`, plus the Python objects that carry the result.
- Python: the interpreter allocates. The package keeps no caches and no
  module-level state that grows.

Checked by `tools/check_power_of_ten.py` in the core.

### 4. No function longer than 60 lines

Counted from the line of the signature to the closing brace, comments and
blank lines included, in all three layers.

Checked by `tools/check_power_of_ten.py` and clang-tidy
`readability-function-size`.

### 5. At least two assertions per function, on average

An assertion here is a check of an argument, a return value or an invariant
that makes the function fail when it does not hold: it returns a `Status`
other than `Ok` in the core, and raises an exception in the binding and in
Python. A `static_assert` counts as well.

`<cassert>` and Python's `assert` are not used. Both disappear in optimized
builds (`NDEBUG`, `python -O`), and a check that protects key material has to
stay.

`tools/check_power_of_ten.py` counts guard clauses (an `if` whose block leaves
the function with a failure), calls to the `require_*` validators in Python,
and `static_assert`s, and divides by the number of functions in the layer.
Functions written on one line, such as accessors, are left out of the count.
The average is enforced for a layer that has 20 functions or more and printed
for a smaller one (D-07).

### 6. Smallest scope, and `const` by default

Declare a variable where it is first needed and give it a value there. What
does not change is `const` or `constexpr`. Python result types are frozen
dataclasses with `__slots__`.

The process holds one piece of mutable global state, the libsecp256k1 context
(D-04).

Checked by clang-tidy (`misc-const-correctness`,
`cppcoreguidelines-init-variables`,
`cppcoreguidelines-avoid-non-const-global-variables`) and ruff.

### 7. Check every return value and every parameter

- Core: a function that can fail returns `[[nodiscard]] Status`, and the
  caller checks it. The return value of every libsecp256k1 call is checked. A
  function that cannot fail returns its result or `void`.
- Binding: every `Status` other than `Ok` becomes an exception.
- Python: every public function validates the type, length and range of its
  arguments before it calls the binding.

Checked by `-Werror` on unused results, clang-tidy
`bugprone-unused-return-value` and `cert-err33-c`, and `mypy --strict`.

### 8. The preprocessor is for includes

`#include` and `#pragma once` only. No macros and no conditional compilation,
except in the two files that wrap a platform primitive (D-03) and the nanobind
module macro (D-01).

Checked by `tools/check_power_of_ten.py`.

### 9. Restricted use of pointers

The core passes memory as `std::span` and objects as references. No pointer
arithmetic, no `reinterpret_cast`, no virtual functions, no function pointers.

libsecp256k1 has a C interface that takes pointers, arrays of pointers and
callbacks. All of that is in `src/core/secp.cpp`, the only file that may call
the library (D-02).

Checked by `tools/check_power_of_ten.py` (the casts, `virtual`, and calls to
`secp256k1_*` outside `secp.cpp`) and clang-tidy
(`cppcoreguidelines-pro-bounds-pointer-arithmetic`,
`cppcoreguidelines-pro-type-reinterpret-cast`).

### 10. All warnings on, and none left

Our own C++ is compiled with the warning set in `cmake/Warnings.cmake`
(`-Wall -Wextra -Wpedantic -Wconversion -Wshadow` and more; `/W4` with MSVC).
The gate, CI and the release wheels build with `PYSP_WERROR=ON`, which turns
warnings into errors (D-06).

These must report nothing:

| Tool | What it covers |
|---|---|
| clang-tidy, with `WarningsAsErrors: '*'` | core and binding |
| cppcheck | core and binding |
| CodeQL | C++, Python and the workflows |
| ruff, with every rule selected | all Python |
| `mypy --strict` | all Python |
| pytest with `-W error` | the test run |

A check is switched off only with the reason next to it: in `.clang-tidy`, in
the `ignore` list of `pyproject.toml`, or on the line that needs it
(`// NOLINT(check-name)`, `# noqa: RULE`). A suppression without the name of
the check is not accepted.

## Deviations

| ID | Rule | Where | Reason | What limits it |
|---|---|---|---|---|
| D-01 | 1, 8 | `src/bindings/` | nanobind reports errors to Python by throwing, and defines the module with the `NB_MODULE` macro. | Exceptions never enter the core, which is `noexcept` and built with `-fno-exceptions`. The macro appears once. |
| D-02 | 9 | `src/core/secp.cpp` | libsecp256k1 takes raw pointers and reports illegal arguments through a callback. | One file. The tool rejects a libsecp256k1 call anywhere else. |
| D-03 | 8 | `src/core/secure.cpp`, `src/core/os_random.cpp` | Wiping memory and reading the OS random generator have no portable form, so each file selects the platform call with `#ifdef`. `secure.cpp` also uses an empty inline assembly statement, a compiler extension, to keep the wipe from being optimized away. | Two files, named in the tool. Each has one function, and the C++ tests cover it on every platform in CI. |
| D-04 | 6 | `src/core/secp.cpp` | The libsecp256k1 context is created once, when the module is imported, and shared by every call. | It lives in an anonymous namespace, is written only by `context_init`, and is read-only afterwards. The counter of illegal calls beside it is atomic. |
| D-05 | 10 | `.clang-tidy` | A few clang-tidy checks are off: they ask for the GSL, conflict with rule 8, or are style choices. | The list is in `.clang-tidy`, each entry with its reason. |
| D-06 | 10 | `CMakeLists.txt` | `PYSP_WERROR` is off by default, so that a newer compiler with a new warning does not break `pip install` from the sdist. | The gate, CI and the release wheels set it to `ON`. |
| D-07 | 5 | `tools/check_power_of_ten.py` | An average over a handful of functions says little, so it is enforced from 20 functions per layer. | The tool prints the figure for every layer on each run. |
