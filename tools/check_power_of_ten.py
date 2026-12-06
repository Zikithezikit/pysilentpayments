#!/usr/bin/env python3
"""Check the rules of CODING_STANDARD.md that compilers and linters do not cover.

Run from anywhere; exits non-zero if a rule is broken. The C++ checks rely on
the layout clang-format produces, so format first. Standard library only.
"""

import ast
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "src" / "core"
BINDINGS = ROOT / "src" / "bindings"
PACKAGE = ROOT / "src" / "pysilentpayments"

MAX_FUNCTION_LINES = 60
MIN_ASSERTION_DENSITY = 2.0
# Below this many functions an average says little, so it is only reported.
MIN_FUNCTIONS_FOR_DENSITY = 20

# The only file that may call libsecp256k1, hold raw pointers to pointers and
# define callbacks.
ADAPTER = "secp.cpp"
# Files that wrap a platform primitive and may use conditional compilation.
PLATFORM_FILES = frozenset({"secure.cpp", "os_random.cpp"})

BANNED_EVERYWHERE = {
    "goto": "rule 1: no goto",
    "setjmp": "rule 1: no setjmp",
    "longjmp": "rule 1: no longjmp",
    "assert": "rule 5: no <cassert>; return a status instead",
    "while": "rule 2: no while loops",
    "do": "rule 2: no do loops",
}
BANNED_IN_CORE = {
    "throw": "rule 1: no exceptions in the core",
    "try": "rule 1: no exceptions in the core",
    "catch": "rule 1: no exceptions in the core",
    "new": "rule 3: no allocation in the core",
    "malloc": "rule 3: no allocation in the core",
    "calloc": "rule 3: no allocation in the core",
    "realloc": "rule 3: no allocation in the core",
    "make_unique": "rule 3: no allocation in the core",
    "make_shared": "rule 3: no allocation in the core",
    "vector": "rule 3: no allocating containers in the core",
    "string": "rule 3: no allocating containers in the core",
    "virtual": "rule 9: no virtual functions",
    "reinterpret_cast": "rule 9: no reinterpret_cast",
}
ALLOWED_DIRECTIVES = ("#include", "#pragma once")
CONDITIONAL_DIRECTIVES = ("#if", "#elif", "#else", "#endif")
IF_STATEMENT = re.compile(r"(\}\s*else\s+)?if\b")
INDENT_WIDTH = 4
BLOCK_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "else", "do", "try", "catch", "namespace", "class", "struct"}
    | {"enum", "union", "extern"}
)


@dataclass(frozen=True)
class Finding:
    path: Path
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.path.relative_to(ROOT)}:{self.line}: {self.message}"


@dataclass(frozen=True)
class Function:
    name: str
    line: int
    length: int
    assertions: int


def strip_cpp(text: str) -> str:
    """Blank out comments and string/char literals, keeping the line structure."""
    pattern = re.compile(
        r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
        re.DOTALL,
    )

    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group())

    return pattern.sub(blank, text)


def check_cpp_tokens(path: Path, code: str, *, in_core: bool) -> Iterator[Finding]:
    banned = dict(BANNED_EVERYWHERE)
    if in_core:
        banned.update(BANNED_IN_CORE)
    for number, line in enumerate(code.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        for word in re.findall(r"[A-Za-z_]\w*", line.replace("static_assert", "")):
            if word in banned:
                yield Finding(path, number, f"'{word}': {banned[word]}")
        if in_core and path.name != ADAPTER and re.search(r"\bsecp256k1_\w+\s*\(", line):
            yield Finding(path, number, f"rule 9: libsecp256k1 is called only from {ADAPTER}")


def check_preprocessor(path: Path, code: str) -> Iterator[Finding]:
    for number, line in enumerate(code.splitlines(), start=1):
        directive = line.strip()
        if not directive.startswith("#"):
            continue
        directive = re.sub(r"#\s+", "#", directive)
        if directive.startswith(ALLOWED_DIRECTIVES):
            continue
        if directive.startswith(CONDITIONAL_DIRECTIVES) and path.name in PLATFORM_FILES:
            continue
        yield Finding(path, number, f"rule 8: '{directive.split()[0]}' is not allowed here")


def _is_function_header(statement: str) -> bool:
    statement = re.sub(r"template\s*<[^>]*>", "", statement)
    words = re.findall(r"[A-Za-z_]\w*", statement)
    return bool(words) and ")" in statement and words[0] not in BLOCK_KEYWORDS


def _function_name(statement: str) -> str:
    match = re.search(r"(operator\s*[^\s(]+|[A-Za-z_~][\w:~]*)\s*\(", statement)
    return match.group(1) if match else "?"


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _count_cpp_assertions(body: list[str]) -> int:
    """Count guard clauses: an `if` whose block leaves the function with a failure."""
    count = 0
    for index, line in enumerate(body):
        if not IF_STATEMENT.match(line.strip()):
            continue
        inside = _indent(line) + INDENT_WIDTH
        for following in body[index + 1 :]:
            text = following.strip()
            if _indent(following) < inside and text.startswith("}"):
                break
            leaves = text.startswith(("return", "throw")) and text != "return Status::Ok;"
            if leaves and _indent(following) == inside:
                count += 1
                break
    return count


def cpp_functions(code: str) -> list[Function]:
    """Find function definitions by tracking braces in clang-formatted code.

    Functions written on one line (accessors, trivial special members) are
    left out: they have nothing to validate.
    """
    functions: list[Function] = []
    lines = code.splitlines()
    stack: list[tuple[bool, int, str]] = []  # (is_function, start line, name)
    statement = ""
    for number, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        for char in line:
            if char == "{":
                inside_function = any(entry[0] for entry in stack)
                is_function = not inside_function and _is_function_header(statement)
                stack.append((is_function, number, _function_name(statement)))
                statement = ""
            elif char == "}":
                if not stack:
                    continue
                is_function, start, name = stack.pop()
                if is_function and number > start:
                    body = lines[start - 1 : number]
                    functions.append(
                        Function(name, start, number - start + 1, _count_cpp_assertions(body))
                    )
                statement = ""
            elif char == ";":
                statement = ""
            else:
                statement += char
        statement += " "
    return functions


def check_function_sizes(path: Path, functions: list[Function]) -> Iterator[Finding]:
    for function in functions:
        if function.length > MAX_FUNCTION_LINES:
            yield Finding(
                path,
                function.line,
                f"rule 4: {function.name} is {function.length} lines, limit {MAX_FUNCTION_LINES}",
            )


def _raises(node: ast.stmt) -> bool:
    return isinstance(node, ast.Raise)


def _count_python_assertions(function: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Count `if` statements that raise and calls to `require_*` validators."""
    count = 0
    for node in ast.walk(function):
        if isinstance(node, ast.If) and any(_raises(child) for child in node.body):
            count += 1
        if isinstance(node, ast.Call):
            callee = node.func
            name = callee.id if isinstance(callee, ast.Name) else getattr(callee, "attr", "")
            if name.startswith("require_"):
                count += 1
    return count


def _calls_itself(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        callee = node.func
        if isinstance(callee, ast.Name) and callee.id == function.name:
            return True
        if (
            isinstance(callee, ast.Attribute)
            and callee.attr == function.name
            and isinstance(callee.value, ast.Name)
            and callee.value.id in ("self", "cls")
        ):
            return True
    return False


def check_python(path: Path, source: str) -> tuple[list[Finding], list[Function]]:
    findings: list[Finding] = []
    functions: list[Function] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assert):
            findings.append(Finding(path, node.lineno, "rule 5: no assert; raise a typed error"))
        if isinstance(node, ast.While):
            findings.append(Finding(path, node.lineno, "rule 2: no while loops"))
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            end = node.end_lineno or node.lineno
            function = Function(
                node.name, node.lineno, end - node.lineno + 1, _count_python_assertions(node)
            )
            functions.append(function)
            if _calls_itself(node):
                findings.append(Finding(path, node.lineno, f"rule 1: {node.name} is recursive"))
    findings.extend(check_function_sizes(path, functions))
    return findings, functions


def density(functions: list[Function]) -> tuple[int, float]:
    counted = [function for function in functions if function.length > 0]
    assertions = sum(function.assertions for function in functions)
    return len(counted), assertions / len(counted) if counted else 0.0


def static_assertions(code: str) -> int:
    return len(re.findall(r"\bstatic_assert\s*\(", code))


def check_tree() -> tuple[list[Finding], dict[str, list[Function]]]:
    findings: list[Finding] = []
    layers: dict[str, list[Function]] = {"core": [], "bindings": [], "python": []}
    for layer, directory in (("core", CORE), ("bindings", BINDINGS)):
        for path in sorted(directory.glob("*.[ch]pp")):
            code = strip_cpp(path.read_text())
            functions = cpp_functions(code)
            # Compile-time checks count too; book them on a pseudo-function of size 0.
            if checks := static_assertions(code):
                layers[layer].append(Function("static_assert", 0, 0, checks))
            findings.extend(check_cpp_tokens(path, code, in_core=layer == "core"))
            findings.extend(check_preprocessor(path, code))
            findings.extend(check_function_sizes(path, functions))
            layers[layer].extend(functions)
    for path in sorted(PACKAGE.rglob("*.py")):
        python_findings, functions = check_python(path, path.read_text())
        findings.extend(python_findings)
        layers["python"].extend(functions)
    return findings, layers


def main() -> int:
    findings, layers = check_tree()
    for finding in findings:
        print(finding)
    failed = bool(findings)
    for layer, functions in layers.items():
        count, value = density(functions)
        print(f"{layer}: {count} functions, {value:.2f} assertions per function")
        if count >= MIN_FUNCTIONS_FOR_DENSITY and value < MIN_ASSERTION_DENSITY:
            print(f"rule 5: {layer} is below {MIN_ASSERTION_DENSITY} assertions per function")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
