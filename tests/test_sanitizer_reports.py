"""tools/check_sanitizer_reports.py, on reports in the format of the sanitizers."""

from pathlib import Path

import check_sanitizer_reports as check

SO = "/venv/lib/python3.12/site-packages/pysilentpayments/_native.abi3.so"
PYTHON = "/usr/bin/python3.12"

IMPORT_LEAK = f"""Direct leak of 60 byte(s) in 1 object(s) allocated from:
    #0 0x7f in malloc asan_malloc_linux.cpp:67
    #1 0x18 in PyUnicode_InternFromString ({PYTHON}+0x182bb99)
    #2 0x76 ({SO}+0x2b6a5)
    #3 0x19 in PyModule_ExecDef ({PYTHON}+0x1969323)
    #4 0x19 in _imp_exec_dynamic ({PYTHON}+0x192a8ca)"""

CALL_LEAK = f"""Direct leak of 33 byte(s) in 1 object(s) allocated from:
    #0 0x7f in malloc asan_malloc_linux.cpp:67
    #1 0x18 in PyBytes_FromStringAndSize ({PYTHON}+0x18a0000)
    #2 0x76 ({SO}+0x3c000)
    #3 0x18 in _PyEval_EvalFrameDefault ({PYTHON}+0x181dfff)"""

SYMBOLIZED_LEAK = """Indirect leak of 64 byte(s) in 1 object(s) allocated from:
    #0 0x7f in operator new(unsigned long) asan_new_delete.cpp:86
    #1 0x76 in sp::scan /work/pysilentpayments/src/bindings/module.cpp:400"""

INTERPRETER_LEAK = f"""Direct leak of 43 byte(s) in 1 object(s) allocated from:
    #0 0x7f in malloc asan_malloc_linux.cpp:67
    #1 0x18 in PyUnicode_DecodeUTF8 ({PYTHON}+0x184d57c)
    #2 0x18 in _PyPegen_name_token ({PYTHON}+0x184ce71)"""

UB_ERROR = "src/core/secp.cpp:10:5: runtime error: signed integer overflow"
ASAN_ERROR = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602"
LSAN_FATAL = "==1==LeakSanitizer has encountered a fatal error."


def test_leaks_of_the_interpreter_and_of_the_import_pass() -> None:
    assert check.problems(f"{IMPORT_LEAK}\n\n{INTERPRETER_LEAK}") == []


def test_leaks_through_the_extension_fail() -> None:
    report = f"{IMPORT_LEAK}\n\n{CALL_LEAK}\n\n{INTERPRETER_LEAK}\n\n{SYMBOLIZED_LEAK}"
    assert check.problems(report) == [CALL_LEAK, SYMBOLIZED_LEAK]


def test_errors_fail_wherever_they_are() -> None:
    assert check.problems(UB_ERROR) == [UB_ERROR]
    assert check.problems(f"{ASAN_ERROR}\nREAD of size 1") == [f"{ASAN_ERROR}\nREAD of size 1"]
    assert check.problems(LSAN_FATAL) == [LSAN_FATAL]


def test_main_reads_every_report_of_a_directory(tmp_path: Path) -> None:
    (tmp_path / "report.1").write_text(INTERPRETER_LEAK)
    assert check.main([str(tmp_path)]) == 0
    (tmp_path / "report.2").write_text(CALL_LEAK)
    assert check.main([str(tmp_path)]) == 1
    assert check.main([]) == 2
