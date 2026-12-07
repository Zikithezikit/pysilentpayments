"""The package used from many threads at once, also on a free-threaded build.

The extension keeps one libsecp256k1 context, randomized at import and read
only afterwards, and releases the GIL around every call into libsecp256k1. Each
test runs the same work in several threads that start together, and compares
what every thread got with the result of the same work in one thread.
"""

import os
import subprocess
import sys
import sysconfig
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import bip352
import pytest
from test_sending import FAILING_CASES, K_MAX_CASE, typed_arguments

import pysilentpayments as sp

THREADS = 8
ROUNDS = 2


def in_threads[T](work: Callable[[], T]) -> list[T]:
    """Run `work` ROUNDS times in each of THREADS threads that start together."""
    start = threading.Barrier(THREADS)

    def rounds() -> list[T]:
        start.wait()
        return [work() for _ in range(ROUNDS)]

    with ThreadPoolExecutor(max_workers=THREADS) as pool:
        futures = [pool.submit(rounds) for _ in range(THREADS)]
        return [result for future in futures for result in future.result()]


def receiving_cases() -> list[dict[str, Any]]:
    # The K_max case alone takes seconds to scan; test_receiving.py covers it.
    return [data for comment, data, _ in bip352.receiving_cases() if comment != K_MAX_CASE]


def test_importing_the_extension_leaves_the_gil_disabled() -> None:
    # A free-threaded interpreter turns the GIL back on for an extension that
    # does not declare that it runs without it. In a fresh interpreter, so that
    # no other extension of the test run has a say.
    free_threaded = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
    code = "import sys, pysilentpayments; print(getattr(sys, '_is_gil_enabled', lambda: True)())"
    env = {key: value for key, value in os.environ.items() if key != "PYTHON_GIL"}
    result = subprocess.run(
        [sys.executable, "-W", "error", "-c", code],
        capture_output=True,
        check=True,
        env=env,
        text=True,
    )
    assert result.stdout.strip() == str(not free_threaded)


def test_receivers_scan_the_same_in_every_thread() -> None:
    cases = receiving_cases()
    assert len(cases) == 31

    def scan_all() -> list[tuple[Any, ...]]:
        results: list[tuple[Any, ...]] = []
        for data in cases:
            receiver = bip352.typed_receiver(data)
            transaction = bip352.typed_transaction(data)
            tweak_data = transaction.tweak_data()
            candidates = None if tweak_data is None else receiver.candidate_outputs(tweak_data)
            addresses = [str(receiver.address(label)) for label in (None, *receiver.labels)]
            results.append((receiver.scan(transaction), tweak_data, candidates, addresses))
        return results

    expected = scan_all()
    assert any(found for found, *_ in expected)
    for result in in_threads(scan_all):
        assert result == expected


def test_senders_create_the_same_outputs_in_every_thread() -> None:
    cases = [
        (case["comment"], typed_arguments(case["sending"][0]["given"]))
        for case in bip352.load_vectors()
        if case["comment"] != K_MAX_CASE
    ]

    def send_all() -> list[object]:
        results: list[object] = []
        for comment, (inputs, recipients) in cases:
            error = FAILING_CASES.get(comment)
            if error is None:
                results.append(sp.create_outputs(inputs, recipients))
                continue
            # The errors are raised in every thread too.
            with pytest.raises(error):
                sp.create_outputs(inputs, recipients)
            results.append(error)
        return results

    expected = send_all()
    assert len(expected) == 30
    for result in in_threads(send_all):
        assert result == expected


def test_one_receiver_is_shared_between_threads() -> None:
    comment = (
        "Multiple outputs with labels: un-labeled, labeled, and multiple outputs for labeled "
        "address; same recipients"
    )
    (data,) = [data for case, data, _ in bip352.receiving_cases() if case == comment]
    receiver = bip352.typed_receiver(data)
    transaction = bip352.typed_transaction(data)
    expected = receiver.scan(transaction)
    assert expected
    for result in in_threads(lambda: receiver.scan(transaction)):
        assert result == expected
