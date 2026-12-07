"""Time pysilentpayments against the BIP-352 reference implementation.

    python tools/benchmark.py [--budget SECONDS] [--worst-case]

Each row runs one case of the BIP-352 vectors through the typed API and
through reference.py, the pure-Python reference of the BIP, with the same
data, and prints the median time per call. --worst-case adds the scan of a
transaction that fills a block (pysilentpayments only; the reference would
take hours). Needs the vectors and the reference (scripts/fetch_vectors.py)
and an installed build of the package. Run it on an idle machine.
"""

import argparse
import hashlib
import os
import platform
import statistics
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))

import bip352

import pysilentpayments as sp

SEND_CASE = "Simple send: two inputs"
LABEL_CASE = (
    "Multiple outputs with labels: un-labeled, labeled, and multiple outputs for labeled "
    "address; same recipients"
)
K_MAX_CASE = (
    "Maximum per-group recipient limit K_max is exceeded (2324 matches): "
    "sending fails, receiver doesn't scan beyond limit"
)
# BIP-352, footnote on K_max: the most taproot outputs a block can hold.
BLOCK_OUTPUTS = 23255
TAPROOT_PREFIX = bytes([0x51, 0x20])
MAX_RUNS = 10_000
MILLISECOND = 1e-3
MICROSECOND = 1e-6


def median_time(work: Callable[[], object], budget: float) -> float:
    """Run `work` at least once and until `budget` seconds have passed; return the median."""
    times: list[float] = []
    started = time.perf_counter()
    while not times or (time.perf_counter() - started < budget and len(times) < MAX_RUNS):
        before = time.perf_counter()
        work()
        times.append(time.perf_counter() - before)
    return statistics.median(times)


def case(comment: str) -> dict[str, Any]:
    (found,) = [entry for entry in bip352.load_vectors() if entry["comment"] == comment]
    data: dict[str, Any] = found
    return data


def reference_inputs(reference: Any, vins: list[dict[str, Any]]) -> list[Any]:  # noqa: ANN401
    inputs = []
    for vin in vins:
        witness = reference.CTxInWitness().deserialize(reference.from_hex(vin["txinwitness"]))
        private_key = vin.get("private_key")
        inputs.append(
            reference.VinInfo(
                outpoint=reference.COutPoint(hash=reference.deser_txid(vin["txid"]), n=vin["vout"]),
                scriptSig=bytes.fromhex(vin["scriptSig"]),
                txinwitness=witness,
                prevout=bytes.fromhex(vin["prevout"]["scriptPubKey"]["hex"]),
                private_key=(
                    None
                    if private_key is None
                    else reference.Scalar.from_bytes_checked(bytes.fromhex(private_key))
                ),
            )
        )
    return inputs


def sending(budget: float) -> tuple[float, float]:
    """Create the outputs of the first sending test of SEND_CASE."""
    given = case(SEND_CASE)["sending"][0]["given"]
    reference = bip352.load_reference()
    vins = reference_inputs(reference, given["vin"])
    outpoints = [vin.outpoint for vin in vins]
    recipients = [entry for entry in given["recipients"] for _ in range(entry.get("count", 1))]

    def reference_send() -> list[str]:
        keys = [
            (vin.private_key, reference.is_p2tr(vin.prevout))
            for vin in vins
            if not reference.get_pubkey_from_input(vin).infinity
        ]
        outputs: list[str] = reference.create_outputs(keys, outpoints, recipients, hrp="sp")
        return outputs

    inputs = [
        sp.SenderInput(
            sp.Outpoint(vin["txid"], vin["vout"]),
            bytes.fromhex(vin["prevout"]["scriptPubKey"]["hex"]),
            sp.Secret(bytes.fromhex(vin["private_key"])),
        )
        for vin in given["vin"]
    ]
    addresses = [sp.SilentPaymentAddress.decode(entry["address"], hrp="sp") for entry in recipients]
    ours = {output.hex() for output in sp.create_outputs(inputs, addresses)}
    if ours != set(reference_send()):
        raise RuntimeError("the two implementations disagree on the outputs")
    return (
        median_time(lambda: sp.create_outputs(inputs, addresses), budget),
        median_time(reference_send, budget),
    )


def scanning(comment: str, budget: float) -> tuple[float, float]:
    """Scan the transaction of the first receiving test of a case, labels computed beforehand."""
    given = case(comment)["receiving"][0]["given"]
    reference = bip352.load_reference()
    vins = reference_inputs(reference, given["vin"])
    b_scan = reference.Scalar.from_bytes_checked(
        bytes.fromhex(given["key_material"]["scan_priv_key"])
    )
    spend_pubkey = (
        reference.Scalar.from_bytes_checked(bytes.fromhex(given["key_material"]["spend_priv_key"]))
        * reference.G
    )
    labels = {
        (reference.generate_label(b_scan, m) * reference.G).to_bytes_compressed().hex(): (
            reference.generate_label(b_scan, m).to_bytes().hex()
        )
        for m in given["labels"]
    }
    outputs = [bytes.fromhex(output) for output in given["outputs"]]

    def reference_scan() -> list[dict[str, str]]:
        pubkeys = [reference.get_pubkey_from_input(vin) for vin in vins]
        input_sum = reference.GE.sum(*[pubkey for pubkey in pubkeys if not pubkey.infinity])
        input_hash = reference.get_input_hash([vin.outpoint for vin in vins], input_sum)
        found: list[dict[str, str]] = reference.scanning(
            b_scan, spend_pubkey, input_sum, input_hash, list(outputs), labels
        )
        return found

    receiver = bip352.typed_receiver(given)
    transaction = bip352.typed_transaction(given)
    ours = {found.output.hex() for found in receiver.scan(transaction)}
    if not ours or ours != {found["pub_key"] for found in reference_scan()}:
        raise RuntimeError("the two implementations disagree on the outputs found")
    return (
        median_time(lambda: receiver.scan(transaction), budget),
        median_time(reference_scan, budget),
    )


def worst_case(labels: tuple[int, ...]) -> float:
    """Scan a transaction of BLOCK_OUTPUTS outputs whose last K_MAX pay the receiver."""

    def key(name: str) -> sp.Secret:
        return sp.Secret(hashlib.sha256(name.encode()).digest())

    sender = key("sender")
    outpoint = sp.Outpoint(hashlib.sha256(b"outpoint").hexdigest(), 0)
    script = TAPROOT_PREFIX + sender.public_key()[1:]
    receiver = sp.Receiver(key("scan"), key("spend").public_key(), "sp", labels=labels)
    address = sp.SilentPaymentAddress.decode(str(receiver.address()), hrp="sp")
    paid = sp.create_outputs([sp.SenderInput(outpoint, script, sender)], [address] * sp.K_MAX)
    others = [key(f"other {i}").public_key()[1:] for i in range(BLOCK_OUTPUTS - sp.K_MAX)]
    transaction = sp.Transaction(
        (sp.TxInput(outpoint, script, witness=(bytes(64),)),),
        tuple(TAPROOT_PREFIX + output for output in others + paid),
    )
    started = time.perf_counter()
    found = receiver.scan(transaction)
    elapsed = time.perf_counter() - started
    if len(found) != sp.K_MAX:
        raise RuntimeError("the worst case did not find every payment")
    return elapsed


def machine() -> list[str]:
    cpu = platform.processor() or platform.machine()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        names = [line for line in cpuinfo.read_text().splitlines() if line.startswith("model name")]
        if names:
            cpu = names[0].split(":", 1)[1].strip()
    commit = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return [
        f"CPU: {cpu}, {os.cpu_count()} logical cores",
        f"OS: {platform.platform()}",
        f"Python: {platform.python_implementation()} {platform.python_version()}",
        f"pysilentpayments {sp.__version__}, commit {commit or 'unknown'}",
    ]


def show(seconds: float) -> str:
    if seconds >= 1:
        return f"{seconds:.2f} s"
    if seconds >= MILLISECOND:
        return f"{seconds / MILLISECOND:.2f} ms"
    return f"{seconds / MICROSECOND:.0f} us"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--budget", type=float, default=2.0, help="seconds per measurement")
    parser.add_argument("--worst-case", action="store_true", help="add the block-sized scans")
    args = parser.parse_args(argv)
    rows = [
        (f"create_outputs, {SEND_CASE!r}", *sending(args.budget)),
        (f"scan, {SEND_CASE!r}", *scanning(SEND_CASE, args.budget)),
        ("scan, three outputs and a label", *scanning(LABEL_CASE, args.budget)),
        ("scan, the K_max case (2324 outputs)", *scanning(K_MAX_CASE, args.budget)),
    ]
    for line in machine():
        print(line)
    print()
    print("| Operation | pysilentpayments | reference.py | Ratio |")
    print("| --- | ---: | ---: | ---: |")
    for name, ours, theirs in rows:
        print(f"| {name} | {show(ours)} | {show(theirs)} | {theirs / ours:,.0f} |")
    if args.worst_case:
        print()
        for labels in ((), (sp.CHANGE_LABEL_M,)):
            kind = "with a label" if labels else "without labels"
            print(f"Worst-case transaction, {kind}: {show(worst_case(labels))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
