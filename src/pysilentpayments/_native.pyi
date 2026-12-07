K_MAX: int = 2323

SECRET_KEY_SIZE: int = 32

PUBLIC_KEY_SIZE: int = 33

LABEL_SIZE: int = 33

TWEAK_SIZE: int = 32

MAX_ADDRESS_LENGTH: int = 1023

MAX_SCRIPT_SIZE: int = 10000

MAX_WITNESS_SIZE: int = 4000000

OUTPOINT_SIZE: int = 36

XONLY_PUBKEY_SIZE: int = 32

MAX_INPUTS: int = 24390

MAX_RECIPIENTS: int = 23255

MAX_TAPROOT_OUTPUTS: int = 23255

MAX_OUTPUTS: int = 111111

MAX_LABELS: int = 1000000

TWEAK_DATA_SIZE: int = 33

MAX_SPEND_PUBKEYS: int = 1000001

def version() -> str:
    """Version of the package this module was built from."""

def create_public_key(secret_key: bytes) -> bytes:
    """Return the compressed public key of a secret key."""

def encode_address(scan_pubkey: bytes, spend_pubkey: bytes, hrp: str) -> str:
    """Encode a version 0 silent payment address."""

def decode_address(address: bytes) -> tuple[str, int, bytes, bytes]:
    """Decode an address into (hrp, version, scan_pubkey, spend_pubkey)."""

def create_label(scan_key: bytes, m: int) -> tuple[bytes, bytes]:
    """Return (label, label_tweak) for the scan key and the integer m."""

def create_labeled_spend_pubkey(spend_pubkey: bytes, label: bytes) -> bytes:
    """Add a label to the spend public key."""

def extract_input_pubkey(script_sig: bytes, script_pubkey: bytes, witness_items: int, witness_last: bytes, witness_second_last: bytes) -> bytes | None:
    """Return the public key an input adds to the shared secret, or None."""

def match_secret_key(script_pubkey: bytes, secret_key: bytes) -> bool:
    """Check that a secret key signs for a scriptPubKey; True if it is P2TR."""

def spends_future_segwit(script_pubkey: bytes) -> bool:
    """True if the script is a witness program with a version above 1."""

def create_outputs(smallest_outpoint: bytes, taproot_keys: tuple[bytes, ...], plain_keys: tuple[bytes, ...], recipients: bytes) -> bytes:
    """
    Return the output keys for the recipients, 32 bytes each, back to back.
    """

def scan_outputs(smallest_outpoint: bytes, input_pubkeys: bytes, outputs: bytes, scan_key: bytes, spend_pubkey: bytes, labels: bytes, label_tweaks: tuple[bytes, ...]) -> list[tuple[bytes, bytes, bytes | None]]:
    """
    Return (output, tweak, label) for each output that belongs to the recipient.
    """

def create_tweak_data(smallest_outpoint: bytes, input_pubkeys: bytes) -> bytes | None:
    """
    Return input_hash * A, or None for a transaction that is not a silent payment.
    """

def create_candidate_outputs(scan_key: bytes, tweak_data: bytes, spend_pubkeys: bytes, k: int) -> tuple[bytes, bytes]:
    """
    Return (t_k, the output keys B + t_k * G for the spend public keys, back to back).
    """
