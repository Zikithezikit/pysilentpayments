K_MAX: int = 2323

SECRET_KEY_SIZE: int = 32

PUBLIC_KEY_SIZE: int = 33

LABEL_SIZE: int = 33

TWEAK_SIZE: int = 32

MAX_ADDRESS_LENGTH: int = 1023

def version() -> str:
    """Version of the package this module was built from."""

def encode_address(scan_pubkey: bytes, spend_pubkey: bytes, hrp: str) -> str:
    """Encode a version 0 silent payment address."""

def decode_address(address: bytes) -> tuple[str, int, bytes, bytes]:
    """Decode an address into (hrp, version, scan_pubkey, spend_pubkey)."""

def create_label(scan_key: bytes, m: int) -> tuple[bytes, bytes]:
    """Return (label, label_tweak) for the scan key and the integer m."""

def create_labeled_spend_pubkey(spend_pubkey: bytes, label: bytes) -> bytes:
    """Add a label to the spend public key."""
