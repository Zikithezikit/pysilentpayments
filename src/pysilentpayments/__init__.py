"""Bitcoin Silent Payments (BIP-352) on top of libsecp256k1."""

from ._native import K_MAX, version

__version__ = version()

__all__ = ["K_MAX", "__version__"]
