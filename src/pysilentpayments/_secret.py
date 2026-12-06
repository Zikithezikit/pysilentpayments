"""A wrapper that keeps 32-byte secrets out of reprs, logs and pickles."""

import hmac
from typing import NoReturn, final

from . import _native
from ._errors import InvalidTypeError
from ._keys import create_public_key
from ._validation import require_bytes


@final
class Secret:
    """Thirty-two secret bytes: a secret key, such as the scan key, or a tweak.

    The repr does not show the bytes, a `Secret` cannot be pickled or copied,
    and two of them compare in constant time. It is not hashable.
    `bytes(secret)` gives the bytes back, for a signer or for storage that
    you protect yourself.

    Python cannot wipe memory, so the bytes may stay in memory after use. What
    this prevents is a secret ending up in a log, a traceback or a pickle by
    accident.
    """

    __slots__ = ("_value",)

    def __init__(self, value: bytes) -> None:
        self._value = require_bytes("value", value, _native.SECRET_KEY_SIZE)

    def __bytes__(self) -> bytes:
        return self._value

    def __repr__(self) -> str:
        return "Secret(<redacted>)"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Secret):
            return NotImplemented
        return hmac.compare_digest(self._value, other._value)

    # A hash of the bytes could end up in a dict or a log; mypy types object.__hash__
    # as a method, not as something that may be None.
    __hash__ = None  # type: ignore[assignment]

    def __reduce__(self) -> NoReturn:
        raise InvalidTypeError("a Secret cannot be pickled or copied")

    def public_key(self) -> bytes:
        """Return the 33-byte compressed public key of this secret key.

        Raises `InvalidKeyError` if the bytes are zero or not below the group
        order.
        """
        return create_public_key(self._value)
