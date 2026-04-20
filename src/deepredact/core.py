from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any, Iterable, Mapping

DEFAULT_SECRET_KEYS = {
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "password",
    "passphrase",
    "private_key",
    "secret",
    "secret_key",
    "sessionid",
    "token",
    "x-api-key",
}


class Redactor:
    """Recursively redact secrets from nested Python data structures.

    Parameters
    ----------
    keys:
        Keys that should be treated as sensitive, matched case-insensitively.
    placeholder:
        Replacement string used for redacted values.
    keep_last:
        Preserve the last N characters for string values when redacting.
    """

    def __init__(
        self,
        keys: Iterable[str] | None = None,
        placeholder: str = "***REDACTED***",
        keep_last: int = 0,
    ) -> None:
        if keep_last < 0:
            raise ValueError("keep_last must be >= 0")
        self.keys = {key.lower() for key in (keys or DEFAULT_SECRET_KEYS)}
        self.placeholder = placeholder
        self.keep_last = keep_last

    def redact(self, value: Any) -> Any:
        return self._walk(value, current_key=None)

    def _walk(self, value: Any, current_key: str | None) -> Any:
        if current_key is not None and current_key.lower() in self.keys:
            return self._mask(value)

        if is_dataclass(value) and not isinstance(value, type):
            value = asdict(value)

        if isinstance(value, Mapping):
            return {key: self._walk(item, str(key)) for key, item in value.items()}

        if isinstance(value, tuple):
            return tuple(self._walk(item, current_key=None) for item in value)

        if isinstance(value, list):
            return [self._walk(item, current_key=None) for item in value]

        if isinstance(value, set):
            return {self._walk(item, current_key=None) for item in value}

        return value

    def _mask(self, value: Any) -> Any:
        if isinstance(value, str):
            if self.keep_last <= 0:
                return self.placeholder
            if len(value) <= self.keep_last:
                return self.placeholder
            return f"{self.placeholder}{value[-self.keep_last:]}"

        if value is None:
            return None

        return self.placeholder


def redact(
    value: Any,
    keys: Iterable[str] | None = None,
    placeholder: str = "***REDACTED***",
    keep_last: int = 0,
) -> Any:
    """Redact sensitive keys from nested Python data structures.

    This is a convenience wrapper around :class:`Redactor`.
    """

    return Redactor(keys=keys, placeholder=placeholder, keep_last=keep_last).redact(value)
