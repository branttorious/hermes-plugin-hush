"""Validated masking categories and optional custom placeholder labels.

Ported from Hush's category validation rules (`category.rs`).
"""

from __future__ import annotations

BUILT_INS: tuple[str, ...] = (
    "EMAIL",
    "SSN",
    "CARD",
    "PHONE",
    "SECRET",
    "NAME",
    "ADDRESS",
)
_BUILT_INS_SET: frozenset[str] = frozenset(BUILT_INS)


class CategoryError(ValueError):
    """Raised when a category kind or custom label is invalid."""


def normalize_label(value: str) -> str | None:
    """Normalize only the user-chosen placeholder label, never sensitive source text.

    Returns ``None`` for an empty label or ``"CUSTOM"``.
    Raises ``CategoryError("invalidCategory")`` on invalid characters or built-in collisions.
    """
    trimmed = value.strip()
    if not trimmed:
        return None
    if len(trimmed) > 24 or not (trimmed[0].isascii() and trimmed[0].isalpha()):
        raise CategoryError("invalidCategory")
    for ch in trimmed:
        if not (ch.isascii() and (ch.isalnum() or ch in " -_")):
            raise CategoryError("invalidCategory")

    out: list[str] = []
    for ch in trimmed:
        if ch in " -_":
            if not out or out[-1] != "_":
                out.append("_")
        else:
            out.append(ch.upper())
    label = "".join(out)
    if label in _BUILT_INS_SET:
        raise CategoryError("invalidCategory")
    return None if label == "CUSTOM" else label


def valid_category(kind: str, label: str | None = None) -> bool:
    """Return True if ``(kind, label)`` is a valid Hush category/label pair."""
    if kind == "CUSTOM":
        if label is None:
            return True
        try:
            return normalize_label(label) == label
        except CategoryError:
            return False
    return kind in _BUILT_INS_SET and label is None


def placeholder(kind: str, label: str | None = None) -> str:
    """Resolve the placeholder prefix for ``(kind, label)`` or raise ``CategoryError``."""
    if not valid_category(kind, label):
        raise CategoryError("invalidCategory")
    return label if label is not None else kind
