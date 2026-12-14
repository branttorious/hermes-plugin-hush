"""Memory-only exact-identity alias sessions and selective rehydration.

Ported from Hush's alias session engine (`aliases.rs`), using Hermes's
suspend-aware `hermes_time.deadline_clock()` when available.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Sequence

from .category import placeholder
from .detector import Finding, mask as stateless_mask, utf16_len

DEFAULT_IDLE_SECONDS = 15 * 60
MAX_MAPPINGS = 4096
MAX_BYTES = 4 * 1024 * 1024

# Matches Hush placeholder tokens like [EMAIL_1], [SECRET_2], [PROJECT_NAME_3].
ALIAS_TOKEN_RE = re.compile(r"\[([A-Z][A-Z0-9_]{0,23})_([1-9][0-9]*)\]")


def _default_clock() -> float:
    """Use Hermes's suspend-aware deadline clock when running inside Hermes."""
    try:
        from hermes_time import deadline_clock

        return float(deadline_clock())
    except Exception:
        return time.monotonic()


class AliasError(ValueError):
    """Raised on alias session errors (`stale`, `aliasCollision`, `aliasLimit`, `invalidRange`)."""


@dataclass(frozen=True)
class AliasStatus:
    generation: int
    active: bool
    mapping_count: int
    bytes_used: int
    expires_in_ms: int | None
    activity: int


@dataclass(frozen=True)
class RehydrateResult:
    text: str
    replaced_count: int
    unknown_tokens: tuple[str, ...]


class AliasSession:
    """Memory-only exact-identity alias table for a single Hermes session."""

    def __init__(
        self,
        *,
        idle_seconds: float = DEFAULT_IDLE_SECONDS,
        max_mappings: int = MAX_MAPPINGS,
        max_bytes: int = MAX_BYTES,
        clock: Callable[[], float] | None = None,
        active: bool = True,
    ) -> None:
        self._idle_seconds = max(1.0, float(idle_seconds))
        self._max_mappings = max_mappings
        self._max_bytes = max_bytes
        self._clock = clock or _default_clock
        self._generation: int = 0
        self._deadline: float | None = None
        self._activity: int = 0
        self._counts: dict[str, int] = {}
        self._mappings: dict[tuple[str, str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._bytes: int = 0
        if active:
            self.transition(True)

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def mapping_count(self) -> int:
        return len(self._mappings)

    def _clear_data(self) -> None:
        self._counts.clear()
        self._mappings.clear()
        self._reverse.clear()
        self._bytes = 0
        self._activity = 0

    def is_expired(self) -> bool:
        if self._deadline is None:
            return False
        return self._clock() >= self._deadline

    def expire_if_needed(self) -> bool:
        if self.is_expired():
            self._generation += 1
            self._deadline = None
            self._clear_data()
            return True
        return False

    def transition(self, active: bool) -> None:
        """Start a fresh session (`active=True`) or end and wipe (`active=False`)."""
        self._generation += 1
        self._clear_data()
        self._deadline = (self._clock() + self._idle_seconds) if active else None

    def clear(self) -> None:
        """Wipe all mappings while keeping the session active for new turns."""
        self.transition(True)

    def touch(self) -> None:
        if self._deadline is not None:
            self._deadline = self._clock() + self._idle_seconds
            self._activity += 1

    def status(self) -> AliasStatus:
        self.expire_if_needed()
        expires_in_ms: int | None = None
        if self._deadline is not None:
            remaining = max(0.0, self._deadline - self._clock())
            expires_in_ms = int(remaining * 1000)
        return AliasStatus(
            generation=self._generation,
            active=self._deadline is not None,
            mapping_count=len(self._mappings),
            bytes_used=self._bytes,
            expires_in_ms=expires_in_ms,
            activity=self._activity,
        )

    def contains_token(self, token: str) -> bool:
        self.expire_if_needed()
        return token in self._reverse

    def find_tokens(self, text: str) -> list[str]:
        """Return all Hush-shaped alias tokens appearing in ``text``."""
        if not text or "[" not in text:
            return []
        return [m.group(0) for m in ALIAS_TOKEN_RE.finditer(text)]

    def find_known_tokens(self, text: str) -> list[str]:
        """Return tokens in ``text`` that exist in this active session."""
        self.expire_if_needed()
        return [t for t in self.find_tokens(text) if t in self._reverse]

    def mask_text(
        self,
        text: str,
        findings: Sequence[Finding],
        selected: Sequence[int] | None = None,
        *,
        auto_restart_on_expiry: bool = True,
    ) -> str:
        """Mask selected findings in ``text`` using session-consistent exact-identity aliases.

        Atomic: if any validation, collision, or capacity limit fails, the session
        table is left completely unchanged.
        """
        selected_ids = [f.id for f in findings] if selected is None else list(selected)
        if not selected_ids:
            return text
        if self._deadline is None:
            if auto_restart_on_expiry:
                self.transition(True)
            else:
                return stateless_mask(text, findings, selected_ids)
        if self.is_expired():
            if auto_restart_on_expiry:
                self.transition(True)
            else:
                self.expire_if_needed()
                raise AliasError("stale")

        selected_set = set(selected_ids)
        finding_ids = {f.id for f in findings}
        if any(fid not in finding_ids for fid in selected_set):
            raise AliasError("invalidRange")

        # Validate spans and build literal buffer separated by NUL to detect collisions.
        cursor = 0
        units = 0
        seen_ids: set[int] = set()
        literal_parts: list[str] = []
        for f in findings:
            if f.char_start < cursor or f.char_end <= f.char_start or f.char_end > len(text):
                raise AliasError("stale")
            gap = text[cursor : f.char_start]
            value = text[f.char_start : f.char_end]
            if not value or f.id in seen_ids:
                raise AliasError("stale")
            seen_ids.add(f.id)
            units += utf16_len(gap)
            if f.start != units or f.id != f.start or f.end != units + utf16_len(value):
                raise AliasError("stale")
            placeholder(f.kind, f.custom_label)
            literal_parts.append(gap)
            if f.id in selected_set:
                literal_parts.append("\x00")
            else:
                literal_parts.append(value)
            units = f.end
            cursor = f.char_end
        literal_parts.append(text[cursor:])
        literals = "".join(literal_parts)

        # Clone state for atomic commit.
        next_counts = dict(self._counts)
        next_mappings = dict(self._mappings)
        next_reverse = dict(self._reverse)
        next_bytes = self._bytes

        # Note: if a previously reserved token appears literally in unchanged text
        # (for example, the model referencing `[EMAIL_1]` alongside a new raw secret),
        # `strict_collision` is checked in `mask_text_strict`; in firewall mode we
        # allow existing placeholders to coexist while still skipping colliding numbers
        # for newly minted aliases.
        out: list[str] = []
        cursor = 0
        for f in findings:
            out.append(text[cursor : f.char_start])
            value = text[f.char_start : f.char_end]
            if f.id in selected_set:
                label = placeholder(f.kind, f.custom_label)
                key = (f.kind, f.custom_label or "", value)
                token = next_mappings.get(key)
                if token is None:
                    n = next_counts.get(label, 0)
                    while True:
                        n += 1
                        candidate = f"[{label}_{n}]"
                        if candidate not in literals and candidate not in next_reverse:
                            token = candidate
                            break
                    next_counts[label] = n
                    charge = len(value.encode("utf-8")) + len(f.kind) + len(label) + len(token) + 256
                    if len(next_mappings) >= self._max_mappings or next_bytes + charge > self._max_bytes:
                        raise AliasError("aliasLimit")
                    next_bytes += charge
                    next_mappings[key] = token
                    next_reverse[token] = value
                out.append(token)
            else:
                out.append(value)
            cursor = f.char_end
        out.append(text[cursor:])

        self._counts = next_counts
        self._mappings = next_mappings
        self._reverse = next_reverse
        self._bytes = next_bytes
        self.touch()
        return "".join(out)

    def mask_text_strict(
        self,
        text: str,
        findings: Sequence[Finding],
        selected: Sequence[int] | None = None,
    ) -> str:
        """Strict Hush alias semantics: rejects if any already-reserved token appears literally."""
        if self._deadline is None:
            selected_ids = [f.id for f in findings] if selected is None else list(selected)
            return text if not selected_ids else stateless_mask(text, findings, selected_ids)
        if self.is_expired():
            self.expire_if_needed()
            raise AliasError("stale")
        selected_set = set([f.id for f in findings] if selected is None else selected)
        literal_parts: list[str] = []
        cursor = 0
        for f in findings:
            literal_parts.append(text[cursor : f.char_start])
            if f.id in selected_set:
                literal_parts.append("\x00")
            else:
                literal_parts.append(text[f.char_start : f.char_end])
            cursor = f.char_end
        literal_parts.append(text[cursor:])
        literals = "".join(literal_parts)
        if any(token in literals for token in self._mappings.values()):
            raise AliasError("aliasCollision")
        return self.mask_text(text, findings, selected, auto_restart_on_expiry=False)

    def rehydrate_text(self, text: str) -> RehydrateResult:
        """Swap known `[KIND_N]` placeholders in ``text`` back to raw values.

        Any Hush-shaped tokens not found in the active session are collected in
        ``unknown_tokens`` so callers can fail closed rather than silently writing
        stale placeholders to disk.
        """
        self.expire_if_needed()
        if not text or "[" not in text:
            return RehydrateResult(text=text, replaced_count=0, unknown_tokens=())

        replaced = 0
        unknown: list[str] = []

        def _replace(match: re.Match[str]) -> str:
            nonlocal replaced
            token = match.group(0)
            raw = self._reverse.get(token)
            if raw is None:
                unknown.append(token)
                return token
            replaced += 1
            return raw

        new_text = ALIAS_TOKEN_RE.sub(_replace, text)
        if replaced > 0:
            self.touch()
        return RehydrateResult(
            text=new_text,
            replaced_count=replaced,
            unknown_tokens=tuple(unknown),
        )


class AliasSessionManager:
    """Thread-safe registry of memory-only AliasSessions keyed by Hermes `session_id`."""

    def __init__(
        self,
        *,
        idle_seconds: float = DEFAULT_IDLE_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._idle_seconds = max(1.0, float(idle_seconds))
        self._clock = clock or _default_clock
        self._lock = threading.RLock()
        self._sessions: dict[str, AliasSession] = {}

    def _normalize_key(self, session_id: str | None) -> str:
        key = (session_id or "").strip()
        return key or "__default__"

    def get(self, session_id: str | None) -> AliasSession:
        key = self._normalize_key(session_id)
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                session = AliasSession(
                    idle_seconds=self._idle_seconds,
                    clock=self._clock,
                    active=True,
                )
                self._sessions[key] = session
            else:
                session.expire_if_needed()
            return session

    def clear(self, session_id: str | None) -> bool:
        key = self._normalize_key(session_id)
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                return False
            session.clear()
            return True

    def delete(self, session_id: str | None) -> bool:
        key = self._normalize_key(session_id)
        with self._lock:
            session = self._sessions.pop(key, None)
            if session is None:
                return False
            session.transition(False)
            return True

    def clear_all(self) -> int:
        with self._lock:
            count = len(self._sessions)
            for session in self._sessions.values():
                session.transition(False)
            self._sessions.clear()
            return count

    def set_idle_seconds(self, idle_seconds: float) -> None:
        with self._lock:
            self._idle_seconds = max(1.0, float(idle_seconds))
            for session in self._sessions.values():
                session._idle_seconds = self._idle_seconds
